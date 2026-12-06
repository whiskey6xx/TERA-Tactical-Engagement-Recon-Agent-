"""Campaign: the attack loop that can run for hours.

The 0.1 attack mode was a fixed eight-pass workflow with no model in it. This
replaces the pass counter with a persisted state machine:

    survey -> profile -> hypothesise -> attempt -> learn
           -> research -> advance/backtrack -> (repeat)

Nothing here depends on the model choosing a command. The director owns:

  * a per-host dossier built only from facts the tools proved;
  * a ranked hypothesis queue (template, credential test, CVE, research);
  * an attempt ledger keyed by a target-aware fingerprint, so the same action
    against the same facts is never run twice;
  * coverage and progress counters that stop a run which is only spinning;
  * a research step that calls the public web when identity is known or the
    queue is empty;
  * crash-safe state in `sessions/<id>/tasks/campaign.json`.

The model is a strategist, not the driver. It is invited at the few points where
judgement beats rules (see `strategist.py`); it can add hypotheses but a failed
or missing model call cannot stop the campaign.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import executor, graph, jobs, percept, planner, profile, research, tree

# how many probes one pass may run before it yields the iteration
PROBES_PER_PASS = 3
# no new fact/coverage/hypothesis for this many attempts -> escalate
STALL_RESEARCH = 4
STALL_BACKTRACK = 8
STALL_STOP = 14
# a background job that has not finished by this point is left for next pass
JOB_WAIT = 150

# Actions the approval gate classifies as high blast. If /auto is off, the
# campaign records a deferred hypothesis instead of sitting in a five-minute
# approval wait: an unattended run must keep making progress or stop visibly.
HIGH_BLAST = frozenset({
    "web_login", "web_crack", "cred_test", "validate_access", "exploit_run",
    "sqlmap_scan", "privesc_scan", "remote_exec", "win_exec", "upload_file",
    "ad_enum", "run_script",
})


@dataclass
class HostState:
    address: str
    facts: set[str] = field(default_factory=set)
    kind: str = "unknown"
    state: str = "new"              # new | profiled | active | exhausted | parked
    probes: list[str] = field(default_factory=list)
    attempts: int = 0
    credential_attempts: int = 0
    access: str = ""                # "" | user | admin | root
    access_evidence: dict = field(default_factory=dict)
    researched: bool = False
    research_subject: str = ""
    strategist_done: bool = False
    last_seen: float = field(default_factory=time.time)

    def to_json(self) -> dict:
        data = asdict(self)
        data["facts"] = sorted(self.facts)
        return data

    @classmethod
    def from_json(cls, raw: dict) -> "HostState":
        return cls(
            address=str(raw.get("address") or ""),
            facts=set(raw.get("facts") or ()),
            kind=str(raw.get("kind") or "unknown"),
            state=str(raw.get("state") or "new"),
            probes=list(raw.get("probes") or ()),
            attempts=int(raw.get("attempts") or 0),
            credential_attempts=int(raw.get("credential_attempts") or 0),
            access=str(raw.get("access") or ""),
            access_evidence=dict(raw.get("access_evidence") or {}),
            researched=bool(raw.get("researched")),
            research_subject=str(raw.get("research_subject") or ""),
            strategist_done=bool(raw.get("strategist_done")),
            last_seen=float(raw.get("last_seen") or time.time()),
        )


@dataclass
class Hypothesis:
    id: str
    host: str
    vector: str                    # web-login | cred-test | template | research | cve | ...
    action: str                    # tool name, "template:<id>", or "research"
    args: dict = field(default_factory=dict)
    evidence: str = ""
    cost: int = 2
    noise: str = "medium"
    state: str = "pending"         # pending | running | failed | validated | deferred
    result: str = ""
    fingerprint: str = ""

    def to_json(self) -> dict:
        return asdict(self)

    @classmethod
    def from_json(cls, raw: dict) -> "Hypothesis":
        return cls(**{key: raw[key] for key in cls.__dataclass_fields__ if key in raw})


@dataclass
class State:
    session: str
    task: str
    scope: str
    objective: str
    phase: str = "survey"
    hosts: dict[str, HostState] = field(default_factory=dict)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    attempts: dict[str, dict] = field(default_factory=dict)
    coverage: dict[str, list[str]] = field(default_factory=dict)
    no_progress: int = 0
    total_attempts: int = 0
    started: float = field(default_factory=time.time)
    last_progress: str = ""
    stop_reason: str = ""
    swept: bool = False
    researched_network: bool = False

    def to_json(self) -> dict:
        return {
            "session": self.session, "task": self.task, "scope": self.scope,
            "objective": self.objective, "phase": self.phase,
            "hosts": {key: host.to_json() for key, host in self.hosts.items()},
            "hypotheses": [hyp.to_json() for hyp in self.hypotheses],
            "attempts": self.attempts, "coverage": self.coverage,
            "no_progress": self.no_progress, "total_attempts": self.total_attempts,
            "started": self.started, "last_progress": self.last_progress,
            "stop_reason": self.stop_reason, "swept": self.swept,
            "researched_network": self.researched_network,
        }

    @classmethod
    def from_json(cls, raw: dict) -> "State":
        state = cls(
            session=str(raw.get("session") or ""),
            task=str(raw.get("task") or ""),
            scope=str(raw.get("scope") or ""),
            objective=str(raw.get("objective") or ""),
            phase=str(raw.get("phase") or "survey"),
            attempts=dict(raw.get("attempts") or {}),
            coverage={key: list(value) for key, value in
                      (raw.get("coverage") or {}).items()},
            no_progress=int(raw.get("no_progress") or 0),
            total_attempts=int(raw.get("total_attempts") or 0),
            started=float(raw.get("started") or time.time()),
            last_progress=str(raw.get("last_progress") or ""),
            stop_reason=str(raw.get("stop_reason") or ""),
            swept=bool(raw.get("swept")),
            researched_network=bool(raw.get("researched_network")),
        )
        state.hosts = {key: HostState.from_json(value)
                       for key, value in (raw.get("hosts") or {}).items()}
        state.hypotheses = [Hypothesis.from_json(value)
                            for value in (raw.get("hypotheses") or [])
                            if isinstance(value, dict)]
        return state


class Campaign:
    """One persisted campaign over one engagement."""

    def __init__(self, mode, ctx, echo=None, report=None):
        self.mode = mode
        self.ctx = ctx
        self._echo = echo or (lambda _text: None)
        self._report = report or (lambda _stage: None)
        self.index = 0
        self._stages: list = []
        self.state = self._load()
        self._researched_this_pass = False

    # -------------------------------------------------------------- storage
    def _path(self) -> Path:
        from . import workspace

        return workspace.tasks(self.ctx.session) / "campaign.json"

    def _load(self) -> State:
        path = self._path()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            state = State.from_json(raw)
            if state.session == self.ctx.session:
                self._echo(f"  campaign resumed: {len(state.hosts)} host(s), "
                           f"{len([h for h in state.hypotheses if h.state == 'pending'])} "
                           f"pending hypothesis/es")
                self.ctx.facts |= {fact for host in state.hosts.values()
                                   for fact in host.facts}
                for address, host in state.hosts.items():
                    self.ctx.facts_by_host.setdefault(address, set()).update(host.facts)
                return state
        except (OSError, ValueError, TypeError):
            pass
        scope = self.ctx.scope.describe() if self.ctx.scope else ""
        return State(session=self.ctx.session, task=self.ctx.task or self.ctx.session,
                     scope=scope, objective=self.ctx.goal)

    def save(self) -> None:
        path = self._path()
        try:
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state.to_json(), indent=1), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            pass

    # --------------------------------------------------------------- utils
    def _stage(self, name: str, ok: bool, detail: str = "", output: str = ""):
        from .workflow import Iteration

        stage = self._current.add(name, ok, detail, output)
        return stage

    def _think(self, text: str) -> None:
        from .workflow import Stage

        stage = Stage("think", True, text)
        self._current.stages.append(stage)
        try:
            self._report(stage)
        except Exception:  # noqa: BLE001
            pass

    def _host(self, address: str) -> HostState | None:
        return self.state.hosts.get(str(address or ""))

    def _sync_host_facts(self, host: HostState) -> None:
        before = len(host.facts)
        host.facts |= set(self.ctx.facts_for(host.address))
        # The asset tree is the durable record; a network sweep writes service
        # notes per host, and those are what make a target profileable even
        # when the scan's summary was not host-scoped.
        try:
            for service in tree.services():
                if str(service.meta.get("host") or "") != host.address:
                    continue
                try:
                    port = int(service.meta.get("port") or 0)
                except (TypeError, ValueError):
                    port = 0
                if port:
                    host.facts.add(f"port:{port}")
                name = str(service.meta.get("service") or "").strip().lower()
                if name:
                    host.facts.add(f"service:{name}")
            for note in tree.hosts():
                address = str(note.meta.get("address") or note.path.stem).replace("host-", "")
                if address == host.address:
                    for port in note.meta.get("ports") or ():
                        try:
                            host.facts.add(f"port:{int(port)}")
                        except (TypeError, ValueError):
                            pass
        except Exception:  # noqa: BLE001
            pass
        if any(fact in host.facts for fact in ("port:80", "port:443", "port:8080",
                                               "port:8443")):
            host.facts.add("web:ui")
        try:
            self.ctx.facts_by_host.setdefault(host.address, set()).update(host.facts)
        except AttributeError:
            pass
        host.kind = profile.classify(host.facts).kind
        subject = next((fact.split("=", 1)[1] for fact in sorted(host.facts)
                        if fact.startswith(("device:vendor=", "device:model="))
                        and "=" in fact), "")
        if host.researched and subject and host.research_subject != subject:
            host.researched = False
        if len(host.facts) > before:
            if host.state == "exhausted":
                host.state = "profiled"
            host.strategist_done = False
            # A vendor/model discovered after the first research pass invalidates
            # the dossier: the earlier subject was probably "service:http".
            if any(fact.startswith(("device:vendor=", "device:model="))
                   for fact in host.facts):
                host.researched = False

    def _tool(self, name: str, args: dict, host: str = "") -> str:
        """Call one tool through the same guard, scope and approval gate."""
        from . import tools as tools_mod

        try:
            tool = tools_mod.build([name], self.ctx)[0]
            output = tool.forward(**args)
        except Exception as exc:  # noqa: BLE001
            self.ctx.log(name, f"{type(exc).__name__}: {exc}"[:200], ok=False)
            return f"ERROR: {type(exc).__name__}: {exc}"
        text = str(output or "")
        self.ctx.last_output = text[:2000]
        try:
            new = percept.record(self.ctx, name, text, host=host)
        except Exception:  # noqa: BLE001
            new = set()
        if new:
            self._progress(f"{name}: +{len(new)} fact(s)")
        if not any(event.tool == name and event.detail[:60] == text[:60]
                   for event in self.ctx.events[-3:]):
            self.ctx.log(name, text[:140], ok=not text.upper().startswith(("BLOCKED", "ERROR")))
        return text

    def _progress(self, what: str) -> None:
        self.state.no_progress = 0
        self.state.last_progress = f"{time.strftime('%H:%M:%S')} {what}"[:160]

    def _new_coverage(self, host: str, cell: str) -> bool:
        cells = self.state.coverage.setdefault(host, [])
        if cell in cells:
            return False
        cells.append(cell)
        self._progress(f"coverage {host}:{cell}")
        return True

    # ------------------------------------------------------------- the pass
    def run(self, index: int):
        from .workflow import Iteration

        self.index = index
        self.state.phase = "survey"
        self._researched_this_pass = False
        result = Iteration(index=index)
        result.on_stage = self._report
        self._current = result
        if self.ctx.scope is None or not self.ctx.scope.networks:
            result.add("survey", False, "no engagement scope")
            result.complete = False
            return result

        try:
            before_assets = tree.revision()
        except Exception:  # noqa: BLE001
            before_assets = 0
        facts_before = len(self.ctx.facts)
        hosts_before = len(self.state.hosts)
        pending_before = len([hyp for hyp in self.state.hypotheses
                              if hyp.state == "pending"])

        # 0. survey: one sweep of the engagement, then never again
        if not self.state.swept or not self.state.hosts:
            self._survey(result)

        # 1. choose a host: pending work first, then the least-worked host
        host = self._choose_host(result)
        if host is None:
            self._backtrack(result)
            host = self._choose_host(result)

        if host is not None:
            result.target = host.address
            self._sync_host_facts(host)
            self._profile(host, result)
            if not self._hypotheses(host, result):
                self._research(host, result)
                self._hypotheses(host, result)
            if (self._next_hypothesis(host, result) is None
                    and not host.strategist_done):
                self._strategist(host, result)
            hypothesis = self._next_hypothesis(host, result)
            if hypothesis is not None:
                self._attempt(host, hypothesis, result)
            else:
                self._exhaust(host, result)
        else:
            result.add("advance", False, "no host left to work")

        # 2. progress accounting BEFORE the stall check, or every pass looks
        # quiet and the campaign stops on its first attempt
        try:
            after_assets = tree.revision()
        except Exception:  # noqa: BLE001
            after_assets = before_assets
        result.asset_revision = after_assets
        result.asset_changed = after_assets != before_assets
        pending_after = len([hyp for hyp in self.state.hypotheses
                             if hyp.state == "pending"])
        result.exploration_changed = (
            len(self.ctx.facts) > facts_before
            or len(self.state.hosts) > hosts_before
            or pending_after > pending_before
        )
        moved = result.asset_changed or result.exploration_changed

        # 3. completion and the progress guard
        proof = self._proof()
        if proof:
            result.complete = True
            result.summary = f"objective proven: {proof}"
            result.evidence = self._proof_evidence()
            self._prove(proof)
            result.add("completion", True, result.summary)
        else:
            result.complete = False
            result.add("completion", False, "objective not proven - continue")
            self._escalate_if_stalled(result)
        result.add("debounce", moved,
                   f"assets rev {before_assets}->{after_assets}, "
                   f"facts {facts_before}->{len(self.ctx.facts)}, "
                   f"progress streak {self.state.no_progress}")
        result.recap = self._recap(result)
        if result.recap:
            result.add("recap", True, result.recap)
        self.state.phase = "done" if result.complete else "campaign"
        self.save()
        return result

    def review(self, outcome=None):
        """Called by the runner when a pass changed neither graph.

        A campaign does not stop just because one pass was quiet. It first uses
        its own resources: deepen the least-profiled host, run research on the
        identity it has, then resume. Only a second quiet review ends it.
        """
        from .workflow import Iteration

        result = Iteration(index=self.index)
        result.on_stage = self._report
        self._current = result
        result.target = ""
        result.add("review", True, "graphs quiet; campaign review")

        if self._proof():
            result.complete = True
            result.summary = f"objective proven: {self._proof()}"
            result.evidence = self._proof_evidence()
            return result

        # one host that has not had its full profile
        candidates = sorted(
            (host for host in self.state.hosts.values()
             if host.state not in ("exhausted", "parked")),
            key=lambda host: host.attempts)
        changed = False
        for host in candidates[:2]:
            before = len(host.facts)
            self._profile(host, result)
            if len(host.facts) > before:
                changed = True
            if not self._hypotheses(host, result):
                self._research(host, result)
                self._hypotheses(host, result)
            if (self._next_hypothesis(host, result) is None
                    and not host.strategist_done):
                # rules and research are empty: ask the strategist before
                # declaring the engagement exhausted
                self._strategist(host, result)
            if self._next_hypothesis(host, result) is not None:
                changed = True
                break
        if not changed:
            # rotate a probe that has never run, network-wide
            host = candidates[0] if candidates else None
            if host is not None:
                before = len(host.facts)
                self._deep_probe(host, result)
                changed = len(host.facts) > before
        result.asset_changed = changed
        result.exploration_changed = changed
        result.summary = ("review found a new direction" if changed else
                          "review: no new direction on this engagement")
        result.add("completion", False, result.summary)
        self.save()
        return result

    # -------------------------------------------------------------- stages
    def _survey(self, result) -> None:
        self.state.phase = "survey"
        networks = [str(net) for net in (self.ctx.scope.networks if self.ctx.scope else ())]
        if not networks:
            result.add("survey", False, "no network in scope")
            return
        if self.ctx.scope.focus:
            # a focused host is not discovered, it is given. str(IPv4Network)
            # carries /32; a bare address is what the tools and URLs need.
            for network in self.ctx.scope.focus:
                address = (str(network.network_address)
                           if getattr(network, "prefixlen", 32) >= 31 else str(network))
                self._add_host(address)
            self.state.swept = True
            result.add("survey", True, f"focused on {', '.join(str(a) for a in self.ctx.scope.focus)}")
            return
        network = networks[0]
        if not self.state.swept:
            output = self._tool("net_scan", {"target": network, "depth": "discover"})
            self.state.swept = True
            result.add("survey", not output.upper().startswith(("ERROR", "BLOCKED")),
                       f"discovered {len(self.state.hosts)} host(s) on {network}")
            if "net:isolated" in self.ctx.facts:
                result.add("survey", False, "network isolated this host; workaround needed")
        # the asset tree is the source of truth for what was found
        for note in tree.hosts():
            address = str(note.meta.get("address") or note.path.stem).replace("host-", "")
            if not address:
                continue
            if self.ctx.scope is not None and not self.ctx.scope.contains(address):
                continue
            self._add_host(address)
        self.save()

    def _add_host(self, address: str) -> HostState:
        address = str(address or "").strip()
        if "/" in address:
            address = address.split("/", 1)[0]
        scope = getattr(self.ctx, "scope", None)
        if scope is not None and address and not scope.contains(address):
            # explicitly excluded (e.g. TERA's own host) or outside scope
            return HostState(address=address, state="excluded")
        if address not in self.state.hosts:
            self.state.hosts[address] = HostState(address=address)
            self._progress(f"host {address}")
        return self.state.hosts[address]

    def _choose_host(self, result) -> HostState | None:
        if not self.state.hosts:
            return None
        pending_hosts = {hyp.host for hyp in self.state.hypotheses
                         if hyp.state == "pending"}
        candidates = [host for host in self.state.hosts.values()
                      if host.state not in ("exhausted", "parked")]
        if not candidates:
            return None
        candidates.sort(key=lambda host: (
            0 if host.address in pending_hosts else 1,
            0 if host.access else 1,
            host.attempts,
            host.state != "new",
            host.address,
        ))
        host = candidates[0]
        host.last_seen = time.time()
        result.add("target", True,
                   f"{host.address} · {host.kind} · {host.state}"
                   + (f" · access {host.access}" if host.access else ""))
        return host

    def _profile(self, host: HostState, result) -> None:
        self.state.phase = "profile"
        self._sync_host_facts(host)
        probes = 0
        # web first: it is the most common door and the cheapest to classify
        if self._has_web(host) and "http" not in host.probes:
            self._probe(host, "http", "http_probe",
                        {"url": self._url(host)}, result)
            probes += 1
        if "ports" not in host.probes and not any(
                fact.startswith("port:") for fact in host.facts):
            self._probe(host, "ports", "net_scan",
                        {"target": host.address, "depth": "services"}, result)
            probes += 1
        if probes < PROBES_PER_PASS and "upnp" not in host.probes \
                and not any(f.startswith("device:model=") for f in host.facts):
            self._probe(host, "upnp", "upnp_probe", {"target": host.address}, result)
            probes += 1
        if probes < PROBES_PER_PASS and "web_surface" not in host.probes \
                and self._has_web(host):
            self._probe(host, "web_surface", "web_surface",
                        {"url": self._url(host)}, result)
            probes += 1
        if probes < PROBES_PER_PASS and "smb" not in host.probes \
                and any(fact in host.facts for fact in ("port:445", "service:smb")):
            self._probe(host, "smb", "smb_enum", {"target": host.address}, result)
            probes += 1
        if probes < PROBES_PER_PASS and "snmp" not in host.probes \
                and any(fact in host.facts for fact in ("port:161", "service:snmp")):
            self._probe(host, "snmp", "snmp_probe", {"target": host.address}, result)
            probes += 1
        if host.state == "new":
            host.state = "profiled" if host.facts else "new"
        result.add("profile", bool(host.facts),
                   f"{host.kind} · {len(host.facts)} fact(s) · "
                   f"{len(host.probes)} probe(s)")
        if host.state == "profiled" and not getattr(host, "_intel_sent", False):
            from . import dossier as dossier_mod

            host._intel_sent = True
            result.add("intel", True, dossier_mod.render(host, self.state).splitlines()[0],
                       output=dossier_mod.render(host, self.state))

    def _probe(self, host: HostState, key: str, tool: str, args: dict,
               result) -> None:
        if key in host.probes:
            return
        host.probes.append(key)
        output = self._tool(tool, args, host=host.address)
        self._sync_host_facts(host)
        self._new_coverage(host.address, f"probe:{key}")
        if not output.upper().startswith(("ERROR", "BLOCKED")):
            result.add(key, True, f"{tool} on {host.address}")
        else:
            result.add(key, False, output.splitlines()[0][:100] if output else tool)

    def _deep_probe(self, host: HostState, result) -> None:
        ladder = [
            ("mdns", "mdns_discover", {"host": host.address}),
            ("tls", "http_probe", {"url": f"https://{host.address}/"}),
            ("web_scan", "web_scan", {"url": self._url(host)}),
            ("nuclei", "vuln_scan", {"target": host.address}),
        ]
        for key, tool, args in ladder:
            if key in host.probes:
                continue
            self._probe(host, key, tool, args, result)
            break

    def _has_web(self, host: HostState) -> bool:
        return any(fact in host.facts for fact in
                   ("port:80", "port:443", "port:8080", "port:8443", "port:8000",
                    "web:ui", "service:http", "service:https")) or any(
                       fact.startswith(("web:", "service:http")) for fact in host.facts)

    def _url(self, host: HostState) -> str:
        scheme = "https" if ("port:443" in host.facts or "service:https" in host.facts) else "http"
        return f"{scheme}://{host.address}/"

    # ------------------------------------------------------------ reasoning
    def _hypotheses(self, host: HostState, result) -> bool:
        """Build the ranked queue from rules, templates and past evidence."""
        self._sync_host_facts(host)
        facts = set(host.facts)
        tried = set()
        for hyp in self.state.hypotheses:
            if hyp.host != host.address:
                continue
            tried.add(hyp.vector)
            if hyp.action.startswith("template:"):
                tried.add(hyp.action.split(":", 1)[1])
        added: list[Hypothesis] = []

        def add(vector: str, action: str, args: dict, evidence: str = "",
                cost: int = 2, noise: str = "medium") -> None:
            from . import approval as approval_mod

            fingerprint = self._fingerprint(host.address, action, args, facts)
            prior = self.state.attempts.get(fingerprint)
            if prior and not (prior.get("outcome") == "deferred"
                              and approval_mod.is_auto()):
                return
            existing = next((hyp for hyp in self.state.hypotheses
                             if hyp.host == host.address
                             and hyp.fingerprint == fingerprint), None)
            if existing is not None:
                if existing.state == "deferred" and approval_mod.is_auto():
                    existing.state = "pending"
                return
            added.append(Hypothesis(
                id=f"{host.address}-{len(self.state.hypotheses) + len(added) + 1}",
                host=host.address, vector=vector, action=action, args=args,
                evidence=evidence, cost=cost, noise=noise, fingerprint=fingerprint))

        # research is the highest-value action once any identity is known: a
        # vendor from the TLS/HTML fingerprint is enough (an enterprise
        # firewall rarely leaks its model on the login page)
        identified = any(fact.startswith(("device:model=", "device:vendor=",
                                         "device:family=", "web:title="))
                         and not fact.endswith(("=authentication", "=login"))
                         for fact in facts)
        if not host.researched and identified:
            add("research", "research", {}, "vendor/device identified; look up defaults and CVEs",
                cost=1, noise="none")

        # a template from the library is a whole plan, not one command
        template = planner.choose(facts, host.kind, tried)
        if template is not None:
            add("template", f"template:{template.id}", {"template": template.id},
                f"{template.stage} template fits {host.kind}", cost=3,
                noise=template.noise)
            result.template = template.id

        # web doors
        if self._has_web(host):
            vendor_known = any(fact.startswith("device:vendor=") for fact in facts)
            if not vendor_known:
                # Re-read the headers/body through the fingerprinting path even
                # if an earlier probe ran before that path existed. This is what
                # turns "Authentication" into SonicWall.
                add("web-identify", "http_probe",
                    {"url": self._url(host)},
                    "vendor not fingerprinted yet", cost=1, noise="low")
            # Cheap, targeted doors first. web_login is a single known
            # credential; without one it is an invalid call. web_crack owns
            # the ordered candidate list (serial first, then vendor defaults).
            add("web-crack", "web_crack",
                {"target": host.address}, "known/default candidates", cost=2, noise="high")
            # a second pass reaches candidates the 3-attempt lockout budget
            # never spent, but only after the narrow pass
            add("web-crack-wide", "web_crack",
                {"target": host.address, "max_attempts": 9},
                "remaining vendor defaults", cost=2, noise="high")
            credentials = list(getattr(self.ctx, "research_credentials", ()) or ())
            if credentials:
                principal, secret = credentials[0]
                add("web-login", "web_login",
                    {"url": self._url(host), "principal": principal,
                     "secret": secret}, "known credential from research",
                    cost=1, noise="high")
            add("web-paths", "content_discovery",
                {"target": self._url(host)}, "hidden endpoints", cost=3, noise="medium")
            add("web-scan", "vuln_scan",
                {"target": host.address,
                 "tags": "default-login,misconfig,exposure",
                 "severity": "high,critical"},
                "broad nuclei pass (slow; last resort)", cost=5, noise="low")
            add("web-scan-medium", "vuln_scan",
                {"target": host.address,
                 "tags": "cve,default-login,exposure",
                 "severity": "medium,high"},
                "CVE pass after the high-severity one", cost=5, noise="low")
        # shell doors
        if any(fact in facts for fact in ("port:22", "port:23", "port:21")):
            add("cred-test", "cred_test",
                {"target": host.address}, "login service; small wordlist", cost=4, noise="high")
        # data services
        if any(fact.startswith("service:") and fact.endswith("_unauth") for fact in facts):
            add("service-probe", "service_probe",
                {"target": host.address}, "unauthenticated data service", cost=1, noise="low")
        if any(fact in facts for fact in ("port:445", "service:smb")):
            add("smb", "smb_enum", {"target": host.address}, "SMB shares", cost=1, noise="low")
        if any(fact in facts for fact in ("port:161", "service:snmp")) \
                and any(fact.startswith("snmp:community") for fact in facts):
            add("snmp", "snmp_probe", {"target": host.address}, "SNMP identity", cost=1)
        # CVE hits already scanned
        if "cve:candidate" in facts:
            add("vuln", "vuln_scan", {"target": host.address},
                "CVE candidate", cost=4)
        vendor = next((fact.split("=", 1)[1] for fact in facts
                       if fact.startswith("device:vendor=") and "=" in fact), "")
        model = next((fact.split("=", 1)[1] for fact in facts
                      if fact.startswith("device:model=") and "=" in fact), "")
        if vendor or model:
            add("exploit-search", "exploit_search",
                {"query": " ".join(part for part in (vendor, model) if part)},
                "offline Exploit-DB lookup for this vendor", cost=1, noise="none")

        # unknown host: keep gathering, but bounded
        if not host.facts:
            add("identify", "net_scan",
                {"target": host.address, "depth": "services"}, "no facts yet", cost=2)

        if added:
            # cheap, quiet, evidence-backed first
            added.sort(key=lambda hyp: (hyp.cost, {"none": 0, "low": 1,
                                                   "medium": 2, "high": 3}[hyp.noise]))
            self.state.hypotheses.extend(added)
            if host.state == "exhausted":
                host.state = "profiled"
            self._progress(f"+{len(added)} hypothesis/es on {host.address}")
            result.add("hypotheses", True,
                       f"+{len(added)} on {host.address}: "
                       + ", ".join(hyp.vector for hyp in added[:4]))
        pending = [hyp for hyp in self.state.hypotheses
                   if hyp.host == host.address and hyp.state == "pending"]
        return bool(pending)

    def _next_hypothesis(self, host: HostState, result) -> Hypothesis | None:
        pending = [hyp for hyp in self.state.hypotheses
                   if hyp.host == host.address and hyp.state == "pending"]
        if not pending:
            return None
        # a specific door (login, credential, CVE) beats a broad template: the
        # template is a fallback when no rule names a way in
        pending.sort(key=lambda hyp: (hyp.vector == "template", hyp.cost,
                                      hyp.noise != "low"))
        return pending[0]

    def _fingerprint(self, host: str, action: str, args: dict, facts: set[str]) -> str:
        """A stable identity for an attempt.

        Deliberately does NOT include the fact set: a scan that adds one banner
        would otherwise make the same failed login look like a new idea and the
        campaign would retry it forever. New evidence creates new hypotheses;
        it does not re-open old ones.
        """
        import hashlib

        material = json.dumps([host, action, sorted(args.items())], sort_keys=True)
        return hashlib.sha1(material.encode("utf-8", "replace")).hexdigest()[:16]

    def _attempt(self, host: HostState, hypothesis: Hypothesis, result) -> None:
        self.state.phase = "attempt"
        hypothesis.state = "running"
        host.attempts += 1
        self.state.total_attempts += 1
        self._current.template = (hypothesis.args.get("template")
                                  if hypothesis.action.startswith("template:") else "")
        result.add("attempt", True,
                   f"{hypothesis.vector} on {host.address}"
                   + (f" — {hypothesis.evidence}" if hypothesis.evidence else ""))
        # Cap credential attempts per host across templates. Two web_crack
        # passes plus an explicit login can lock an appliance out for good.
        credential_tools = {"web_crack", "web_login", "cred_test", "validate_access"}
        template = None
        if hypothesis.action.startswith("template:"):
            template = planner.index().get(hypothesis.action.split(":", 1)[1])
        uses_credentials = hypothesis.action in credential_tools or (
            template is not None
            and any(step.tool in credential_tools for step in template.steps))
        if uses_credentials and host.credential_attempts >= 6:
            hypothesis.state = "deferred"
            hypothesis.result = "credential budget for this host is exhausted"
            self.state.attempts[hypothesis.fingerprint] = {
                "at": time.time(), "action": hypothesis.action,
                "host": host.address, "outcome": "deferred",
                "detail": hypothesis.result,
            }
            result.add("monitor", False, hypothesis.result)
            self.save()
            return
        before = set(self.ctx.facts)
        # make a long tool visible before it blocks the pass; without this the
        # pane sits on "hypotheses" for the whole nuclei run
        if self.ctx.on_event is not None:
            try:
                target = (hypothesis.args.get("target")
                          or hypothesis.args.get("url") or host.address)
                self.ctx.on_event(hypothesis.action, f"{target} · running")
            except Exception:  # noqa: BLE001
                pass
        self._think(f"{hypothesis.action} on {host.address} — {hypothesis.evidence[:120]}")
        try:
            if hypothesis.action in HIGH_BLAST:
                from . import approval as approval_mod

                if not approval_mod.is_auto():
                    outcome = "deferred"
                    detail = (f"{hypothesis.action} is high blast; /auto on to "
                              "allow it in this session")
                    hypothesis.result = detail
                    self.state.attempts[hypothesis.fingerprint] = {
                        "at": time.time(), "action": hypothesis.action,
                        "host": host.address, "outcome": "deferred",
                        "detail": detail,
                    }
                    hypothesis.state = "deferred"
                    result.add("monitor", False, detail)
                    result.add("learn", True, "deferred; no target action taken")
                    self.save()
                    return
            if hypothesis.action == "research":
                self._research(host, result, force=True)
                outcome = "validated"
                detail = "research dossier captured"
                host.researched = True
            elif hypothesis.action.startswith("template:"):
                template_id = hypothesis.action.split(":", 1)[1]
                template = planner.index().get(template_id)
                if template is None:
                    outcome, detail = "failed", f"template {template_id} disappeared"
                else:
                    plan = planner.render(template, host.address, host.facts,
                                          net=(self.ctx.scope.describe()
                                               if self.ctx.scope else ""))
                    report = executor.run(plan, self.ctx, host.facts)
                    detail = report.summary()[:200]
                    outcome = "validated" if report.succeeded else "failed"
                    # the plan's perceptor output is the campaign's memory too
                    self.ctx.facts |= set(report.facts or ())
                    self._sync_host_facts(host)
                    if report.facts:
                        self._progress(f"template {template.id}: +{len(report.facts)} fact(s)")
                    if report.succeeded:
                        self._progress(f"template {template.id} succeeded")
                    # a background job keeps running; the next pass reads it
                    for step in report.steps:
                        if getattr(step, "job", ""):
                            self._wait_job(step.job, result)
            else:
                output = self._tool(hypothesis.action, hypothesis.args, host=host.address)
                detail = output.splitlines()[0][:180] if output else "no output"
                outcome = self._judge(hypothesis, output, host)
                if outcome == "deferred":
                    detail = "high-blast action refused; /auto on to allow it"
                elif outcome == "failed" and output.upper().startswith("BLOCKED"):
                    outcome = "deferred"
        except Exception as exc:  # noqa: BLE001
            outcome, detail = "failed", f"{type(exc).__name__}: {exc}"
            self.ctx.log("campaign", detail[:200], ok=False)

        if uses_credentials:
            web_crack = hypothesis.action == "web_crack" or (
                template is not None
                and any(step.tool == "web_crack" for step in template.steps))
            host.credential_attempts += 3 if web_crack else 1
        hypothesis.result = detail
        self.ctx.last_output = detail
        self.state.attempts[hypothesis.fingerprint] = {
            "at": time.time(), "action": hypothesis.action,
            "host": host.address, "outcome": outcome, "detail": detail[:300],
        }
        if outcome == "validated":
            hypothesis.state = "validated"
            self._progress(f"{hypothesis.vector} validated on {host.address}")
            if (hypothesis.action == "exploit_run"
                    and hypothesis.args.get("check")
                    and "vulnerable" in detail.lower()):
                # verification passed; queue the actual exploit for the next pass
                self._queue(host, "msf-exploit", "exploit_run",
                            {"target": host.address,
                             "module": hypothesis.args.get("module", ""),
                             "check": False},
                            "verified vulnerable; fire the module")
            access = self._access_from(hypothesis, host)
            if access:
                host.access = access
                host.access_evidence = {
                    "tool": hypothesis.action,
                    "args": dict(hypothesis.args),
                    "command": str(getattr(self.ctx, "last_command", "") or ""),
                    "output": str(getattr(self.ctx, "last_output", "") or detail)[:3000],
                    "detail": detail[:1000],
                    "at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "session": self.ctx.session,
                    "hypothesis": hypothesis.id,
                    "confirm": _confirm_hint(host.address, access, {
                        "tool": hypothesis.action,
                    }),
                }
                host.state = "active"
                self._post_access(host)
        elif outcome == "deferred":
            hypothesis.state = "deferred"
        else:
            hypothesis.state = "failed"
            if not host.facts - before:
                pass
        result.add("monitor", outcome == "validated",
                   f"{outcome}: {detail}")
        result.add("learn", True,
                   f"{hypothesis.vector} {outcome}; "
                   f"{len(host.facts)} fact(s), {len(self.state.attempts)} attempt(s)")
        if outcome == "validated" and host.access:
            result.complete = bool(self._proof())
        self.save()

    def _judge(self, hypothesis: Hypothesis, output: str, host: HostState) -> str:
        low = str(output or "").lower()
        if not output or output.upper().startswith("BLOCKED"):
            return "deferred"
        if output.upper().startswith("ERROR"):
            return "failed"
        if hypothesis.action in ("web_login", "web_crack", "validate_access", "cred_test"):
            if "valid" in low or "authenticated" in low or "accepted" in low:
                return "validated"
            return "failed"
        if hypothesis.action in ("exploit_run",):
            negative = any(marker in low for marker in (
                "inconclusive", "not vulnerable", "no session", "no shell",
                "no matching", "failed"))
            opened = any(marker in low for marker in (
                "session opened", "meterpreter session", "command shell session",
                "shell session"))
            if not negative and (opened or "vulnerable" in low):
                return "validated"
            return "failed"
        if "credential:verified" in self.ctx.facts_for(host.address) \
                or "access:root" in self.ctx.facts_for(host.address) \
                or "access:admin" in self.ctx.facts_for(host.address):
            return "validated"
        # a scan that proved new facts is progress, not a win
        return "failed"

    def _access_from(self, hypothesis: Hypothesis, host: HostState) -> str:
        facts = self.ctx.facts_for(host.address)
        if "access:root" in facts:
            return "root"
        if "access:admin" in facts:
            return "admin"
        if "access:user" in facts or "credential:verified" in facts:
            return "user"
        return ""

    def _post_access(self, host: HostState) -> None:
        """Once access is real, queue the post-ex checks for that platform."""
        facts = self.ctx.facts_for(host.address)
        host.researched = False
        if "device:windows" in facts or "service:smb" in facts or "port:445" in facts:
            self._queue(host, "privesc", "privesc_scan",
                        {"target": host.address, "platform": "windows"},
                        "validate privilege on the foothold")
        elif any(fact.startswith("service:http") or fact == "port:80" for fact in facts):
            self._queue(host, "privesc", "privesc_scan",
                        {"target": host.address, "platform": "linux"},
                        "validate privilege on the foothold")
        self._queue(host, "reuse", "validate_access",
                    {"target": host.address, "vector": "smb"},
                    "reuse the credential")

    def _queue(self, host: HostState, vector: str, action: str, args: dict,
               evidence: str) -> None:
        fingerprint = self._fingerprint(host.address, action, args, host.facts)
        if fingerprint in self.state.attempts:
            return
        if any(hyp.fingerprint == fingerprint for hyp in self.state.hypotheses):
            return
        self.state.hypotheses.append(Hypothesis(
            id=f"{host.address}-{len(self.state.hypotheses) + 1}",
            host=host.address, vector=vector, action=action, args=args,
            evidence=evidence, cost=3, noise="high", fingerprint=fingerprint))

    # ----------------------------------------------------------- strategist
    def _strategist(self, host: HostState, result) -> None:
        """One model call when the deterministic queue is empty.

        It gets the dossier and a tool allowlist; it cannot run anything. The
        hypotheses it returns are ordinary queue entries, so every safety rail
        and every fingerprint still applies.
        """
        from . import strategist

        host.strategist_done = True
        if not strategist.available():
            return
        self.state.phase = "strategy"
        result.add("strategy", True, "asking the model for the next hypothesis")
        try:
            rows, reasoning = strategist.propose(self.mode, host, host.facts,
                                                 self.state)
        except Exception as exc:  # noqa: BLE001
            result.add("strategy", False, f"{type(exc).__name__}: {exc}")
            return
        if reasoning:
            self._think(f"strategist: {reasoning[:300]}")
        added = 0
        for row in rows:
            fingerprint = self._fingerprint(host.address, row["tool"], row["args"],
                                            host.facts)
            if fingerprint in self.state.attempts:
                continue
            self.state.hypotheses.append(Hypothesis(
                id=f"{host.address}-s{len(self.state.hypotheses) + 1}",
                host=host.address,
                vector=f"strategy-{row['vector']}"[:40],
                action=row["tool"],
                args=row["args"],
                evidence=f"strategist: {row.get('why', '')}"[:220],
                cost=3, noise="medium",
                fingerprint=fingerprint,
            ))
            added += 1
        result.add("strategy", added > 0,
                   f"{added} hypothesis/es from the strategist"
                   + (f" · {reasoning[:100]}" if reasoning else ""))
        if added:
            self._progress(f"strategist +{added}")
            if host.state == "exhausted":
                host.state = "profiled"
        else:
            # model timed out or had nothing. Do not let one slow reply end the
            # campaign: queue the deterministic next-best probes instead.
            if self._has_web(host):
                self._queue(host, "fallback-web-scan", "vuln_scan",
                            {"target": host.address,
                             "tags": "cve,default-login",
                             "severity": "medium,high"},
                            "strategist unavailable; CVE pass")
                self._queue(host, "fallback-http", "http_probe",
                            {"url": self._url(host)},
                            "strategist unavailable; re-read the console")
            vendor = next((fact.split("=", 1)[1] for fact in host.facts
                           if fact.startswith("device:vendor=") and "=" in fact), "")
            if vendor:
                self._queue(host, "fallback-exploit-search", "exploit_search",
                            {"query": vendor}, "strategist unavailable; offline search")
            if host.state == "exhausted":
                host.state = "profiled"
        self.save()

    # ------------------------------------------------------------- research
    def _research(self, host: HostState, result, force: bool = False) -> None:
        if host.researched and not force:
            return
        if os.environ.get("TERANOVA_NO_RESEARCH", "").strip().lower() in (
                "1", "true", "yes"):
            host.researched = True
            return
        self.state.phase = "research"
        result.add("research", True,
                   f"dossier for {host.address}: web + NVD + Exploit-DB + Metasploit")
        try:
            dossier = research.dossier(host.address, host.facts, refresh=force)
        except Exception as exc:  # noqa: BLE001
            result.add("research", False, f"{type(exc).__name__}: {exc}")
            host.researched = True
            return
        host.researched = True
        host.research_subject = dossier.subject
        self._researched_this_pass = True
        if dossier.subject:
            self._think(f"research · {dossier.subject} · "
                        f"{len(dossier.credentials)} credential(s), "
                        f"{len(dossier.cves)} CVE(s), {len(dossier.exploits)} exploit(s)")
        if dossier.credentials:
            self.ctx.research_credentials = list(dict.fromkeys(
                list(getattr(self.ctx, "research_credentials", ()) or ())
                + dossier.credentials))[:8]
            self._progress(f"research {dossier.subject}: {len(dossier.credentials)} credential(s)")
            if self._has_web(host):
                self._queue(host, "research-login", "web_login",
                            {"url": self._url(host)},
                            "credentials from research")
            elif any(fact in host.facts for fact in ("port:22", "port:23")):
                self._queue(host, "research-cred", "cred_test",
                            {"target": host.address}, "credentials from research")
        if dossier.cves:
            self.ctx.facts |= dossier.facts()
            for cve in dossier.cves[:4]:
                self.ctx.facts.add(f"cve:{cve['id']}")
            self._progress(f"research {dossier.subject}: {len(dossier.cves)} CVE(s)")
            self._queue(host, "cve", "vuln_scan",
                        {"target": host.address, "tags": "cve",
                         "severity": "medium,high"},
                        "CVE from research")
        if dossier.exploits:
            self._queue(host, "exploit", "exploit_search",
                        {"query": dossier.subject}, "exploit from research")
        for module in dossier.msf[:3]:
            # check=true first: verify without firing a payload
            self._queue(host, "msf-check", "exploit_run",
                        {"target": host.address, "module": module,
                         "check": True},
                        f"Metasploit candidate: {module}")
        result.add("research", bool(dossier.subject),
                   (f"{dossier.subject}: {len(dossier.credentials)} cred, "
                    f"{len(dossier.cves)} cve, {len(dossier.exploits)} exploit")
                   if dossier.subject else "no identity to research")
        self.save()

    def _escalate_if_stalled(self, result) -> None:
        streak = self.state.no_progress
        if streak >= STALL_STOP:
            self.state.stop_reason = f"no progress after {streak} attempts"
            result.add("stall", False, self.state.stop_reason)
            result.stop = True
            result.summary = self.state.stop_reason
            return
        if streak >= STALL_RESEARCH:
            host = self._choose_host(result)
            if host is not None and not host.researched:
                self._research(host, result, force=True)
                self._hypotheses(host, result)
            return
        if streak >= STALL_BACKTRACK:
            # park the host that is spinning and move to another
            spinning = sorted(self.state.hosts.values(),
                              key=lambda host: host.attempts, reverse=True)
            if spinning:
                spinning[0].state = "parked"
                result.add("backtrack", True, f"parked {spinning[0].address}; trying another host")
        # every pass that changed nothing increments the streak
        if not result.asset_changed and not result.exploration_changed:
            self.state.no_progress += 1

    def _backtrack(self, result) -> None:
        available = [host for host in self.state.hosts.values()
                     if host.state not in ("exhausted", "parked")]
        if available:
            return
        # everything tried: allow a parked host one more pass if research has
        # arrived since it was parked
        if self._researched_this_pass or getattr(self.ctx, "research_credentials", []):
            for host in self.state.hosts.values():
                if host.state == "parked":
                    host.state = "profiled"
                    result.add("backtrack", True, f"reopened {host.address} after research")
                    return
        result.add("backtrack", False, "every host is exhausted")
        self.state.stop_reason = "every host exhausted"

    def _exhaust(self, host: HostState, result) -> None:
        host.state = "exhausted"
        result.add("advance", True, f"{host.address} exhausted; moving on")

    # -------------------------------------------------------------- outcome
    def _proof(self) -> str:
        try:
            proof = self.mode._proof() if hasattr(self.mode, "_proof") else ""
        except Exception:  # noqa: BLE001
            proof = ""
        if proof:
            return str(proof)
        # A host.access string is only a claim. It must carry the command and
        # output that proved it; otherwise it is not proof and the campaign
        # continues rather than reporting a false win.
        for host in self.state.hosts.values():
            if host.access and host.access_evidence:
                return f"{host.access} access on {host.address}"
        return ""

    def _proof_evidence(self) -> list[str]:
        out: list[str] = []
        try:
            proof = self.mode._proof() if hasattr(self.mode, "_proof") else ""
        except Exception:  # noqa: BLE001
            proof = ""
        if proof:
            out.append(str(proof))
        for host in self.state.hosts.values():
            evidence = host.access_evidence or {}
            if not evidence:
                continue
            out.append(
                f"{host.access or 'access'} on {host.address} via {evidence.get('tool', '?')} "
                f"at {evidence.get('at', '?')}")
            command = str(evidence.get("command") or "").strip()
            if command:
                out.append(f"command: {command[:500]}")
            output = " ".join(str(evidence.get("output") or "").split())
            if output:
                out.append(f"observed: {output[:700]}")
            out.append("confirm: " + _confirm_hint(host.address, host.access, evidence))
        return out

    def _prove(self, proof: str) -> None:
        try:
            self.mode._prove_goal(proof)
        except Exception:  # noqa: BLE001
            pass

    def _wait_job(self, job_id: str, result) -> None:
        job = jobs.get(job_id)
        if job is None:
            return
        waited = 0
        while job.status == "running" and waited < JOB_WAIT:
            time.sleep(2)
            waited += 2
            job = jobs.refresh(job)
            if self.ctx.on_event is not None and waited % 20 == 0:
                try:
                    self.ctx.on_event("job_status", f"{job.id} running {waited}s")
                except Exception:  # noqa: BLE001
                    pass
        result.add("monitor", job.status != "running",
                   f"job {job.id} {job.status}" + (f" after {waited}s" if waited else ""))

    def _recap(self, result) -> str:
        hosts = len(self.state.hosts)
        pending = len([hyp for hyp in self.state.hypotheses if hyp.state == "pending"])
        access = sum(1 for host in self.state.hosts.values() if host.access)
        if result.complete:
            return f"Objective proven. {access} host(s) with access, {hosts} in scope."
        return (f"Pass {self.index}: {hosts} host(s), {access} with access, "
                f"{pending} hypothesis/es pending, {len(self.state.attempts)} attempt(s) "
                f"total. {result.summary or ''}").strip()


def _confirm_hint(address: str, access: str, evidence: dict) -> str:
    tool = str(evidence.get("tool") or "")
    if "ssh" in tool:
        return (f"ssh to {address} with the recorded credential and run 'id' "
                "(expect uid=0 for root) or 'whoami /priv' on Windows")
    if "smb" in tool or "win" in tool:
        return (f"run nxc smb {address} -u <user> -p <pass> and check 'Pwn3d!', "
                "or smbclient //<host>/<share> -U <user>")
    if "web" in tool or "login" in tool:
        return (f"open https://{address}/ in a private browser window, log in "
                "with the recorded credential, and open a protected page; "
                "the session cookie or dashboard is the proof")
    if "exploit" in tool:
        return ("open msfconsole, use the recorded module, set RHOSTS=" + address
                + ", run check; a real session must be visible in 'sessions -l' "
                "and 'sessions -i <id>' must run 'id'/'whoami'")
    return "re-run the recorded tool against the host and compare the output"


__all__ = ["Campaign", "HostState", "Hypothesis", "State"]
