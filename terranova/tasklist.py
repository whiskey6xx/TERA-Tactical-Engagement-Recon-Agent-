"""The shared todolist — the mechanism that makes the agent persistent.

This is the single most important idea borrowed from ARTEX. Their planner is
event-driven and **woken as a brand-new session every round**, so it cannot
remember an attack chain in context. What it remembers instead is a
*todolist that persists per task*, with prerequisites between steps. Each
round it dispatches only the next steps whose prerequisites are satisfied.

For a 9B on a Deck that mechanism is not a nicety, it is the whole game:
context is gone between iterations, so the plan has to live on disk.

The todolist is stored twice, deliberately:

    vault/tasks/<task>/todolist.json   machine state (authoritative)
    vault/tasks/<task>/todolist.md     human/Obsidian view (derived)

A run can be stopped at any point and resumed later: `--resume` picks up the
frontier where it left off. That is what "persistent" means here — not
persistence on the target, which this tool deliberately does not implement.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

from . import config, vault

# "exploit", "domain" and "loot" are reserved: nothing schedules them today, and
# suggest_call has no mapping for them, so they would be undispatchable if they
# ever were emitted. The kinds actually produced are the rest.
KINDS = ("recon", "enum", "assess", "exploit", "escalate", "privesc", "lateral",
         "domain", "loot", "report")
STATUSES = ("pending", "ready", "running", "done", "blocked", "skipped")


def task_dir(task: str) -> str:
    return f"sessions/_system/tasks/{vault.slug(task)}"


# ports worth spending a model step on, most interesting first
_INTERESTING_PORTS = (80, 443, 8080, 8443, 22, 445, 139, 21, 23, 3389, 5900, 9100)


def _service_rank(service) -> tuple[int, int]:
    try:
        port = int(service.meta.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if port in _INTERESTING_PORTS:
        return (0, _INTERESTING_PORTS.index(port))
    return (1, port)


@dataclass
class Step:
    key: str
    kind: str
    title: str
    intent: str
    status: str = "pending"
    depends_on: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)
    evidence: str = ""
    attempts: int = 0

    # A prerequisite is settled when it finished successfully OR was blocked.
    # Waiting on a blocked step froze the entire ladder: web: blocked, so the
    # crack: and auth: steps that depend on it could never become ready, and
    # the run quit with both of them untouched.
    SETTLED = ("done", "blocked")

    def ready(self, statuses: dict[str, str]) -> bool:
        if self.status not in ("pending", "ready"):
            return False
        return all(statuses.get(dep) in self.SETTLED for dep in self.depends_on)


class TaskList:
    """Dependency-ordered plan for one task."""

    def __init__(self, task: str, objective: str = "", base: str = ""):
        self.task = vault.slug(task)
        self.objective = objective
        self.steps: dict[str, Step] = {}
        self.history: list[str] = []
        self.base = base                 # vault-relative dir, '' = legacy tasks/

    # ---- persistence ---------------------------------------------------
    @property
    def _folder_rel(self) -> str:
        return self.base or task_dir(self.task)

    @property
    def _json_rel(self) -> str:
        return f"{self._folder_rel}/todolist.json"

    @property
    def _md_rel(self) -> str:
        return f"{self._folder_rel}/todolist.md"

    @classmethod
    def load(cls, task: str, base: str = "") -> "TaskList":
        instance = cls(task, base=base)
        note = vault.read(instance._json_rel)
        if note is None:
            return instance
        try:
            data = json.loads(note.body.strip().strip("`").removeprefix("json").strip())
        except (json.JSONDecodeError, ValueError):
            return instance
        instance.objective = data.get("objective", "")
        instance.history = list(data.get("history", []))
        for raw in data.get("steps", []):
            try:
                step = Step(**{k: v for k, v in raw.items() if k in Step.__dataclass_fields__})
            except TypeError:
                continue
            instance.steps[step.key] = step
        return instance

    def save(self) -> None:
        payload = {
            "task": self.task,
            "objective": self.objective,
            "steps": [asdict(step) for step in self.steps.values()],
            "history": self.history[-200:],
        }
        body = "```json\n" + json.dumps(payload, indent=2) + "\n```"
        self._refresh_statuses()
        vault.write(
            self._json_rel,
            {
                "type": "tasklist",
                "title": f"Todolist {self.task}",
                "task": self.task,
                "objective": self.objective,
                "updated": vault.now_iso(),
                "tags": ["tasklist"],
            },
            body,
        )
        vault.write(
            self._md_rel,
            {
                "type": "tasklist_view",
                "title": f"Plan {self.task}",
                "task": self.task,
                "updated": vault.now_iso(),
                "tags": ["plan"],
            },
            self.render(),
        )

    # ---- queries -------------------------------------------------------
    def _statuses(self) -> dict[str, str]:
        return {key: step.status for key, step in self.steps.items()}

    def _refresh_statuses(self) -> None:
        statuses = self._statuses()
        for step in self.steps.values():
            if step.status == "pending" and step.ready(statuses):
                step.status = "ready"

    def frontier(self) -> list[Step]:
        """Steps whose prerequisites are done, in insertion order.

        The report sorts last regardless of when it was created: it is the
        terminal step, and filing it before the attack steps exist is how a run
        wrote its report at iteration two.
        """
        self._refresh_statuses()
        order = {key: index for index, key in enumerate(self.steps)}
        ready = [step for step in self.steps.values() if step.status == "ready"]
        return sorted(
            ready,
            key=lambda step: (step.kind == "report", order.get(step.key, 0)),
        )

    def next_step(self) -> Step | None:
        frontier = self.frontier()
        return frontier[0] if frontier else None

    def pending(self) -> list[Step]:
        return [step for step in self.steps.values() if step.status in ("pending", "ready", "running")]

    def finished(self) -> bool:
        return not self.pending()

    def counts(self) -> str:
        buckets: dict[str, int] = {}
        for step in self.steps.values():
            buckets[step.status] = buckets.get(step.status, 0) + 1
        return " ".join(f"{name}={count}" for name, count in sorted(buckets.items()))

    # ---- mutation ------------------------------------------------------
    def add(
        self,
        key: str,
        kind: str,
        title: str,
        intent: str,
        depends_on: list[str] | None = None,
        assets: list[str] | None = None,
    ) -> Step | None:
        if key in self.steps:
            return None
        step = Step(
            key=key,
            kind=kind if kind in KINDS else "assess",
            title=title,
            intent=intent,
            depends_on=list(depends_on or []),
            assets=list(assets or []),
        )
        self.steps[key] = step
        return step

    def claim(self, key: str) -> Step | None:
        step = self.steps.get(key)
        if step is None:
            return None
        step.status = "running"
        step.attempts += 1
        return step

    # a blocked step is permanent unless the reason was only "nothing happened"
    TRANSIENT = (
        "no action taken",
        "step limit",
        "cancelled",
        "quiescent",
        "turn ceiling",
    )

    def release_transient(self) -> int:
        """Re-open steps that were blocked for a transient reason.

        A run that dies before acting leaves its step blocked; without this the
        next run finds an empty frontier and immediately quiesces, which looks
        exactly like the agent giving up.
        """
        reopened = 0
        for step in self.steps.values():
            if step.status != "blocked":
                continue
            reason = (step.evidence or "").lower()
            if any(marker in reason for marker in self.TRANSIENT):
                step.status = "pending"
                step.attempts = 0
                reopened += 1
        return reopened

    def release(self, key: str) -> None:
        """Put a step back in the queue and count the attempt.

        The counter is what eventually blocks a step that keeps doing nothing;
        without incrementing it the retry ceiling never arrived.
        """
        step = self.steps.get(key)
        if step is None:
            return
        if step.status in ("running", "ready", "pending"):
            step.attempts += 1
            step.status = "pending"

    def complete(self, key: str, evidence: str = "") -> None:
        step = self.steps.get(key)
        if step is None:
            return
        step.status = "done"
        step.evidence = evidence[:300]
        self.history.append(f"done {key}: {evidence[:120]}")

    def block(self, key: str, reason: str = "") -> None:
        step = self.steps.get(key)
        if step is None:
            return
        step.status = "blocked"
        step.evidence = reason[:300]
        self.history.append(f"blocked {key}: {reason[:120]}")

    def skip(self, key: str, reason: str = "") -> None:
        step = self.steps.get(key)
        if step is None:
            return
        step.status = "skipped"
        step.evidence = reason[:300]

    # ---- rendering -----------------------------------------------------
    def render(self) -> str:
        self._refresh_statuses()
        lines = [f"# Plan — {self.task}", "", "## Summary", ""]
        if self.objective:
            lines.append(f"- objective: {self.objective}")
        lines.append(f"- progress: {self.counts()}")
        lines += ["", "## Steps", ""]
        for step in self.steps.values():
            mark = {"done": "x", "running": "~", "blocked": "!", "skipped": "-"}.get(step.status, " ")
            deps = f" (after {', '.join(step.depends_on)})" if step.depends_on else ""
            lines.append(f"- [{mark}] **{step.key}** — {step.title}{deps}")
            if step.evidence:
                lines.append(f"      {step.evidence}")
        if self.history:
            lines += ["", "## History", ""] + [f"- {item}" for item in self.history[-25:]]
        return "\n".join(lines)


# --------------------------------------------------------------------------
# the deterministic planner (ARTEX's planner, minus the LLM call)
# --------------------------------------------------------------------------
def reconcile(task_list: TaskList, objective: str = "", facts: set[str] | None = None) -> int:
    """Grow the todolist to match what the asset tree now knows.

    ARTEX spends a planner LLM call per wake-up to decide what to dispatch.
    Here the *structure* of the work is derivable from the asset tree, so it
    is derived — free. The model is only asked to choose among the few steps
    that are ready, which is a decision a 9B can actually make.
    """
    from . import tree

    added = 0
    if objective:
        task_list.objective = objective

    if "recon" not in task_list.steps:
        if task_list.add(
            "recon",
            "recon",
            "Discover live hosts",
            "Run net_scan with depth='discover' on the focused target. If no focus "
            "is set, use the engagement subnet.",
        ):
            added += 1

    hosts = tree.hosts()
    if not hosts:
        return added + _ensure_report(task_list)

    # Never redo work the asset tree already records. If hosts exist, recon is
    # satisfied; if a host already has ports, its enumeration is satisfied.
    # Without this the planner spends the first two model steps re-discovering
    # what the last run already proved.
    recon = task_list.steps.get("recon")
    if recon is not None and recon.status in ("pending", "ready"):
        task_list.complete("recon", f"{len(hosts)} host(s) already in the asset tree")

    for host in hosts:
        ip = host.title
        enum_key = f"enum:{ip}"
        if task_list.add(
            enum_key,
            "enum",
            f"Enumerate {ip}",
            f"Run net_scan on {ip} with depth='ports' to find open services.",
            depends_on=["recon"],
            assets=[host.path.stem],
        ):
            added += 1
        known = task_list.steps.get(enum_key)
        if known is not None and known.status in ("pending", "ready") and host.meta.get("ports"):
            task_list.complete(enum_key, f"ports already known: {host.meta.get('ports')}")

        # One assessment per host, not per open port. A printer with eight
        # services should cost one iteration, not eight: the ladder exists to
        # prove access, not to audit every banner.
        services = [
            service for service in tree.services()
            if str(service.meta.get("host", "")) == ip
        ]
        if services:
            ordered = sorted(services, key=_service_rank)
            summary = ", ".join(
                f"{service.meta.get('port')}/{service.meta.get('service') or '?'}"
                for service in ordered[:6]
            )
            if len(ordered) > 6:
                summary += f" (+{len(ordered) - 6} more)"
            if task_list.add(
                f"assess:{ip}",
                "assess",
                f"Assess {ip}",
                f"{ip} exposes {summary}. Form one hypothesis about the most "
                "promising service, test it with one command, record the verdict.",
                depends_on=[enum_key],
                assets=[host.path.stem] + [service.path.stem for service in ordered],
            ):
                added += 1

            # One probe is not an assessment. Derive the work that actually
            # attacks what was found, or the plan collapses to "report" the
            # moment a port answers.
            ports = {int(service.meta.get("port") or 0) for service in ordered}

            # ATTACK MODE IS TEMPLATE-DRIVEN. Every host gets exactly one
            # attack step: run the plan that fits it. Which plan that is, is
            # decided by planner.choose from the facts, and re-decided on each
            # attempt; the plan does not carry a list of commands to try.
            host_facts = set(facts or ()) | {f"port:{port}" for port in ports}
            host_facts |= {f"service:{hint}" for port in ports if (hint := _PORT_HINT.get(port))}
            try:
                from . import profile as profile_mod
                kind = profile_mod.classify(host_facts).kind
            except Exception:  # noqa: BLE001
                kind = "unknown"

            if task_list.add(
                f"engage:{ip}", "assess", f"Run an attack plan against {ip}",
                f"{ip} reads as {kind}. The template that fits is rendered with "
                "this target and run end to end by the container. If it does not "
                "succeed, the next fitting template is tried.",
                depends_on=[f"assess:{ip}"], assets=[host.path.stem],
            ):
                added += 1

    for credential in tree.credentials():
        key = f"escalate:{credential.path.stem}"
        # Reusing a credential is only meaningful on hosts already enumerated.
        known = [str(host) for host in (credential.meta.get("hosts") or [])]
        deps = [f"enum:{host}" for host in known if f"enum:{host}" in task_list.steps]
        task_list.add(
            key,
            "escalate",
            f"Reuse access from {credential.title}",
            f"Try the access recorded in {credential.title} against other in-scope hosts.",
            depends_on=deps,
            assets=[credential.path.stem],
        )

    # The attack-path engine turns "get to root" into concrete, ordered work.
    try:
        from . import attackpath

        for kind, title, intent, assets in attackpath.objective_step_ideas():
            # A lateral/privesc move on a host is only meaningful once that host
            # has been enumerated, so derive the prerequisite instead of
            # dispatching it the moment a credential appears.
            deps = [
                f"enum:{asset.removeprefix('host-')}"
                for asset in assets
                if asset.startswith("host-")
            ]
            deps = [dep for dep in deps if dep in task_list.steps]
            key = f"{kind}:{vault.slug(title, 44)}"
            if task_list.add(key, kind, title, intent, depends_on=deps, assets=assets):
                added += 1
    except Exception:
        pass

    added += _ensure_report(task_list)
    return added



_PORT_HINT = {
    22: "ssh", 80: "http", 161: "snmp", 443: "https", 445: "smb",
    3389: "rdp", 5985: "winrm", 548: "afp", 2049: "nfs", 6379: "redis",
    2375: "docker", 9200: "elasticsearch", 389: "ldap",
}


def _ensure_report(task_list: "TaskList") -> int:
    """The report is the terminal step: it must exist whatever was found.

    Without it a run whose only step blocks has an empty plan and quiesces with
    no report written at all - the operator gets nothing.
    """
    if not task_list.steps:
        return 0
    existing = task_list.steps.get("report")
    if existing is not None:
        # Recomputed, not pruned. Steps are added as the plan grows, and a
        # snapshot taken at creation made the report wait only on whatever
        # existed then - so it ran at iteration 2, before any attack step.
        # A settled step (done or blocked) is not outstanding.
        existing.depends_on = [
            key for key, step in task_list.steps.items()
            if key != "report" and step.status not in ("done", "blocked")
        ]
        return 0
    # wait on every other step; reconcile prunes the ones that settle (done or
    # blocked) so the report becomes ready exactly when nothing else can move
    assess_keys = [key for key in task_list.steps if key != "report"]
    added = task_list.add(
        "report",
        "report",
        "Summarise findings",
        "Write a findings note to kb/findings.md summarising what was proven and "
        "what remains unproven, then finish.",
        depends_on=assess_keys,
    )
    return 1 if added else 0


# "192.168,1,1" happens: a handheld keyboard or an IME turns the dots into
# commas, and the model then reads an address that does not exist.
_COMMA_IP = __import__("re").compile(r"\b(\d{1,3})[.,](\d{1,3})[.,](\d{1,3})[.,](\d{1,3})\b")


def seed_objective(objective: str) -> str:
    """Normalise an operator objective into a short planning goal."""
    text = " ".join((objective or "").strip().split())
    text = _COMMA_IP.sub(r"\1.\2.\3.\4", text)
    return text[:200] or "map the in-scope network and escalate to the highest privilege available"


__all__ = ["KINDS", "STATUSES", "Step", "TaskList", "reconcile", "seed_objective", "task_dir"]


# ---------------------------------------------------------------------------
# Deterministic dispatch
#
# A 9B picks the wrong tool and invents arguments when it is offered a wide
# menu: it scanned the /24 while the focus was one host, and passed a flag that
# does not exist. So the planner computes the call and the model only has to
# confirm it. This is the "router" pattern from the local-model literature.
# ---------------------------------------------------------------------------

def suggest_call(step, scope=None) -> tuple[str, dict] | None:
    """The concrete call a step wants, or None if it needs the model to choose."""
    key = step.key or ""
    kind = step.kind or ""
    target = ""
    if ":" in key:
        target = key.split(":", 1)[1]

    focus = ""
    if scope is not None and getattr(scope, "focus", None):
        focus = str(list(scope.focus)[0])

    if kind == "recon":
        return ("net_scan", {"target": focus or target or "auto", "depth": "discover"})

    if kind == "enum":
        return ("net_scan", {"target": target, "depth": "ports"})

    if kind == "assess" and key.startswith("assess:"):
        return ("http_probe", {"url": _url_for(target)})

    if key.startswith("engage:"):
        # one plan, executed end to end by the container
        return ("engage", {"target": target})

    if key.startswith("escalate:cred-"):
        # reuse a credential we already hold: test it on the host it came from
        from . import tree as _tree
        stem = key.split("escalate:", 1)[1]
        for note in _tree.credentials():
            if note.path.stem == stem:
                meta = note.meta or {}
                host = str(meta.get("host") or (meta.get("hosts") or [""])[0])
                vector = str(meta.get("vector") or "ssh").lower()
                service = "smb" if vector in ("smb", "winrm") else vector
                if not host and scope is not None and getattr(scope, "focus", None):
                    host = str(list(scope.focus)[0]).split("/")[0]
                if host:
                    args = {"target": host, "service": service}
                    if meta.get("principal"):
                        args["username"] = str(meta["principal"])
                    return ("cred_test", args)
        return None

    if kind == "lateral" or key.startswith("lateral:"):
        # "does this credential reach that host over that vector"
        import re as _re
        host_match = _re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", key)
        target_host = host_match.group(1) if host_match else target
        service = "ssh"
        for vector in ("ssh", "smb", "winrm", "rdp", "ldap"):
            if vector in key.lower():
                service = "smb" if vector in ("smb", "winrm") else vector
                break
        return ("cred_test", {"target": target_host, "service": service})

    if key.startswith("privesc:") or kind == "privesc":
        # the key may embed the host inside a longer phrase, so pull the IP out
        import re as _re
        match = _re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", key)
        host = match.group(1) if match else target
        return ("privesc_scan", {"target": host, "platform": _platform_for(host)})

    if kind == "report":
        return None          # prose, the model writes it

    # Fallback to the catalogue: an unrecognised step still gets a real action
    # rather than nothing, and the catalogue is where new coverage is added.
    from . import actions as actions_mod

    action = actions_mod.for_step(key, kind)
    if action is not None:
        if "url" in action.tool or action.tool in ("web_scan", "web_crack"):
            return (action.tool, {"target": _url_for(target)})
        return (action.tool, {"target": target} if target else {})
    return None


def _platform_for(host: str) -> str:
    """Guess the OS from the services we recorded, defaulting to Linux."""
    from . import tree

    ports = set()
    for note in tree.services():
        meta = note.meta or {}
        if str(meta.get("host", "")) == host and meta.get("port"):
            try:
                ports.add(int(meta["port"]))
            except (TypeError, ValueError):
                continue
    if 548 in ports:                      # AFP only ships on macOS
        return "macos"
    if ports & {445, 3389, 5985, 5986, 135}:
        return "windows"
    return "linux"


def _url_for(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return target
    return f"https://{target}/"
