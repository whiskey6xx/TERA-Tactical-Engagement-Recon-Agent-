"""One attack iteration: the whole workflow, run end to end.

The unit of work in attack mode is not a single decision, it is a pass:

    1. recon          gather what is missing (not what we already know)
    2. pick           choose the base template that fits the facts
    3. compose        render it with the target; add what the vault remembers
    4. execute        run the plan in the container
    5. monitor        read what came back
    6. graphs         record the attempt, anchored to the assets it touched
    7. review         turn output into facts and milestones
    8. improve        if it failed, say what to do differently next pass
    9. completion     if the objective is proven, finish and report

The next iteration starts from the facts and the failures this one produced, so
it does not redo reconnaissance it already has and does not retry a plan that
has already failed.

Stop conditions are the only two that exist: the objective is proven, or the
iteration budget is gone. A model saying "done" is neither.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import executor, graph, percept, planner, profile, tree

# after this many failed passes, going and looking something up is warranted
RESEARCH_AFTER = 2


@dataclass
class Exploration:
    """What the exploration tree already knows about this engagement.

    This is the ARTEX mechanism: the tree is not a log, it is the memory the
    next plan is built from. Tried plans, the steps that failed, and the facts
    already proven all come from it, so a later iteration (or a later run)
    starts where the last one finished instead of from nothing.
    """

    tried: set[str] = field(default_factory=set)
    facts: set[str] = field(default_factory=set)
    failed_steps: set[str] = field(default_factory=set)
    hints: list[str] = field(default_factory=list)
    intents: int = 0

    def describe(self) -> str:
        return (f"{self.intents} attempt(s), {len(self.facts)} fact(s), "
                f"{len(self.tried)} plan(s) tried, {len(self.failed_steps)} "
                f"step(s) known to fail")


@dataclass
class Stage:
    name: str
    ok: bool
    detail: str = ""
    output: str = ""

    def line(self) -> str:
        return f"{self.name:<9} {'ok  ' if self.ok else 'FAIL'} {self.detail[:96]}"


@dataclass
class Iteration:
    index: int
    stages: list[Stage] = field(default_factory=list)
    template: str = ""
    complete: bool = False
    summary: str = ""
    failed: bool = False
    next_template: str = ""
    stalled: bool = False        # nothing new could be attempted this pass
    recap: str = ""              # the operator-facing end-of-iteration summary
    evidence: list[str] = field(default_factory=list)  # exact proof for a win
    target: str = ""             # the host this pass was about
    asset_revision: int = 0      # asset graph revision at the end of the pass
    exploration_revision: int = 0  # exploration node count at the end of the pass
    asset_changed: bool = False    # bounce: did the asset graph move this pass?
    exploration_changed: bool = False
    bounced: dict = field(default_factory=dict)   # the last bounce receipt
    stop: bool = False               # a campaign says "stop with a report"
    on_stage: object = None          # set by the workflow: receives each Stage

    def add(self, name: str, ok: bool, detail: str = "", output: str = "") -> Stage:
        stage = Stage(name, ok, detail, output)
        self.stages.append(stage)
        if self.on_stage is not None:
            try:
                self.on_stage(stage)
            except Exception:  # noqa: BLE001
                pass
        return stage

    def describe(self) -> str:
        return "\n".join(stage.line() for stage in self.stages)


def _fact_value(facts, prefix):
    for fact in facts:
        if fact.startswith(prefix + "="):
            return fact.split("=", 1)[1]
    return ""


class AttackWorkflow:
    """Runs one full iteration against the engagement."""

    def __init__(self, mode, ctx, echo=None, report=None):
        self.mode = mode
        self.ctx = ctx
        self._echo = echo or (lambda _text: None)
        # report(stage) is called as each stage finishes, for the live feed
        self._report = report or (lambda _stage: None)
        self._iteration = 0
        self._fresh_look = True    # one re-sweep per run, even if assets exist
        self._reviews = 0          # goal reviews after a quiet pass (max 2)
        self._rotations = 0        # MAC changes this run, capped when isolated
        self._focus_assets: list[str] = []
        self._last_bounce: dict = {}
        self._radio_facts()
        self.started = time.time()
        from .debounce import Debouncer

        self.graph_watch = Debouncer()

    # ------------------------------------------------------------------ run
    def run(self, index: int) -> Iteration:
        """One pass, then the bounce check that decides whether to continue.

        ARTEX's debounce: the pass is a burst of graph writes; the loop only
        moves on while the asset or exploration graph changed during it. A quiet
        pass is the debounced state and the caller ends the run.
        """
        def _revision() -> tuple[int, int]:
            try:
                return tree.revision(), graph.size(self._task())
            except Exception:  # noqa: BLE001
                return 0, 0

        before_assets, before_nodes = _revision()
        try:
            before_evidence = graph.evidence_size(self._task())
        except Exception:  # noqa: BLE001
            before_evidence = 0
        facts_before = set(self.ctx.facts)
        result = self._run_pass(index)
        after_assets, after_nodes = _revision()
        try:
            after_evidence = graph.evidence_size(self._task())
        except Exception:  # noqa: BLE001
            after_evidence = before_evidence
        result.asset_revision = after_assets
        result.exploration_revision = after_nodes
        result.asset_changed = after_assets != before_assets
        # knowledge growth is the real "new direction"; if the pass found a next
        # plan, that is a direction too, even when this attempt proved nothing
        result.exploration_changed = (after_evidence > before_evidence
                                      or bool(result.next_template))
        result.bounced = dict(self._last_bounce or {})
        moved = result.asset_changed or result.exploration_changed
        result.add(
            "debounce", moved,
            (f"asset rev {before_assets}->{after_assets}, "
             f"knowledge {before_evidence}->{after_evidence}"
             + ("" if moved else " - graphs quiet, debounced")))
        try:
            result.recap = self._recap(result, facts_before)
        except Exception:  # noqa: BLE001 - a summary must never break a run
            result.recap = ""
        if result.recap:
            result.add("recap", True, result.recap)
        try:
            self._write_brief(result)
        except Exception:  # noqa: BLE001
            pass
        return result

    # Ranges handed out by phone tethering. The gateway is the phone itself:
    # no admin UI, no router templates - a different job entirely.
    HOTSPOT_NETWORKS = ("172.20.10.0/28", "172.20.10.0/24", "192.168.43.0/24",
                        "192.168.42.0/24", "192.168.44.0/24")

    def review(self, outcome=None):
        """The goal review that replaces a hard debounce stop.

        A quiet pass means the *graphs* stopped moving, not that the goal was
        achieved. Before ending the run, re-read the objective and use the
        remaining tools: refresh discovery, port the hosts that have no services
        yet, and run nuclei against the first web target. Two reviews maximum,
        so a truly dead engagement still ends with a report instead of looping.
        """
        if self._proven():
            return None
        if getattr(self, "_reviews", 0) >= 2:
            return None
        self._reviews = getattr(self, "_reviews", 0) + 1

        result = Iteration(index=self._iteration)
        result.on_stage = self._report
        result.target = self._target()
        result.add("review", True,
                   f"graphs quiet; reviewing goal ({self._reviews}/2)") 

        before_assets, before_nodes = tree.revision(), 0
        try:
            before_nodes = graph.evidence_size(self._task())
        except Exception:  # noqa: BLE001
            pass
        facts_before = len(getattr(self.ctx, "facts", ()) or ())

        # 1. fresh discovery: a device may have joined since the last pass
        try:
            if self._networks() and not self._focused():
                swept = self._sweep()
                result.add("review-sweep", True, swept or "network re-swept")
            else:
                result.add("review-sweep", True, "focused run; discovery unchanged")
        except Exception as exc:  # noqa: BLE001
            result.add("review-sweep", False, f"{type(exc).__name__}: {exc}")

        # 2. port-scan the hosts we have no services for yet
        probes: list[str] = []
        try:
            addresses = [self._address_of(note) for note in tree.hosts()]
            served = {str(svc.meta.get("host") or "") for svc in tree.services()}
            unserved = [addr for addr in addresses if addr and addr not in served][:3]
            for address in unserved:
                self._call("net_scan", {"target": address, "depth": "ports"})
                probes.append(f"ports {address}")
            # 3. nuclei on the first web host that has not been scanned yet
            web_ports = {"80", "443", "8080", "8443", "8000", "8888"}
            web_hosts: list[str] = []
            for svc in tree.services():
                try:
                    port = str(int(svc.meta.get("port") or 0))
                except (TypeError, ValueError):
                    continue
                host = str(svc.meta.get("host") or "")
                if host and port in web_ports and host not in web_hosts:
                    web_hosts.append(host)
            if web_hosts:
                self._call("vuln_scan", {"target": web_hosts[0]})
                probes.append(f"vuln_scan {web_hosts[0]}")
        except Exception as exc:  # noqa: BLE001
            result.add("review-probe", False, f"{type(exc).__name__}: {exc}")
        else:
            result.add("review-probe", bool(probes),
                       "; ".join(probes) or "nothing new left to probe")

        # 4. one extra rotated probe (mdns, upnp, service banners, ...)
        try:
            added, detail = self._deep_recon(self._iteration)
            result.add("dig", added > 0, detail)
        except Exception as exc:  # noqa: BLE001
            result.add("dig", False, f"{type(exc).__name__}: {exc}")

        after_assets, after_nodes = tree.revision(), 0
        try:
            after_nodes = graph.evidence_size(self._task())
        except Exception:  # noqa: BLE001
            pass
        facts_after = len(getattr(self.ctx, "facts", ()) or ())
        result.asset_revision = after_assets
        result.exploration_revision = after_nodes
        result.asset_changed = after_assets != before_assets
        result.exploration_changed = (after_nodes > before_nodes
                                      or facts_after > facts_before)
        result.complete = self._proven()
        moved = result.asset_changed or result.exploration_changed
        result.summary = (
            f"review {self._reviews}/2 after a quiet pass: "
            + ("new direction found" if moved else "goal still unproven, nothing new")
        )
        result.add("completion", result.complete,
                   "objective proven" if result.complete else result.summary)
        return result

    def _seed_network_facts(self) -> None:
        """Record what kind of network this is, before any template is chosen."""
        import ipaddress

        for network in self._networks():
            try:
                current = ipaddress.ip_network(network, strict=False)
            except ValueError:
                continue
            for known in self.HOTSPOT_NETWORKS:
                if current.subnet_of(ipaddress.ip_network(known)):
                    self.ctx.facts |= {"net:hotspot", "net:mobile"}
                    return
        try:
            from . import local

            context = local.discover()
            ssid = ""
            primary = context.primary
            if primary is not None:
                ssid = (getattr(primary, "ssid", "") or "").lower()
            if any(word in ssid for word in ("iphone", "android", "hotspot",
                                             "galaxy", "pixel")):
                self.ctx.facts |= {"net:hotspot", "net:mobile"}
        except Exception:  # noqa: BLE001
            pass

    def _run_pass(self, index: int) -> Iteration:
        result = Iteration(index=index)
        result.on_stage = self._report
        self._iteration = index
        self._seed_network_facts()
        result.target = self._target()

        # read the tree first: everything below plans from it
        exploration = self._recall()
        self.ctx.facts |= exploration.facts
        if exploration.tried:
            try:
                self.ctx.templates_tried = set(getattr(self.ctx, "templates_tried", set())) \
                    | exploration.tried
            except AttributeError:
                pass
        result.add("explore", True, exploration.describe())

        # an intent left pending by an interrupted run is the work to resume
        try:
            resumable = graph.frontier(self._task())
        except Exception:  # noqa: BLE001
            resumable = []
        if resumable:
            result.add("resume", True, f"{len(resumable)} pending intent(s) from the "
                                       f"last run: {resumable[0].title[:48]}")

        self._echo(f"  iteration {index}: recon")

        # 1. recon - what we do not already know
        recon_ok, recon_detail = self._recon(index)
        result.add("recon", recon_ok, recon_detail)
        if not recon_ok and not self._swept() and "net:isolated" in self.ctx.facts:
            worked = self._isolation_pass(result)
            if worked:
                result.summary = ("the network is isolating this host; a workaround "
                                  "ran and the next pass rescans")
                return result

        if not recon_ok and not self._swept():
            result.stalled = True
            result.summary = recon_detail[:240]
            result.complete = self._proven()
            result.add("completion", result.complete,
                       "objective proven" if result.complete
                       else "nothing reachable on the engagement network")
            result.add("stages", recon_ok, "sweep blocked; the pass ends here")
            return result

        # The planner wakes on a settled graph, not on a half-written one.
        self.graph_watch.wait()
        view = self._overview()
        result.add("overview", True,
                   f"coverage {view['coverage'].get('percent', 0):.0f}% · "
                   f"{len(view['facts'])} fact(s) · {len(view['pending'])} pending "
                   f"intent(s) · {len(view['untested'])} untested asset(s)")

        # The exploration graph's job is to steer: pending intents first, then
        # what coverage says is untested. This is what turns the graph from a
        # diary into the planner's focus list.
        try:
            self._focus_assets = graph.focus_assets(self._task())
        except Exception:  # noqa: BLE001
            self._focus_assets = []
        if self._focus_assets:
            result.add("focus", True,
                       "pending: " + ", ".join(self._focus_assets[:4]))
        elif view.get("untested"):
            self._focus_assets = list(view["untested"][:6])
            result.add("focus", True, "untested: " + ", ".join(self._focus_assets[:4]))

        advice = self._learned(exploration)
        if advice:
            result.add("learn", True, advice[0][:140])
            self._think("; ".join(advice[:2])[:300])

        # If the target was answering before and is not now, the engagement is
        # over until the link is back: do not burn three passes on timeouts.
        host_now = self._target()
        if host_now:
            reachable, why = self._reachable(host_now)
            result.add("reach", reachable, f"{host_now}: {why}")
            if not reachable:
                result.stalled = True
                result.summary = (f"target {host_now} stopped answering ({why}); "
                                  "the AP/link is probably down - stopping this pass")
                result.complete = self._proven()
                result.add("completion", result.complete,
                           "objective proven" if result.complete else result.summary)
                return result

        # 2. pick - the template that fits the facts
        facts = set(self.ctx.facts)
        kind = profile.classify(facts).kind
        tried = set(getattr(self.ctx, "templates_tried", set()) or set())
        template = None
        # an intent left pending is the direction the exploration graph already
        # decided to pursue; resume it before choosing anything new
        try:
            pending = graph.next_intent(self._task())
        except Exception:  # noqa: BLE001
            pending = None
        if pending is not None:
            wanted = str(pending.meta.get("template") or "")
            candidate = planner.index().get(wanted) if wanted else None
            if (candidate is not None and candidate.id not in tried
                    and candidate.applicable(facts, kind)):
                template = candidate
                result.add("resume", True, f"pending intent: {wanted}")
        if template is None:
            template = self._choose(facts, kind, tried)

        identified = any(fact.startswith(("device:model=", "device:vendor="))
                         for fact in facts)
        already = set(getattr(self.ctx, "researched", set()) or set())
        subject = next((fact.split("=", 1)[1] for fact in sorted(facts)
                        if fact.startswith("device:model=")), kind)
        want_research = (
            self._failed_passes() >= RESEARCH_AFTER
            or (identified and subject not in already and index >= 1)
        )
        if want_research and subject not in already:
            # Dead ends only: the web is slow and it is the operator's
            # connection, so it is a last resort, not a planning step.
            found = self._research(kind, facts)
            try:
                self.ctx.researched = already | {subject}
            except AttributeError:
                pass
            result.add("research", bool(found), (found or "nothing new").splitlines()[0][:96]
                       if found else "nothing new")
            if found:
                try:
                    graph.add_node(
                        self._task(), "hint", f"research: {kind}",
                        found[:1200], edge="derived_from",
                        extra={"advice": found[:400]},
                    )
                    self.graph_watch.touch("research")
                except Exception:  # noqa: BLE001
                    pass
            if template is None:
                template = self._choose(facts, kind, tried)

        if template is None:
            # Nothing in the library fits. Two moves, in order: reuse the edited
            # copy of a plan that already produced results on this host, or
            # compose a new plan from the facts and keep it for next time.
            host_for_plan = self._target()
            if kind == "unknown":
                # nothing is known yet; composing a plan now would guess. Gather
                # facts first and pick on the next pass.
                added, detail = self._deep_recon(index)
                result.add("pick", False, f"no template fits {kind}")
                result.add("dig", added > 0, detail)
                result.complete = self._proven()
                result.summary = "target not identified yet; gathered facts"
                result.add("completion", result.complete,
                           "objective proven" if result.complete
                           else "nothing known yet - next pass picks")
                return result
            else:
                result.add("pick", False, f"no template fits {kind}")
                template = planner.compose(host_for_plan, kind, facts,
                                           task=self._task())
                if template is not None:
                    result.add("compose-new", True,
                               f"wrote {template.id} for this target")
                    self._think("no shipped plan fitted; composed a new one "
                                "from the facts and saved it to the vault")
                else:
                    added, detail = self._deep_recon(index)
                    result.add("dig", added > 0, detail)
                    if added:
                        facts = set(self.ctx.facts)
                        kind = profile.classify(facts).kind
                        template = self._choose(facts, kind, tried) or \
                            planner.compose(self._target(), kind, facts,
                                            task=self._task())
                if template is None:
                    result.complete = self._proven()
                    result.summary = "no plan fits yet; gathered more facts"
                    result.add("completion", result.complete,
                               "objective proven" if result.complete
                               else "nothing fits - next pass digs again")
                    return result

        plan_key = planner.plan_key(template)
        exec_key = planner.exec_key(template)
        if self._already_ran(exec_key, facts):
            # the same commands against the same facts: it will produce the same
            # result again. That is what iterations 6-8 did last run.
            self._think(f"{template.id} is identical to the last attempt and "
                        "nothing new was learned; skipping it")
            tried.add(template.id)
            try:
                self.ctx.templates_tried = tried
            except AttributeError:
                pass
            nxt = self._choose(facts, kind, tried)
            result.add("pick", False, f"{template.id} skipped (unchanged)")
            if nxt is not None and nxt.id != template.id:
                template = nxt
                plan_key = planner.plan_key(template)
            else:
                # even an unknown target gets a composed identify plan; a run
                # must never idle because no template names a phone hotspot
                composed = planner.compose(self._target(), kind, facts,
                                           task=self._task())
                if composed is None:
                    result.complete = self._proven()
                    result.summary = "no new plan to try"
                    result.add("completion", result.complete,
                               "objective proven" if result.complete
                               else "every plan is unchanged; stopping this pass")
                    return result
                template = composed
                plan_key = planner.plan_key(template)

        final_key = planner.exec_key(template)
        if self._already_ran(final_key, facts):
            result.add("pick", False, f"{template.id} already ran against these facts")
            result.stalled = True
            result.summary = "every plan has already run against the current facts"
            result.complete = self._proven()
            result.add("completion", result.complete,
                       "objective proven" if result.complete
                       else "nothing new to try - facts unchanged")
            return result

        result.template = template.id
        result.add("pick", True, f"{template.id} ({template.stage})")
        self._think(
            f"{kind} classified from {len(facts)} fact(s); "
            f"{template.id} is the best-fitting template not yet tried"
            + (f"; {len(tried)} already tried" if tried else "")
        )
        self._remember_run(exec_key, facts)
        try:
            self.ctx.last_plan_key = plan_key
            self.ctx.last_exec_key = exec_key
            self.ctx.last_plan_facts = len(facts)
        except AttributeError:
            pass
        self._echo(f"  iteration {index}: plan {template.id}")

        # 3. compose - render this target into it, plus what the vault remembers
        host = self._target()
        result.target = host
        if not host:
            # sweep again if the engagement is a network, otherwise stop this
            # pass honestly: there is nothing to point a plan at
            if self._needs_sweep():
                swept = self._sweep()
                result.add("sweep", bool(swept), swept or "no hosts")
                host = self._target()
            if not host:
                result.add("compose", False, "no live host to attack yet")
                result.stalled = True
                result.summary = "no host discovered on the engagement network"
                result.add("completion", self._proven(),
                           "objective proven" if self._proven()
                           else "no target - sweep found nothing")
                return result
        try:
            engaged = set(getattr(self.ctx, "engaged_hosts", set()) or set())
            engaged.add(host)
            self.ctx.engaged_hosts = engaged
        except AttributeError:
            pass
        plan = planner.render(template, host, facts, net=self._network(host))
        plan = self._adjust(plan, exploration)
        remembered = self._remembered(facts)
        if remembered:
            result.add("compose", True, f"{len(plan.steps)} step(s), "
                                        f"{len(remembered)} from memory")
        else:
            result.add("compose", True, f"{len(plan.steps)} step(s)")

        # 4. execute
        self._echo(f"  iteration {index}: executing {template.id}")
        anchor = [tree.asset_id("host", host)]
        self._open_attempt(index, template.id, host, plan, anchor)
        try:
            # High-blast steps still go through the operator gate. The workflow
            # waits for the answer (see approval.set_wait_seconds) rather than
            # approving on the operator's behalf - /auth scopes what may be
            # attempted, it does not pre-approve a specific action.
            report = executor.run(plan, self.ctx, facts)
        except Exception as exc:  # noqa: BLE001
            result.add("execute", False, f"{type(exc).__name__}: {exc}")
            report = None
        else:
            ran = sum(1 for step in report.steps if step.ok)
            result.add(
                "execute", ran > 0, f"{ran}/{len(report.steps)} step(s) ran",
                output=self._execution_detail(plan, report),
            )

        # 5. monitor
        succeeded = bool(report and report.succeeded)
        result.failed = not succeeded
        background = [step for step in (report.steps if report else [])
                      if getattr(step, "job", "")]
        if background:
            self._wait_jobs(background, result)
        if succeeded:
            monitor_detail = "success condition met"
        else:
            failures = report.failures if report else []
            if failures:
                first = failures[0]
                why = " ".join((getattr(first, "output", "") or "").split())[:90]
                monitor_detail = f"{len(failures)} step(s) failed: {first.name}"
                if why:
                    monitor_detail += f" - {why}"
            else:
                monitor_detail = "no success condition met"
        result.add("monitor", succeeded, monitor_detail)

        # 6. graphs - close the attempt, record what it proved, and write the
        # lesson the next pass will read back
        if report is not None:
            self._close_in(index, template.id, host, succeeded, report,
                           result.stages[-1].detail, anchor)
            if self._last_bounce:
                bounce = self._last_bounce
                result.add("bounce", True,
                           f"confirmed {bounce.get('facts', 0)} fact(s), "
                           f"{bounce.get('assets', 0)} asset(s)")

        # 7. review - persist the facts and the learning record
        new_facts = set(report.facts) if report else set()
        before = len(self.ctx.facts)
        self.ctx.facts |= new_facts
        self._save_instance(plan, report)
        self._record_outcome(template.id, host, succeeded, new_facts, kind)
        self._remember(host, self.ctx.facts, template.id, succeeded)
        result.add("review", True, f"+{len(self.ctx.facts) - before} fact(s), "
                                   f"{len(self.ctx.facts)} held")

        # 8. improve - what the next pass should do differently
        if not succeeded:
            tried.add(template.id)
            try:
                self.ctx.templates_tried = tried
            except AttributeError:
                pass
            try:
                self._note_improvement(template, host, report)
            except Exception:  # noqa: BLE001
                pass
            nxt = self._choose(self.ctx.facts, kind, tried)
            result.next_template = nxt.id if nxt else ""
            if nxt is not None:
                result.add("improve", True, f"next pass: {nxt.id}")
            else:
                self._think("every fitting template has been tried; "
                            "the next pass composes one from the facts")
                result.add("improve", False, "every fitting template has been tried")
            self._draft_repair(template.id, report)
        else:
            result.add("improve", True, "plan succeeded")

        # 9. completion - only proof or budget ends this
        done = self._proven()
        if done:
            self._prove_goal(result.stages[-1].detail or "objective proven")
        result.complete = done
        result.add("completion", done,
                   "objective proven" if done else "objective not proven - continue")
        result.summary = (f"iteration {index}: {template.id} "
                          f"{'succeeded' if succeeded else 'failed'}"
                          f"{' · COMPLETE' if done else ''}")
        return result

    def _adjust(self, plan, exploration: Exploration):
        """Apply what the tree learned to the plan before it runs.

        A step that has failed on every previous attempt is marked keep_going,
        so it cannot abort the rest of the plan a second time. The plan still
        includes it - a failure may have been transient - but it no longer
        costs the whole iteration.
        """
        import dataclasses

        if not exploration.failed_steps:
            return plan
        steps = []
        for step, rendered in plan.steps:
            if step.name in exploration.failed_steps and not step.keep_going:
                steps.append((dataclasses.replace(step, keep_going=True), rendered))
            else:
                steps.append((step, rendered))
        plan.steps = steps
        return plan

    def _choose(self, facts: set[str], kind: str, tried: set[str]):
        """Choose a template, skipping plans that would waste the pass."""
        skip = set(tried)
        if self._swept():
            # the hosts are known; sweeping the subnet again only burns time
            skip |= {template.id for template in planner.load()
                     if any("{net}" in (step.run or "") for step in template.steps)}
        chosen = planner.choose(facts, kind, skip)
        if chosen is None or not self._focused():
            return chosen
        if not any("{net}" in (step.run or "") for step in chosen.steps):
            return chosen
        # refocus: ask again with the subnet-wide one excluded
        skip = set(tried) | {chosen.id}
        while True:
            chosen = planner.choose(facts, kind, skip)
            if chosen is None:
                return None
            if not any("{net}" in (step.run or "") for step in chosen.steps):
                return chosen
            skip.add(chosen.id)

    def _note_improvement(self, template, host: str, report) -> None:
        """Write the next-iteration idea into the session notes.

        The library stays generic; what improves per iteration is the session's
        own automation. Recording the failed steps and the missing facts here is
        what the next pick/script step reads back.
        """
        from . import workspace

        failed = [step.name for step in (report.failures if report else [])][:6]
        if not failed:
            return
        note = (f"# Improvement after {template.id}\n\n"
                f"- target: {host}\n"
                f"- failed: {', '.join(failed)}\n"
                f"- next: extend the session script with probes for "
                f"{', '.join(sorted(self.ctx.facts)[:6]) or 'unknowns'}\n")
        rel = workspace.note(self.ctx.session, "notes/improvements.md")
        try:
            vault.append(rel, f"{vault.stamp()} — {template.id}",
                         note, {"type": "improvement"})
        except (OSError, ValueError):
            pass

    def _already_ran(self, exec_key: str, facts: set[str]) -> bool:
        """Have these exact commands already run against these exact facts?"""
        history = dict(getattr(self.ctx, "exec_history", {}) or {})
        return history.get(exec_key) == len(facts)

    def _remember_run(self, exec_key: str, facts: set[str]) -> None:
        history = dict(getattr(self.ctx, "exec_history", {}) or {})
        history[exec_key] = len(facts)
        try:
            self.ctx.exec_history = history
        except AttributeError:
            pass

    def _think(self, text: str) -> None:
        """A line of reasoning for the execution feed."""
        try:
            self._report(Stage("think", True, text))
        except Exception:  # noqa: BLE001
            pass

    def _execution_detail(self, plan, report) -> str:
        """The commands this plan ran, with the first line of each result."""
        lines: list[str] = []
        outputs = {step.name: step.output for step in report.steps}
        for step, rendered in plan.steps:
            command = rendered if isinstance(rendered, str) else (
                f"{step.tool} {', '.join(f'{k}={v}' for k, v in rendered.items())}"
            )
            lines.append(f"> {step.name}: {command}")
            text = " ".join((outputs.get(step.name) or "").split())
            if text:
                lines.append(f"  {text[:300]}")
        return "\n".join(lines)

    def _overview(self) -> dict:
        """graph_overview: what the planner reads before dispatching."""
        try:
            return graph.overview(self._task())
        except Exception:  # noqa: BLE001
            return {"nodes": {}, "facts": [], "hints": [], "pending": [],
                    "goal_proven": False,
                    "coverage": {"percent": 0.0, "untested_hosts": [],
                                 "untested_services": []},
                    "untested": []}

    def _prove_goal(self, evidence: str) -> None:
        """Close the goal explicitly - the ARTEX prove_goal step."""
        try:
            graph.prove_goal(self._task(), str(self.ctx.goal), evidence)
            self.graph_watch.touch("prove_goal")
        except Exception:  # noqa: BLE001
            pass

    def _task(self) -> str:
        return str(self.ctx.task or self.ctx.session)

    def _recall(self) -> Exploration:
        """Read the exploration tree: tried plans, failed steps, proven facts."""
        exploration = Exploration()
        try:
            for node in graph.nodes(self._task()):
                meta = node.meta or {}
                kind = str(meta.get("node_type") or "")
                if kind == "intent":
                    exploration.intents += 1
                    plan = str(meta.get("template") or "")
                    if plan:
                        exploration.tried.add(plan)
                    for step in (meta.get("failed_steps") or []):
                        exploration.failed_steps.add(str(step))
                    if meta.get("hint"):
                        exploration.hints.append(str(meta["hint"]))
                elif kind in ("fact", "finding"):
                    for fact in (meta.get("facts") or []):
                        exploration.facts.add(str(fact))
                elif kind == "hint":
                    if meta.get("advice"):
                        exploration.hints.append(str(meta["advice"]))
        except Exception:  # noqa: BLE001
            pass
        return exploration

    def _learned(self, exploration: Exploration) -> list[str]:
        """What the tree says to do differently this pass."""
        advice: list[str] = []
        if exploration.failed_steps:
            advice.append("known dead steps: "
                          + ", ".join(sorted(exploration.failed_steps)[:5]))
        advice.extend(exploration.hints[-3:])
        return advice

    # -------------------------------------------------------------- stages
    def _recon(self, index: int) -> tuple[bool, str]:
        """Gather what is missing. On later passes only fill the gaps."""
        # A persistent session keeps yesterday's assets. Without this, a second
        # run only ever looks at the host it already knows, and a device that
        # joined the network since then is invisible.
        fresh = (index == 1 and self._fresh_look
                 and not self._focused() and bool(self._networks()))
        if self._needs_sweep() or fresh:
            self._fresh_look = False
            swept = self._sweep()
            if self._swept():
                return True, swept
            # the sweep said why it found nothing (isolation, a blocklist); that
            # reason is the result, and repeating the sweep will not change it
            return False, swept or "no live hosts answered the sweep"

        host = self._target()
        if not host:
            return False, "no target in scope"

        # what the asset tree already knows is fact, before a single packet
        self.ctx.facts |= self._facts_from_tree(host)
        facts = self.ctx.facts
        ran: list[str] = []

        # no ports known: scan the one host, not the subnet
        if not any(fact.startswith("port:") for fact in facts):
            output = self._call("net_scan", {"target": host, "depth": "ports"})
            ran.append(f"net_scan {len(output)}b")

        # something answers on a web port but we have not probed it
        if any(fact.startswith("port:") for fact in facts) and "web:ui" not in facts \
                and any(fact.startswith("web:status=") for fact in facts) is False:
            ports = {fact.split(":")[1] for fact in facts if fact.startswith("port:")}
            if ports & {"80", "443", "8080", "8443", "8000"}:
                output = self._call("http_probe", {"url": f"https://{host}/"})
                ran.append(f"http_probe {len(output)}b")

        if not ran:
            return True, f"nothing missing ({len(facts)} fact(s) held)"
        return True, ", ".join(ran)

    # Recon that adds facts a template may be waiting for, cheapest first.
    DIG_ORDER = (
        ("upnp_probe", {"target": "{host}"}, "upnp"),
        ("web_surface", {"target": "{url}"}, "paths"),
        ("content_discovery", {"target": "{url}", "wordlist": "common"}, "paths"),
        ("service_probe", {"target": "{host}"}, "services"),
        ("vuln_scan", {"target": "{host}"}, "cve"),
        ("mdns_discover", {"target": "{host}"}, "mdns"),
        ("net_scan", {"target": "{host}", "depth": "ports"}, "ports"),
    )

    def _deep_recon(self, index: int) -> tuple[int, str]:
        """One extra probe, rotated so repeated passes gather different facts."""
        if not self.mode or not hasattr(self.ctx, "facts"):
            return 0, "no facts to extend"
        host = self._target()
        before = len(self.ctx.facts)
        order = self.DIG_ORDER
        start = (index - 1) % len(order)
        for offset in range(len(order)):
            name, template_args, _label = order[(start + offset) % len(order)]
            args = {key: value.format(host=host, url=f"https://{host}/")
                    for key, value in template_args.items()}
            try:
                self._call(name, args)
            except Exception:  # noqa: BLE001
                continue
            if len(self.ctx.facts) > before:
                return len(self.ctx.facts) - before, f"{name} added facts"
        # nothing new: try the next rotation next pass
        return 0, f"no new facts ({host})"

    def _queries(self, kind: str, facts: set[str]) -> list[str]:
        """What to look up about this target, most useful first.

        The device tells us its model; the model tells us what to search. "CVE"
        and "default password" are the two things that turn a model name into an
        attack, so both are asked, plus the vendor when we have it.
        """
        model = next((f.split("=", 1)[1] for f in sorted(facts)
                      if f.startswith("device:model=")), "")
        vendor = next((f.split("=", 1)[1] for f in sorted(facts)
                       if f.startswith("device:vendor=")), "")
        firmware = next((f.split("=", 1)[1] for f in sorted(facts)
                         if f.startswith(("device:firmware=", "app:version="))), "")
        product = " ".join(part for part in (vendor, model) if part).strip()

        queries: list[str] = []
        if product:
            queries.append(f"{product} default admin password login")
            queries.append(f"{product} CVE exploit vulnerabilities")
            if firmware:
                queries.append(f"{product} firmware {firmware} CVE")
        if kind == "web-appliance" and product:
            queries.append(f"{product} web interface authentication bypass")
        elif kind == "windows":
            queries.append("windows workstation lateral movement credentials")
        elif kind == "server":
            queries.append("exposed NFS redis docker API no authentication")
        elif not queries:
            queries.append(f"{kind} device exploitation common vulnerabilities")
        return queries[:3]

    def _research(self, kind: str, facts: set[str]) -> str:
        """Look the target up: CVEs, defaults, and anyone who has attacked it.

        Only reached when the run is stuck or a device has just been identified.
        The web result is kept even when the local Exploit-DB has nothing - last
        time the useful hit was discarded and the stage read only
        'exploit_search: no entries'.
        """
        import os
        import re

        if os.environ.get("TERANOVA_NO_RESEARCH"):
            return ""

        try:
            from . import tools as tools_mod

            built = {tool.name: tool for tool in tools_mod.build(
                ("web_research", "exploit_search"), self.ctx)}
        except Exception:  # noqa: BLE001
            return ""

        web = built.get("web_research")
        local = built.get("exploit_search")
        notes: list[str] = []
        found_cves: list[str] = []

        for query in self._queries(kind, facts):
            if web is None:
                break
            try:
                answer = str(web.forward(query=query) or "").strip()
            except Exception as exc:  # noqa: BLE001
                answer = f"ERROR: {type(exc).__name__}"
            if answer.startswith(("ERROR", "BLOCKED")):
                notes.append(f"web unavailable for '{query}': {answer[:80]}")
                break
            lines = [line for line in answer.splitlines() if line.startswith("- ")]
            if not lines:
                notes.append(f"web: no results for '{query}'")
                continue
            self._think(f"web · {query} · {len(lines)} result(s)")
            for line in lines[:3]:
                self._think(f"   {line[2:][:120]}")
            found_cves.extend(re.findall(r"CVE-\d{4}-\d{4,}", answer))
            notes.append(f"web '{query}': " + lines[0][2:][:90])

        model = next((f.split("=", 1)[1] for f in sorted(facts)
                      if f.startswith("device:model=")), "")
        for term in [term for term in [model, *dict.fromkeys(found_cves)] if term][:3]:
            if local is None:
                break
            try:
                answer = str(local.forward(query=term) or "").strip()
            except Exception:  # noqa: BLE001
                continue
            if answer.startswith(("ERROR", "BLOCKED")):
                continue
            if "no entries" in answer.lower() or "0 results" in answer.lower():
                notes.append(f"local db: no exploit for '{term}'")
            else:
                notes.append(f"local db {term}: {answer.splitlines()[0][:80]}")

        self._capture_research("\n".join(notes) + "\n" + "\n".join(found_cves))
        return "\n".join(notes)[:1500]

    def _capture_research(self, text: str) -> None:
        """Turn research prose into things the next plan can use.

        A page saying "default login admin / password" is only useful if those
        become candidates. The same for CVE identifiers: they are facts, and the
        templates and brief read facts.
        """
        import re

        # Only explicit forms. A loose pattern turned "login admin / password
        # for this router" into the candidate admin/for.
        # only the secret is filtered: "admin" is a perfectly good password, and
        # "for" / "the" are prose that slipped through the anchors
        stop = {"for", "the", "this", "that", "and", "with", "login", "username",
                "password", "pass", "default", "router"}
        pairs: list[tuple[str, str]] = []
        for match in re.finditer(
            r"(?:user(?:name)?|login)\s*[:=]\s*([A-Za-z0-9_.@-]{2,24})\s+"
            r"(?:and\s+)?(?:pass(?:word)?)\s*[:=]\s*([^\s,;)<]{2,32})", text, re.I
        ):
            pairs.append((match.group(1), match.group(2)))
        for match in re.finditer(r"\b(admin|root|user)\s*/\s*([A-Za-z0-9_.@!-]{2,24})\b",
                                 text, re.I):
            pairs.append((match.group(1).lower(), match.group(2)))
        pairs = [
            (principal, secret.strip(".,;:!?)"))
            for principal, secret in pairs
            if secret.strip(".,;:!?)").lower() not in stop
            and len(secret.strip(".,;:!?)")) >= 2
        ]

        if pairs:
            existing = list(getattr(self.ctx, "research_credentials", ()) or ())
            merged = list(dict.fromkeys(existing + pairs))[:6]
            try:
                self.ctx.research_credentials = merged
            except AttributeError:
                pass
            self._think("research gave credential candidates: "
                        + ", ".join(f"{u}/{p}" for u, p in merged[:3]))

        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text)))
        if cves:
            try:
                self.ctx.facts |= {f"cve:{cve}" for cve in cves}
            except AttributeError:
                pass
            self._think("known CVEs for this device: " + ", ".join(cves[:4]))

    # ------------------------------------------------------------- helpers
    def _networks(self) -> list[str]:
        scope = getattr(self.ctx, "scope", None)
        return [str(network) for network in getattr(scope, "networks", ()) or ()]

    def _in_scope(self, address: str) -> bool:
        """Is this address inside the engagement the operator declared?

        The asset tree is a history of every network ever scanned. After the
        operator moves to a new network (phone hotspot, new LAN) the old hosts
        are still there - and picking one is how a run ends up hammering an
        address that is not even on the wire any more.
        """
        scope = getattr(self.ctx, "scope", None)
        if scope is None or not address:
            return True            # no scope declared: nothing to filter against
        try:
            return bool(scope.contains(address))
        except Exception:  # noqa: BLE001
            return True

    def _scope_hosts(self):
        return [note for note in tree.hosts()
                if self._in_scope(self._address_of(note))]

    def _swept(self) -> bool:
        """Live hosts exist for *this* network, not for some older one."""
        return bool(self._scope_hosts())

    def _needs_sweep(self) -> bool:
        """A network engagement with nothing discovered yet needs a sweep.

        This is what the router run got wrong: with no focus and no hosts it
        used the network address (192.168.1.0) as if it were a machine, then
        composed plans against a broadcast address for eight iterations.
        """
        if self._focused():
            return False
        if self._swept():
            return False
        return any(network.split("/")[-1] != "32" for network in self._networks())

    @staticmethod
    def _address_of(note) -> str:
        """The address of a host node, whatever shape the node was written in."""
        address = str(note.meta.get("address") or "").strip()
        if address:
            return address
        stem = note.path.stem                      # host-192.168.1.1
        if stem.startswith("host-"):
            return stem[len("host-"):]
        return stem

    @staticmethod
    def _address_from_asset(asset: str) -> str:
        """Host address behind an anchor id ('host-', 'svc-<host>-<port>-tcp')."""
        stem = str(asset or "").strip()
        if stem.startswith("host-"):
            return stem[len("host-"):]
        if stem.startswith("svc-"):
            rest = stem[len("svc-"):]
            for suffix in ("-tcp", "-udp"):
                if rest.endswith(suffix):
                    rest = rest[: -len(suffix)]
                    break
            parts = rest.rsplit("-", 1)
            host = parts[0]
            # IPv4 addresses keep their dots; strip only a trailing port
            return host if host else ""
        return ""

    def _target(self) -> str:
        # the exploration graph's pending intent anchors are the first choice
        for asset in getattr(self, "_focus_assets", ()) or ():
            address = self._address_from_asset(asset)
            if (address and self._in_scope(address)
                    and not address.endswith(".0")):
                return address
        scope = getattr(self.ctx, "scope", None)
        focus = list(getattr(scope, "focus", ()) or ())
        if focus:
            return str(focus[0]).split("/")[0]
        hosts = self._scope_hosts()
        if hosts:
            known = set(getattr(self.ctx, "engaged_hosts", set()) or set())
            # host with services and no attempt first; never the network address
            ordered = sorted(
                hosts,
                key=lambda note: (
                    self._address_of(note) in known,
                    -sum(1 for svc in tree.services()
                         if str(svc.meta.get("host") or "") == self._address_of(note)),
                    self._address_of(note),
                ),
            )
            for note in ordered:
                address = self._address_of(note)
                if address and not address.endswith(".0"):
                    return address
            return self._address_of(ordered[0])
        if self._needs_sweep():
            return ""          # recon will sweep first; there is no host yet
        scope = getattr(self.ctx, "scope", None)
        networks = list(getattr(scope, "networks", ()) or ())
        return str(networks[0]).split("/")[0] if networks else ""

    def _sweep(self) -> str:
        """Discover the network, then fingerprint what answered.

        The engagement is a CIDR, so the first job is to turn it into hosts.
        Bounded: discovery on the network, ports on at most a handful of hosts.
        """
        networks = self._networks()
        if not networks:
            return ""
        network = networks[0]
        before = len(tree.hosts())
        scan = self._call("net_scan", {"target": network, "depth": "discover"})
        discovered = tree.hosts()
        if not discovered:
            reason = " ".join(str(scan or "").split())
            # isolation (not an empty network): one or two fresh identities are
            # worth trying, because a MAC blocklist is invisible from the scan
            if self._isolation(reason):
                # a fact, so the isolation workarounds (templates) become selectable
                self.ctx.facts.add("net:isolated")
            return reason[:300] or f"swept {network}: no live hosts"

        self.ctx.facts.discard("net:isolated")
        added = len(discovered) - before
        # port-scan the hosts the sweep found (the tool records the services)
        capped = discovered[:8]
        for note in capped:
            address = str(note.meta.get("address") or "").strip()
            if not address:
                continue
            self._call("net_scan", {"target": address, "depth": "ports"})
        self.ctx.facts |= {"host:live"} if discovered else set()
        detail = (f"swept {network}: {len(discovered)} host(s)"
                  + (f", {added} new" if added else ""))
        if discovered:
            detail += " -> " + ", ".join(
                str(note.meta.get("address") or "") for note in discovered[:6])
        return detail

    def _radio_facts(self) -> None:
        """What the machine's radios can do, as facts the planner can match."""
        try:
            from . import ifaces as ifaces_mod

            wireless = [iface for iface in ifaces_mod.all() if iface.wireless]
            if len(wireless) >= 2:
                self.ctx.facts.add("radio:spare")
            if any(iface.monitor for iface in wireless):
                self.ctx.facts.add("radio:monitor")
        except Exception:  # noqa: BLE001
            pass

    def _isolation_pass(self, result) -> bool:
        """Run at most one workaround template for an isolated network.

        The knowledge lives in the templates (`requires: [net:isolated]`); this
        only decides *that* one should run, bounded to one per pass so a run
        cannot spend its whole budget re-trying the same trick.
        """
        from . import executor, planner

        ordered = ("wireless-mac-rotate", "router-reach-probe",
                   "wireless-link-setup", "wireless-monitor-capture")
        try:
            templates = {template.id: template for template in planner.load()}
        except Exception:  # noqa: BLE001
            return False
        networks = self._networks()
        for template_id in ordered:
            template = templates.get(template_id)
            if template is None or "net:isolated" not in template.requires:
                continue
            if template_id == "wireless-mac-rotate" \
                    and not getattr(self.ctx, "mac_rotate", True):
                continue        # the operator switched MAC rotation off
            key = planner.exec_key(template)
            if key in getattr(self.ctx, "exec_history", {}):
                continue
            plan = planner.render(template, "", self.ctx.facts,
                                  net=networks[0] if networks else "")
            report = executor.run(plan, self.ctx, set(self.ctx.facts))
            self._remember_run(key, self.ctx.facts)
            self.ctx.facts |= report.facts
            planner.record_outcome(template.id, "", report.succeeded,
                                   report.facts, kind="isolated")
            first = next((step for step in report.steps if step.ok), None)
            detail = (f" {first.name}: " + " ".join(first.output.split())[:100]
                      if first is not None else
                      " " + (report.summary() if hasattr(report, "summary")
                             else "no step succeeded"))
            result.add("workaround", bool(first is not None), f"{template.id}{detail}")
            for step in getattr(report, "steps", ())[:6]:
                if not step.ok:
                    result.add("workaround", False,
                               f"{step.name}: " + " ".join(step.output.split())[:100])
            return True
        return False

    # ------------------------------------------------------------- the recap
    KIND_WORDS = {
        "web-appliance": "web box",
        "network-device": "network device",
        "embedded": "embedded device",
        "windows": "Windows box",
        "linux": "Linux box",
        "server": "server",
        "router": "router",
        "printer": "printer",
        "camera": "camera",
        "nas": "NAS",
        "unknown": "device",
    }

    def _recap(self, result: Iteration, facts_before: set[str]) -> str:
        """A short, human summary of one iteration.

        The operator should not have to read the execution pane to know what
        happened: what the box is, what the pass turned up, whether the plan
        landed, and whether anything interesting is now known. Deterministic -
        a summary that costs a minute of generation is worse than a good
        sentence.
        """
        from . import profile as profile_mod
        from . import tree

        host = result.target or ""
        facts = set(self.ctx.facts)
        new = facts - facts_before
        networks = ", ".join(self._networks()) or "the network"
        if not host:
            if "net:isolated" in facts:
                return (f"Nothing answered on {networks} - the network looks like it is "
                        "isolating this machine, not that it is empty.")
            return f"Nothing answered on {networks} this pass."

        kind = "unknown"
        try:
            kind = profile_mod.classify(facts).kind or "unknown"
        except Exception:  # noqa: BLE001
            pass
        kind_word = self.KIND_WORDS.get(kind, kind.replace("-", " "))

        identity = " ".join(part for part in (_fact_value(facts, "device:vendor"),
                                             _fact_value(facts, "device:model")) if part)
        firmware = _fact_value(facts, "device:firmware")
        sentence = f"{host} - a {kind_word}"
        if identity:
            sentence += f" ({identity})"
        if firmware:
            sentence += f" on firmware {firmware}"
        services = self._service_labels(host, facts)
        if services:
            sentence += " with " + ", ".join(services) + " open"
        sentence += "."

        interesting = self._interesting(new, facts, services)
        if interesting:
            sentence += " New this pass: " + ", ".join(interesting) + "."

        if result.complete:
            sentence += " I have the evidence to call it compromised."
        elif result.template:
            ran = any(stage.name == "execute" and stage.ok for stage in result.stages)
            sentence += (f" Tried {result.template}; its steps ran but proved nothing."
                         if ran else f" Tried {result.template}; its steps failed.")
        if result.stalled:
            sentence += " Nothing new left to try on this box."
        return sentence

    def _service_labels(self, host: str, facts: set[str]) -> list[str]:
        """Readable service list: '80/http', '53/domain'."""
        from . import tree

        pairs: list[tuple[int, str]] = []
        for service in tree.services():
            if str(service.meta.get("host") or "") != host:
                continue
            try:
                port = int(service.meta.get("port") or 0)
            except (TypeError, ValueError):
                continue
            pairs.append((port, str(service.meta.get("service") or "").strip()))
        if not pairs:
            for fact in facts:
                if fact.startswith("port:") and "=" not in fact:
                    try:
                        pairs.append((int(fact.split(":")[1]), ""))
                    except (IndexError, ValueError):
                        continue
        seen, out = set(), []
        for port, name in sorted(pairs):
            label = f"{port}/{name}" if name else str(port)
            if label not in seen:
                seen.add(label)
                out.append(label)
        if "web:ui" in facts and not any("web" in item or item.startswith("443")
                                         or item.startswith("80") for item in out):
            out.append("a web interface")
        return out[:6]

    def _interesting(self, new: set[str], all_facts: set[str],
                     services: list[str]) -> list[str]:
        """What an operator actually wants to hear about from the new facts."""
        service_text = " ".join(services)
        wanted: list[tuple[str, str]] = []
        for fact in sorted(new):
            key, _sep, value = fact.partition("=")
            if key.startswith(("port:", "service:", "device:")) or key in ("host:live",):
                continue           # already in the identity or the service list
            if key.startswith(("vuln:", "finding:")):
                wanted.append(("a vulnerability", value))
            elif key.startswith("credential"):
                wanted.append(("a credential", value))
            elif key.startswith("access"):
                wanted.append(("access", value))
            elif key.startswith("share:"):
                wanted.append(("a share", value))
            elif key == "web:ui":
                if "web" not in service_text:
                    wanted.append(("a web interface", ""))
            elif key.startswith("web:"):
                wanted.append(("web", value))
            elif key.startswith(("os:", "hostname")):
                wanted.append(("identity", value))
            elif key == "tls:selfsigned":
                wanted.append(("a self-signed certificate", ""))
            elif key == "net:isolated":
                wanted.append(("the network is isolating this host", ""))
        seen, out = set(), []
        for label, value in wanted:
            text = label if not value else f"{label} ({value})"
            if text in seen or text in " ".join(out):
                continue
            seen.add(text)
            out.append(text)
        return out[:4]

    def _write_brief(self, result: Iteration) -> None:
        """Session notes the agent reads between iterations and runs."""
        from . import workspace

        rel = workspace.note(self.ctx.session, "notes/brief.md")
        body = (
            f"# Session brief\n\n"
            f"- goal: {self.ctx.goal}\n"
            f"- pass: {result.index}\n"
            f"- target: {result.target or self._target() or '(network)'}\n"
            f"- recap: {result.recap or '(nothing)'}\n"
            f"- facts: {', '.join(sorted(self.ctx.facts)[:24]) or '(none)'}\n"
            f"- next: {result.next_template or '(decide in the next pass)'}\n"
            f"- runbook: vault/runbooks/ (scenario)  ·  skills: vault/skills/ (how to operate)\n"
        )
        try:
            from . import vault

            vault.write(rel, {"type": "note", "title": "Session brief",
                              "updated": vault.now_iso()}, body)
        except (OSError, ValueError):
            pass

    def _wait_jobs(self, steps, result: Iteration) -> None:
        """Let background scripts run to completion, then read their logs.

        A script may run for minutes. The wait is bounded per pass (so one huge
        sweep cannot eat the whole engagement) and its output is summarised back
        into facts - never pasted into the model's context.
        """
        from . import jobs, percept

        total_wait = 240.0
        deadline = time.time() + total_wait
        finished: list[str] = []
        while time.time() < deadline:
            running = [step for step in steps if step.job
                       and (jobs.get(step.job) or jobs.Job("", "", "", "", "", 0, "",
                                                          "lost")).status == "running"]
            if not running:
                break
            time.sleep(2)
        for step in steps:
            job = jobs.get(step.job) if step.job else None
            if job is None:
                continue
            text = jobs.tail(job, 5000)
            facts = percept.extract("run_command", text)
            self.ctx.facts |= facts
            status = job.status if job.status != "running" else "still running"
            result.add("monitor", job.status == "done",
                       f"job {job.id} {status} ({job.label})", output=text[-1500:])
            finished.append(f"{job.id} {status}")
        if finished:
            self.ctx.log("monitor", ", ".join(finished)[:150], ok=True)

    @staticmethod
    def _isolation(reason: str) -> bool:
        lowered = (reason or "").lower()
        return "isolat" in lowered or "blocking this host" in lowered

    def _facts_from_tree(self, host: str) -> set[str]:
        """host:live plus the ports and services the asset graph holds."""
        from . import tasklist

        derived = {"host:live"}
        try:
            for service in tree.services():
                if str(service.meta.get("host") or "") != str(host):
                    continue
                port = str(service.meta.get("port") or "")
                name = str(service.meta.get("service") or "").lower()
                if port:
                    derived.add(f"port:{port}")
                if name:
                    derived.add(f"service:{name}")
                    hint = tasklist._PORT_HINT.get(int(port) if port.isdigit() else 0)
                    if hint:
                        derived.add(f"service:{hint}")
        except Exception:  # noqa: BLE001
            pass
        return derived

    def _focused(self) -> bool:
        scope = getattr(self.ctx, "scope", None)
        if scope is None:
            return False
        return bool(getattr(scope, "focus", ())) and not getattr(scope, "breadth", False)

    def _network(self, host: str) -> str:
        scope = getattr(self.ctx, "scope", None)
        networks = list(getattr(scope, "networks", ()) or ())
        return str(networks[0]) if networks else f"{host}/32"

    def _reachable(self, host: str) -> tuple[bool, str]:
        """Is the known target still answering on any port we already found?

        Only checks ports this session has already proven open, so a target that
        blocks ICMP is not misjudged. No open ports yet means "unknown" - the
        pass continues and discovery is the job.
        """
        import socket

        # Only ports this session has proved open ON THIS HOST count. Using the
        # session-wide fact set here once declared the whole AP down because an
        # untested .151 had no matching port and the container cannot do ICMP.
        ports: list[int] = []
        try:
            for service in tree.services():
                if str(service.meta.get("host") or "") != host:
                    continue
                try:
                    port = int(service.meta.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if port and port not in ports:
                    ports.append(port)
        except Exception:  # noqa: BLE001
            pass
        if not ports:
            return True, "no open port proven for this host yet - keep looking"

        for port in ports[:4]:
            try:
                with socket.create_connection((host, port), timeout=2.5):
                    return True, f"tcp/{port} answered"
            except OSError:
                continue
        try:
            from . import sandbox

            proc = sandbox.run(["ping", "-c", "1", "-W", "2", host], timeout=8)
            if proc.returncode == 0:
                return True, "icmp answered"
            stderr = (getattr(proc, "stderr", "") or "").lower()
            if "not permitted" in stderr or "permission" in stderr:
                # Rootless container cannot ICMP: no evidence either way.
                return True, "tcp probes failed but icmp is not available; continuing"
        except Exception:  # noqa: BLE001
            pass
        return False, "no earlier-open port answers and ping fails"

    def _call(self, name: str, arguments: dict) -> str:
        try:
            from . import tools as tools_mod

            built = {tool.name: tool for tool in tools_mod.build((name,), self.ctx)}
            tool = built[name]
            output = str(tool.forward(**arguments) or "")
        except Exception as exc:  # noqa: BLE001
            return f"ERROR {type(exc).__name__}: {exc}"
        try:
            percept.record(self.ctx, name, output)
        except Exception:  # noqa: BLE001
            pass
        return output

    def _proven(self) -> bool:
        try:
            return bool(self.mode._proof())
        except Exception:  # noqa: BLE001
            return False

    def _failed_passes(self) -> int:
        return int(getattr(self.ctx, "failed_passes", 0))

    def _remembered(self, facts: set[str]) -> set[str]:
        try:
            from . import devices

            return devices.recall(facts).facts
        except Exception:  # noqa: BLE001
            return set()

    def _save_instance(self, plan, report) -> None:
        try:
            planner.save_instance(plan, report, session=self.ctx.session)
        except Exception:  # noqa: BLE001
            pass

    def _record_outcome(self, template_id, host, succeeded, facts, kind) -> None:
        try:
            planner.record_outcome(template_id, host, succeeded, facts, kind=kind)
            self.ctx.failed_passes = 0 if succeeded else self._failed_passes() + 1
        except Exception:  # noqa: BLE001
            pass

    def _remember(self, host, facts, template_id, succeeded) -> None:
        try:
            from . import devices

            devices.record(host, facts,
                           note=f"iteration {self.ctx.iteration}: {template_id} "
                                f"{'succeeded' if succeeded else 'failed'}")
        except Exception:  # noqa: BLE001
            pass

    def _draft_repair(self, template_id: str, report) -> None:
        if report is None or not report.failures:
            return
        try:
            previous = planner.repeated_failures(template_id,
                                                    session=self.ctx.session)
            stuck = {step.name for step in report.failures} & previous
            if stuck:
                planner.draft_repair(template_id, sorted(stuck))
        except Exception:  # noqa: BLE001
            pass

    def _open_attempt(self, index: int, template_id: str, host: str, plan,
                      anchor: list[str]) -> None:
        """One intent node, anchored, carrying the plan and its place in the run."""
        self.graph_watch.touch("intent")
        title = f"iteration {index}: {template_id} on {host}"
        try:
            # ARTEX's frontier: the planner dispatches an intent tied to an
            # asset, a worker claims it and loads those assets, then resolves it.
            graph.dispatch_intent(self._task(), title, anchor, template_id)
            graph.claim_intent(self._task(), title)
            graph.add_node(
                self._task(), "intent", f"plan {index}: {template_id}",
                f"{len(plan.steps)} step(s)\n\n```\n{plan.script()[:600]}\n```",
                assets=anchor, edge="spawns",
                extra={"template": template_id, "iteration": index,
                       "status": "running", "action": plan.script()[:400]},
            )
        except Exception:  # noqa: BLE001
            pass

    def _close_in(self, index: int, template_id: str, host: str, succeeded: bool,
                  report, note: str, anchor: list[str]) -> None:
        """Close the loop the ARTEX way: facts proven, and a hint if it failed."""
        failed = [step.name for step in report.failures]
        self._last_bounce = {}
        anchors = list(anchor)
        for fact in report.facts:
            if not str(fact).startswith("port:"):
                continue
            try:
                port = int(str(fact).split(":", 1)[1])
            except (IndexError, ValueError):
                continue
            for proto in ("tcp", "udp"):
                key = f"{host}-{port}-{proto}"
                try:
                    if tree.get_asset("service", key) is not None:
                        stem = tree.asset_id("service", key)
                        if stem not in anchors:
                            anchors.append(stem)
                except Exception:  # noqa: BLE001
                    pass
        self.graph_watch.touch("outcome")
        try:
            fact_node = None
            if report.facts:
                fact_node = graph.add_node(
                    self._task(), "fact",
                    f"facts from {template_id} on {host}",
                    ", ".join(sorted(report.facts)[:12]),
                    assets=anchors, edge="yields",
                    extra={"facts": sorted(report.facts), "template": template_id},
                )
            if succeeded and fact_node is not None:
                # BOUNCE: this node was confirmed by the plan's success
                # condition, so its facts are promoted into the asset graph.
                self._last_bounce = graph.bounce_confirmed(
                    self._task(), fact_node, report.facts, assets=anchors)
                self.graph_watch.touch("bounce")
            if not succeeded:
                lesson = (
                    f"{template_id} did not meet its success condition"
                    + (f"; steps that failed: {', '.join(failed[:4])}" if failed else "")
                )
                graph.add_node(
                    self._task(), "hint",
                    f"iteration {index}: adjust {template_id} on {host}",
                    lesson, assets=anchor, edge="derived_from",
                    extra={"advice": lesson, "failed_steps": failed,
                           "template": template_id},
                )
            graph.resolve_intent(
                self._task(), f"iteration {index}: {template_id} on {host}",
                f"{'confirmed' if succeeded else 'failed'}: {note}"[:200],
            )
            graph.add_node(
                self._task(), "intent",
                f"iteration {index} outcome: {template_id} on {host}",
                note, assets=anchor, edge="yields",
                extra={
                    "template": template_id, "iteration": index,
                    "status": "resolved",
                    "outcome": "confirmed" if succeeded else "failed",
                    "failed_steps": failed,
                },
            )
        except Exception:  # noqa: BLE001
            pass


__all__ = ["AttackWorkflow", "Iteration", "RESEARCH_AFTER", "Stage"]
