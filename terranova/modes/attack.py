"""Attack mode — ARTEX's shape at one-agent scale.

ARTEX runs a planner plus N workers over a dual graph. Scaled to a 9B on a
Deck, the split becomes:

    planner   = deterministic Python (`tasklist.reconcile`) + the shared
                todolist. It decides *what is next*; it costs no tokens.
    worker    = one bounded `agent.run()` per iteration, claiming exactly one
                ready step, executing it, and recording an intent node.

The two properties that matter for a determined operator fall out of this:

  * **Persistence** — the todolist is on disk (`vault/tasks/<task>/`), so a
    run can be interrupted and resumed, and progress is never lost to a
    context wipe. There is no "amnesia between iterations".
  * **Determination** — work is only finished when every ready step is done
    *and* coverage is complete. "I found nothing" and "I have not looked"
    are different states, computed from the graph, not claimed by the model.

Scope is still enforced in code before any command runs.
"""

from __future__ import annotations

import os

from .. import brief as brief_mod
from .. import config, graph, tasklist, tree
from ..context import Ctx
from .base import ModeSpec

INSTRUCTIONS = """You are TERA-NOVA, a small autonomous operator on an authorized engagement.
ATTACK mode. You execute one step of a persisted plan per turn.

The plan is not yours to remember - it is on disk. You are given the single
step to execute now, and the brief prints the exact call for it.

Your FIRST tool call is the one the brief names, with the arguments it shows.
Do not add flags to those arguments: a target is just an address, nothing more.
Do not substitute a different tool.

Only after the step's action has run do you record the outcome with
explore_record and call final_answer. Recording is bookkeeping; it is not the
action, and on its own it does not complete a step.

Rules enforced in code: every target must be inside the stated scope; only
hosts already in the asset tree are actionable; intrusive actions require the
operator's authorization, which the harness tracks - it is not a flag you pass.

Be terse. One tool call at a time."""


def live_hosts() -> list:
    return [host for host in tree.hosts() if str(host.meta.get("status", "live")) == "live"]


class AttackMode(ModeSpec):
    # one iteration is a whole workflow pass, not one decision
    workflow = True

    def __init__(self, task: str | None = None, objective: str = "", resume: bool = False):
        super().__init__(
            name="attack",
            title="Attack",
            tools=(
                "net_scan",
                "http_probe",
                "web_surface",
                "browse",
                "run_command",
                "vuln_scan",
                "content_discovery",
                "web_scan",
                "smb_enum",
                "local_context",
                "remote_exec",
                "privesc_scan",
                "upload_file",
                "win_exec",
                "exploit_run",
                "snmp_probe",
                "exploit_search",
                "sqlmap_scan",
                "cred_test",
                "hash_crack",
                "ad_enum",
                "runbook_list",
                "runbook_read",
                "vault_search",
                "vault_read",
                "vault_write",
                "asset_upsert",
                "explore_record",
                "validate_access",
                "web_login",
                "web_crack",
                "run_script",
                "job_status",
                "job_cancel",
                "skill_list",
                "skill_read",
                "web_search",
                "web_fetch",
                "cve_lookup",
                "research_device",
            ),
            write_scope=("targets", "scratch", "kb"),
            instructions=INSTRUCTIONS,
            rules=tuple(brief_mod.RULES["attack"]),
            max_steps=7,
            # 0 = unlimited. Attack is a campaign: it ends on proof or on the
            # workflow's progress guards, not on an arbitrary turn number.
            max_iterations=0,
            # days are allowed; the campaign's own stall guard is the real bound
            max_seconds=0,
        )
        self.task = task
        self.objective = objective
        self.resume = resume
        self._plan: tasklist.TaskList | None = None
        self._current: tasklist.Step | None = None

    # ---- lifecycle -----------------------------------------------------
    def preflight(self, ctx: Ctx) -> str | None:
        if ctx.scope is None or not ctx.scope.networks:
            return (
                "attack mode needs an engagement note with `networks:` in its frontmatter. "
                "Create vault/targets/engagement/<name>.md with:\n"
                "---\ntype: engagement\nnetworks: [192.168.1.0/24]\n"
                "authorization: \"owner of this lab\"\n---"
            )
        if not ctx.authorized:
            # Every tool that touches a target checks this, so an unauthorized
            # run cannot do anything except read. Refusing up front is honest;
            # the alternative is an iteration spent on a blocked scan.
            return (
                "attack mode needs authorization on: every target-facing tool is "
                "gated until you enable it.\n"
                "Type `/auth` in the console, then run the goal again."
            )
        return None

    @property
    def plan(self) -> tasklist.TaskList:
        if self._plan is None:
            raise RuntimeError("plan not initialised")
        return self._plan

    def _seed_named_hosts(self, ctx: Ctx) -> list[str]:
        """A single-host scope is a host we were handed, not one to discover.

        Without this the plan starts at "recon" and burns an iteration finding
        an address the operator already named, because the asset tree is empty.
        """
        import ipaddress

        from .. import tree

        named: list[str] = []
        for network in list(getattr(ctx.scope, "networks", ()) or ()) + list(
            getattr(ctx.scope, "focus", ()) or ()
        ):
            try:
                network = ipaddress.ip_network(str(network), strict=False)
            except ValueError:
                continue
            if network.num_addresses <= 2:
                named.append(str(network.network_address))
        seeded: list[str] = []
        for address in dict.fromkeys(named):
            try:
                tree.upsert_asset("host", address, address, attrs={"address": address})
                seeded.append(address)
            except (OSError, ValueError):
                continue
        return seeded

    def bootstrap(self, ctx: Ctx) -> str:
        journal = super().bootstrap(ctx)
        self.task = self.task or ctx.session
        from .. import workspace as workspace_mod

        self._plan = tasklist.TaskList.load(
            self.task, base=workspace_mod.note(ctx.session, "tasks"))
        if self.objective:
            self._plan.objective = tasklist.seed_objective(self.objective)
        elif not self._plan.objective:
            self._plan.objective = tasklist.seed_objective("")
        if not graph.nodes(self.task, "goal"):
            graph.add_goal(self.task, self._plan.objective)
        # A run that died before acting leaves its step blocked. Reopen those
        # before reconciling, or the next run finds an empty frontier and
        # quiesces at zero iterations - it looks exactly like giving up.
        # (preflight runs before the plan is loaded, so it cannot do this.)
        named = self._seed_named_hosts(ctx)
        reopened = self._plan.release_transient()
        tasklist.reconcile(self._plan, self._plan.objective)
        recon = self._plan.steps.get("recon")
        if named and recon is not None and recon.status in ("pending", "ready"):
            # the operator named the target: discovery would find only it
            self._plan.complete(recon.key, f"target supplied by scope: {', '.join(named)}")
            tasklist.reconcile(self._plan, self._plan.objective, ctx.facts)
        if reopened:
            ctx.log("plan", f"reopened {reopened} blocked step(s) from the last run",
                    ok=True)
        self._load_history(ctx)
        self._plan.save()
        return journal

    def _load_history(self, ctx: Ctx) -> None:
        """Carry facts and tried templates over, but only for the same network.

        Iteration 2 of this run has them in memory; the next *run* has to read
        them back or it repeats reconnaissance. What must not happen is carrying
        `port:80 / service:http` from last night's LAN into a hotspot run: the
        stored history belongs to a scope, and a different scope starts clean.
        """
        import json

        self._ctx = ctx
        from .. import workspace as workspace_mod

        folder = workspace_mod.state(ctx.session)
        current = ctx.scope.describe() if ctx.scope else ""

        def load(name: str):
            try:
                data = json.loads((folder / name).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            if isinstance(data, dict):
                if data.get("scope", "") != current:
                    return None          # learned on a different network
                return data.get("values")
            return None                  # unlabelled legacy history: unusable

        facts = load("facts.json")
        if facts is None and (folder / "facts.json").exists():
            ctx.log("plan", "ignored facts from a different network", ok=False)
        ctx.facts |= {str(fact) for fact in facts or () if str(fact)}

        tried = load("tried.json")
        if tried:
            ctx.templates_tried = {str(row) for row in tried if str(row)}
        if not hasattr(ctx, "templates_tried"):
            ctx.templates_tried = set()
        if ctx.facts or ctx.templates_tried:
            ctx.log("plan", f"resumed with {len(ctx.facts)} fact(s) and "
                            f"{len(ctx.templates_tried)} template(s) already tried",
                    ok=True)

    def save_history(self) -> None:
        """Write what this run proved and tried, for the next run to pick up."""
        import json

        ctx = getattr(self, "_ctx", None)
        if ctx is None or not self.task:
            return
        from .. import workspace as workspace_mod

        folder = workspace_mod.state(ctx.session)
        scope = ctx.scope.describe() if ctx.scope else ""
        try:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "facts.json").write_text(
                json.dumps({"scope": scope, "values": sorted(ctx.facts)}),
                encoding="utf-8")
            tried = sorted(getattr(ctx, "templates_tried", set()) or set())
            (folder / "tried.json").write_text(
                json.dumps({"scope": scope, "values": tried}), encoding="utf-8")
        except OSError:
            pass

    def stop_description(self) -> str:
        return "every step in the task todolist is done or blocked, and coverage is complete"

    # ---- per-iteration -------------------------------------------------
    def focus(self, ctx: Ctx) -> str:
        step = self._current
        base = f"{ctx.goal}"
        return f"{base} — current step: {step.title}" if step else base

    def extra_sections(self, ctx: Ctx) -> list[tuple[str, int, str]]:
        sections: list[tuple[str, int, str]] = []
        plan = self.plan if self._plan else None
        if plan is None:
            return sections

        tasklist.reconcile(plan, plan.objective)

        from .. import phases as phases_mod

        phase = phases_mod.current(plan)
        sections.append((
            "PHASE",
            95,
            f"{phase.label} — you are in this phase now.\n"
            f"This phase is finished when: {phases_mod.EXIT_CRITERIA[phase]}.\n"
            "Do not skip ahead: work the step you are given.",
        ))

        from .. import runbooks as runbooks_mod

        listed = runbooks_mod.for_phase(phase.value)[:3]
        if listed:
            lines = ["Flows that fit this phase. Read one before improvising:"]
            for book in listed:
                flows = ", ".join(book.workflows) or "-"
                lines.append(f"- {book.name}: {book.purpose} [{flows}]")
            sections.append(("RUNBOOKS", 88, "\n".join(lines)))

        step = plan.next_step()
        self._current = step
        if step is None:
            done = sum(1 for item in plan.steps.values() if item.status == "done")
            sections.append(
                (
                    "PLAN STATUS",
                    92,
                    f"no ready steps left ({done}/{len(plan.steps)} done). "
                    "Write the findings summary and finish.",
                )
            )
        else:
            updated = plan.claim(step.key)
            self._current = updated or step
            ctx.step_kind = self._current.kind
            others = [item.key for item in plan.frontier() if item.key != self._current.key][:4]
            lines = [
                f"objective: {plan.objective}",
                f"CURRENT STEP: {self._current.key} — {self._current.title}",
                f"do: {self._current.intent}",
                f"progress: {plan.counts()}",
            ]
            if others:
                lines.append("also ready (do NOT do these now): " + ", ".join(others))
            sections.append(("TODOLIST", 95, "\n".join(lines)))

        if self.task:
            coverage = graph.render_coverage(self.task)
            if coverage:
                sections.append(("COVERAGE (asset graph)", 84, coverage))
        return sections

    def next_hint(self, ctx: Ctx) -> str:
        step = self._current
        if step is None:
            return "No ready step. Summarise findings in a note and call final_answer with status=done."
        # Only events from THIS iteration mean the step has been acted on. Using
        # the cumulative list told every iteration after the first to "record the
        # outcome and finish", so the model stopped executing steps entirely.
        acted_this_iteration = any(
            event.iteration == ctx.iteration for event in ctx.events
        )
        if acted_this_iteration:
            return (
                f"Finish step {step.key}: record the outcome with explore_record, then "
                "call final_answer."
            )
        call = tasklist.suggest_call(step, ctx.scope)
        if call:
            name, arguments = call
            rendered = ", ".join(f'{k}="{v}"' for k, v in arguments.items())
            return (
                f"Execute step {step.key} now. Call exactly this:\n"
                f"  {name}({rendered})\n"
                "Do not substitute another tool or another target. Then call final_answer."
            )
        return f"Execute step {step.key} now: {step.intent}"

    def expected_call(self, ctx: Ctx):
        """What the current step dispatches - used to guarantee progress."""
        if self._current is None:
            return None
        return tasklist.suggest_call(self._current, ctx.scope)

    def active_tools(self, ctx: Ctx) -> tuple[str, ...]:
        """Phase tools, trimmed again to the one tool this step asked for.

        Small models mis-select from a wide menu and invent arguments; the
        local-model literature is unambiguous about it. The plan already knows
        which tool a step needs, so offering only that plus bookkeeping is the
        biggest reliability win available here.
        """
        from .. import phases as phases_mod

        base = phases_mod.tools_for(self.phase(ctx), self.tools)
        if self._current is not None and self._current.kind == "report":
            # writing the report: notes only, no scanners
            notes = tuple(
                name for name in ("vault_write", "vault_read", "vault_search",
                                  "runbook_list", "runbook_read", "explore_record")
                if name in self.tools
            )
            return notes or base
        call = tasklist.suggest_call(self._current, ctx.scope) if self._current else None
        if not call:
            return base
        # Deliberately NOT runbook_read / vault_read: a 9B offered a reading
        # tool will read instead of acting, and the iteration is lost. The
        # brief already lists the flows that fit this phase.
        keep = {
            call[0],
            "explore_record",
            "vault_write",
            "validate_access",
        }
        # the suggested tool is ALWAYS present, even if this phase does not
        # normally offer it - otherwise the step dispatches to a tool the model
        # cannot call
        ordered = [call[0]] + [name for name in base if name in keep and name != call[0]]
        narrowed = tuple(dict.fromkeys(ordered))
        return narrowed or base

    def has_work(self, ctx: Ctx) -> bool:
        """Is there anything left to try?

        The plan is the whole of it: recon steps, one attack step per host, and
        the report. When it is empty and the objective is not proven, there is
        nothing further to dispatch - every fitting template has been tried.
        """
        if self._plan is None:
            return True
        tasklist.reconcile(self._plan, self._plan.objective, ctx.facts)
        return self._plan.next_step() is not None

    def after_iteration(self, ctx: Ctx, verdict: brief_mod.Verdict) -> None:
        if self._plan is None or self._current is None:
            return
        used = [event for event in ctx.events if event.iteration == ctx.iteration]
        # What counts as "did the step" depends on the step. A report step is
        # satisfied by writing; an assessment step is only satisfied by touching
        # the target. Letting note-writing complete an assessment is exactly how
        # a run can claim coverage it never earned.
        # Derived, not hand-maintained. A literal list silently omitted every
        # tool added after it was written, so upnp/mdns/services steps could
        # never complete. Everything that is not bookkeeping touches a target.
        from .. import tools as tools_mod
        bookkeeping = {
            "vault_write", "vault_read", "vault_search", "asset_upsert",
            "explore_record", "runbook_list", "runbook_read", "local_context",
        }
        network = set(tools_mod.CATALOG) - bookkeeping
        notes = {"vault_write", "asset_upsert", "explore_record"}
        allowed = (network | notes) if self._current.kind == "report" else network
        # "acted" means something actually worked. A command that failed counts
        # as an attempt, not as progress - otherwise `nmap: unrecognized option`
        # marks reconnaissance complete and the plan collapses.
        acted = any(event.tool in allowed and event.ok for event in used)

        if verdict.status == "blocked":
            self._plan.block(self._current.key, verdict.summary or "agent reported blocked")
        elif not acted:
            # An attack step is retried until every fitting template has had a
            # turn - each retry dispatches the next one. Everything else gets
            # the usual single retry before it is considered stuck.
            cap = 6 if self._current.key.startswith("engage:") else 1
            if self._current.attempts >= cap:
                self._plan.release(self._current.key)
                self._plan.block(
                    self._current.key,
                    "no template succeeded; every fitting plan was tried",
                )
            else:
                self._plan.release(self._current.key)
        else:
            evidence = verdict.summary or (verdict.evidence[0] if verdict.evidence else "")
            self._plan.complete(self._current.key, evidence)

        tasklist.reconcile(self._plan, self._plan.objective, ctx.facts)
        self._plan.save()

    # ------------------------------------------------------------------
    # objective proof
    # ------------------------------------------------------------------
    ACCESS_WORDS = (
        "access", "admin", "root", "credential", "password", "login", "log in",
        "foothold", "compromise", "domain admin", "shell", "escalat", "privilege",
        "takeover", "own the", "breach", "loot",
    )

    def _needs_proof(self, ctx: Ctx | None = None) -> bool:
        """Does this engagement's objective require demonstrated access?

        Checks the operator's goal as well as the plan objective: the seeded
        default objective ("map the network and escalate") does not contain the
        goal's wording, and an access objective must not slip through simply
        because the goal text lived somewhere else.
        """
        texts = [(self._plan.objective if self._plan else "") or ""]
        if ctx is not None:
            texts.append(ctx.goal or "")
        lowered = " ".join(texts).lower()
        return any(word in lowered for word in self.ACCESS_WORDS)
    CLAIM_WORDS = (
        "admin access", "gained access", "got access", "obtained access",
        "successfully logged", "logged in", "authenticated as", "password is",
        "credentials found", "credential obtained", "access achieved", "root access",
    )

    # A finding only proves an *access* objective if it is about access. An open
    # SNMP community is a real finding and not root; treating any finding as
    # proof let the run declare victory on a port scan.
    # Strong evidence only. "admin" or "system" on their own appear in ordinary
    # scan output; these are the forms that mean access was actually obtained.
    _ACCESS_EVIDENCE = (
        "uid=0", "nt authority\\system", "root shell", "shell as root",
        "logged in as", "authenticated as", "access granted", "root access",
        "administrator password", "password is ", "password: ",
        "verified credential", "cracked password", "session opened",
    )

    # ...and the forms that mean the opposite. "unauthenticated" contains
    # "authenticated", which once proved a root objective on an open port.
    _NO_ACCESS = (
        "unauthenticated", "not authenticated", "no password", "without password",
        "no credential", "access denied", "login failed", "authentication failed",
        "anonymous", "not authorized", "unauthorized",
    )

    def _proves_access(self, text: str) -> bool:
        low = str(text or "").lower()
        if any(negative in low for negative in self._NO_ACCESS):
            return False
        return any(needle in low for needle in self._ACCESS_EVIDENCE)

    def _proof(self) -> str:
        """A verified access primitive, or ''. Claims are not proof."""
        if not self.task:
            return ""
        for credential in tree.credentials():
            marker = str(credential.meta.get("verified", "")).lower()
            if marker in ("true", "yes", "1"):
                return f"verified credential {credential.path.stem}"
        # Findings can arrive two ways: the asset tree (asset_upsert) or the
        # exploration graph (add_finding). Both count - but only access findings
        # satisfy an access objective.
        for finding in tree.findings():
            if self._proves_access(f"{finding.title} {finding.body}"):
                return f"finding {finding.path.stem}"
        for node in graph.nodes(self.task, "finding"):
            # the same bar as the asset tree: it has to be about access. A
            # finding node alone is not victory - any finding used to count,
            # which let a run "prove" root on a port scan.
            if self._proves_access(f"{node.title} {node.note.body}"):
                return f"finding {node.stem}"
        return ""

    def _proof_or_refusal(self, ctx: Ctx, verdict: brief_mod.Verdict) -> tuple[bool, str] | None:
        """Block completion when the objective was never actually achieved.

        This is the guard against the worst failure mode this tool can have: an
        agent that reads its own notes back, mistakes them for evidence, and
        reports access it never obtained. A false positive in a client report is
        worse than no finding at all.
        """
        if not self._needs_proof(ctx):
            return None
        proof = self._proof()
        if proof:
            return None

        claim = " ".join((verdict.summary or "").lower().split())
        claimed = next((word for word in self.CLAIM_WORDS if word in claim), "")
        if claimed:
            return False, (
                f"You reported '{claimed}' but nothing supports it: there is no verified "
                "credential and no finding in the asset graph, and no authentication was "
                "attempted. Reading notes you wrote yourself is not evidence. Either "
                "demonstrate the access with a tool result, or report it as unproven."
            )
        return False, (
            "The objective is access, but no verified credential or finding exists. "
            "The plan being exhausted does not mean the objective was met. Keep working, "
            "or finish with status=blocked and say what stopped you."
        )

    # ------------------------------------------------------------------
    def make_workflow(self, ctx: Ctx, echo=None, report=None):
        """The per-iteration engine: recon -> plan -> execute -> review -> improve.

        `report` is called as each stage finishes, so the interface can show the
        iteration while it runs rather than after it ends.
        """
        # 0.2 uses the campaign director. The old eight-pass workflow stays
        # available as a fallback for tests and for operators who need to
        # compare behaviour: TERANOVA_CAMPAIGN=0.
        if os.environ.get("TERANOVA_CAMPAIGN", "1").strip().lower() not in (
                "0", "off", "false", "no"):
            from ..campaign import Campaign

            return Campaign(self, ctx, echo=echo, report=report)
        from .. import workflow as workflow_mod

        return workflow_mod.AttackWorkflow(self, ctx, echo=echo, report=report)

    def accept(self, ctx: Ctx, verdict: brief_mod.Verdict) -> tuple[bool, str]:
        plan = self.plan
        done = [step for step in plan.steps.values() if step.status == "done"]
        blocked = [step for step in plan.steps.values() if step.status == "blocked"]

        if not plan.finished():
            tasklist.reconcile(plan, plan.objective)
            plan.save()
            pending = plan.pending()
            if pending:
                preview = ", ".join(step.key for step in pending[:6])
                return False, (
                    f"Not finished: {len(pending)} step(s) still open ({preview}). "
                    "Continue with the CURRENT STEP from the todolist."
                )

        # An exhausted plan only counts if real work was completed. "Blocked"
        # means attempted-and-failed, which is a valid outcome per step but not
        # a successful run on its own.
        if not done:
            return False, (
                "No step in the todolist has actually been completed. "
                f"({len(blocked)} blocked.) Execute the recon step for real: run "
                "net_scan with depth='discover' on the engagement subnet."
            )

        if self.task:
            coverage = graph.coverage(self.task)
            if coverage["untested_hosts"] or coverage["untested_services"]:
                return False, (
                    "Not finished: the asset graph has untested nodes "
                    f"(hosts {coverage['hosts_tested']}/{coverage['hosts_total']}, "
                    f"services {coverage['services_tested']}/{coverage['services_total']}). "
                    "Enumerate the rest before declaring done."
                )

        # Every plan and coverage gate has passed. Before accepting, require that
        # the actual objective is proven — a completed ladder is not a foothold.
        refusal = self._proof_or_refusal(ctx, verdict)
        if refusal is not None:
            _blocked, reason = refusal
            return False, reason

        # Derive evidence from the graph only when the model supplied none. An
        # intent counts as evidence only if it records a command that was run.
        if not verdict.evidence:
            recorded = [
                node for node in graph.nodes(self.task or ctx.session, "intent")
                if str(node.meta.get("action", "")).strip()
            ]
            verdict.evidence = [node.stem for node in recorded][:5]
        if verdict.evidence and not verdict.done:
            verdict.status = "done"
            verdict.summary = verdict.summary or (
                f"accepted on completed plan and full coverage "
                f"({len(verdict.evidence)} anchored finding(s))"
            )
        return super().accept(ctx, verdict)

    def finish(self, ctx: Ctx, verdict: brief_mod.Verdict, accepted: bool, journal: str) -> None:
        if self._plan is not None:
            try:
                self._plan.save()
            except (OSError, ValueError):
                pass
        if self.task and accepted:
            # a report is written when the engagement is completed; a failed
            # run is recorded in the journal and the saved instances
            try:
                from .. import report

                report.write(self.task)
            except (OSError, ValueError):
                pass
        super().finish(ctx, verdict, accepted, journal)
