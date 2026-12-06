"""Mode contract.

A mode is a policy object, not a codebase. All four modes run through the
same `Runner` loop; they differ in four things:

    tools        which tools exist at all
    write_scope  where they may write in the vault
    brief        what context the model gets, and what "do this next" says
    accept       the machine-checkable condition for "this mode is done"

That split is what keeps four modes affordable on one small model: the
model never has to remember which mode it is in, because the brief and the
tool schema already encode it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .. import brief as brief_mod
from .. import config, vault
from ..context import Ctx


@dataclass
class ModeSpec:
    name: str
    title: str
    model_key: str = config.DEFAULT_MODEL
    tools: tuple[str, ...] = ()
    write_scope: tuple[str, ...] = ("scratch",)
    instructions: str = ""
    rules: tuple[str, ...] = ()
    max_steps: int = config.Budget.max_steps
    max_iterations: int = config.Budget.max_iterations
    max_seconds: int = config.Budget.max_seconds
    verify: str | None = None

    # ---- phase ----------------------------------------------------------
    def phase(self, ctx: Ctx):
        """Current phase. Modes without a phased plan report a single phase."""
        from .. import phases as phases_mod

        return phases_mod.Phase.RECON

    def expected_call(self, ctx: Ctx):
        """The exact call this step wants, or None if the mode has no plan."""
        return None

    def active_tools(self, ctx: Ctx) -> tuple[str, ...]:
        """Tools offered to the model. Unphased modes offer everything they have."""
        return self.tools

    def has_work(self, ctx: Ctx) -> bool:
        """False means the planner has no uncovered direction left: stop.

        This is the primary termination signal. Modes without a plan simply
        keep working until they accept or hit the turn ceiling.
        """
        return True

    # ---- lifecycle hooks -------------------------------------------------
    def preflight(self, ctx: Ctx) -> str | None:
        """Return a blocking reason, or None if the mode may run."""
        return None

    def bootstrap(self, ctx: Ctx) -> str:
        """Create or extend the session journal. Returns its vault path.

        A session survives runs (one per network), so a second run on the same
        engagement appends a run section instead of overwriting the first run's
        record.
        """
        from .. import workspace

        rel = workspace.note(ctx.session, "journal.md")
        existing = vault.read(rel)
        if existing is not None:
            vault.append(
                rel,
                f"Run — {vault.now_iso()}",
                f"- mode: {self.name}\n- goal: {ctx.goal}\n- status: running\n",
                {"status": "running", "updated": vault.now_iso(), "goal": ctx.goal},
            )
            return rel
        meta = {
            "type": "journal",
            "title": f"{self.title} — {ctx.goal[:60]}",
            "created": vault.now_iso(),
            "mode": self.name,
            "session": ctx.session,
            "status": "running",
            "tags": ["journal", self.name],
        }
        body = (
            f"# {self.title} — {ctx.goal[:80]}\n\n"
            f"## Summary\n\n- goal: {ctx.goal}\n- mode: {self.name}\n- status: running\n\n"
            f"## Request summary\n\n{ctx.goal.strip()}\n\n"
            f"## Stop condition\n\n{self.stop_description()}\n\n"
            f"## Run — {vault.stamp()}\n\n"
            f"- mode: {self.name}\n- goal: {ctx.goal}\n- status: running\n"
        )
        note = vault.write(rel, meta, body)
        try:
            from .. import index

            index.upsert(note)
        except Exception:
            pass
        return rel

    def stop_description(self) -> str:
        return "the mode-specific completion condition is met"

    def focus(self, ctx: Ctx) -> str:
        return ctx.goal

    def next_hint(self, ctx: Ctx) -> str:
        return ""

    def extra_sections(self, ctx: Ctx) -> list[tuple[str, int, str]]:
        return []

    def build_brief(self, ctx: Ctx, pushback: str = "", steering: list[str] | None = None) -> str:
        extra = list(self.extra_sections(ctx))
        failures = ctx.failed_recent(5)
        if failures:
            lines = [f"- {event.tool}: {event.detail[:90]}" for event in failures]
            extra.append(("FAILED THIS RUN — do not repeat", 93, "\n".join(lines)))

        # Facts parsed from tool output. Cheap for the model to read, and true
        # by construction: they came from the tools, not from the model's memory.
        memory = brief_mod.working_memory(ctx)
        if memory:
            extra.append(("WORKING MEMORY (computed - trust this over prose)", 96, memory))

        facts = sorted(getattr(ctx, "facts", ()) or ())
        if facts:
            concrete = [f for f in facts if "=" in f]
            kinds = [f for f in facts if "=" not in f]
            shown = concrete[:12] + kinds[:12]
            extra.append(("FACTS PROVEN BY TOOLS", 94, "\n".join(f"- {f}" for f in shown)))

        return brief_mod.build(
            mode=self.name,
            goal=ctx.goal,
            session=ctx.session,
            iteration=ctx.iteration,
            max_iterations=self.max_iterations,
            focus=self.focus(ctx),
            scope_line=ctx.scope.describe() if ctx.scope else "no engagement scope",
            focus_line=(
                ", ".join(str(net) for net in ctx.scope.focus)
                if ctx.scope and ctx.scope.focus
                else ""
            ),
            last_result=ctx.last_output[:1200],
            next_hint=self.next_hint(ctx),
            rules=list(self.rules) or brief_mod.RULES.get(self.name),
            extra=extra,
            pushback=pushback,
            steering=steering,
        )

    def accept(self, ctx: Ctx, verdict: brief_mod.Verdict) -> tuple[bool, str]:
        """Return (accepted, pushback)."""
        if verdict.status == "blocked":
            return False, f"the agent reported blocked: {verdict.summary or 'no reason given'}"
        if not verdict.done:
            return False, ""
        if not verdict.evidence:
            return False, (
                "You claimed done without evidence. Write the evidence into a vault note "
                "and return it in the evidence list."
            )
        return True, ""

    def after_iteration(self, ctx: Ctx, verdict: brief_mod.Verdict) -> None:
        """Bookkeeping the mode does after each bounded agent call.

        Runs before `accept`, so the stop check sees the updated state. This
        is where the todoslist gets marked done/blocked — outside the model,
        so a small model cannot forget to update its own plan.
        """
        return None

    def finish(self, ctx: Ctx, verdict: brief_mod.Verdict, accepted: bool, journal: str) -> None:
        note = vault.read(journal)
        if note is None:
            return
        # the runner knows why it stopped; do not record a stop as an unknown
        status = "complete" if accepted else str(
            getattr(ctx, "status", "") or "incomplete"
        )
        body = note.body.rstrip().replace("- status: running", f"- status: {status}")
        body += (
            f"\n\n## Outcome\n\n- status: **{status}**\n"
            f"- iterations: {ctx.iteration}\n- summary: {verdict.summary or '(none)'}\n"
        )
        if verdict.evidence:
            body += "- evidence:\n" + "\n".join(f"  - {item}" for item in verdict.evidence) + "\n"
        meta = dict(note.meta)
        meta["status"] = status
        meta["updated"] = vault.now_iso()
        vault.write(journal, meta, body)
