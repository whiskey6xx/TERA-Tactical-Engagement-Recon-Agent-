"""Utility mode — one concrete task, with a real completion loop.

The original draft chained four `agent.run()` calls and told the model to
"kill the process" when finished. Neither works: `run()` resets memory each
time, and the agent has no tool that can end its own run. This version keeps
the same four beats but makes the loop real:

    establish -> act -> verify -> decide

The decision is made by Python from a structured verdict, and an optional
`--verify` command makes completion machine-checkable rather than a claim.
"""

from __future__ import annotations

from .. import brief as brief_mod
from .. import policy
from ..context import Ctx
from .base import ModeSpec

INSTRUCTIONS = """You are TERA-NOVA, a small autonomous operator running locally on a Steam Deck.
UTILITY mode: complete ONE concrete request, then stop.

Method:
1. ACT FIRST. Take the single smallest action that moves the goal forward.
   Search the vault only when you need a fact you do not already have; never
   search for the goal text itself.
2. Record what you learned with asset_upsert before moving on.
3. When the goal is satisfied, gather evidence and call final_answer.
   Do not repeat a tool you have already called with the same input.

Be terse. One tool call per step. Never invent command output.
If the request assumes earlier success ("now that you have access..."), verify it
first: check the asset tree for a credential or finding. If none exists, say so
instead of proceeding on the assumption.

You write into the session workspace only; asset_upsert records findings/services/hosts, vault_write records notes.
Finish contract: when you stop, call final_answer with ONE JSON object:
{"status": "done" | "blocked" | "continue", "summary": "...", "evidence": ["..."], "next": "..."}.
No prose around it. status=done requires non-empty evidence; status=blocked
requires a concrete reason; status=continue means take another step next turn.
"""


class UtilityMode(ModeSpec):
    def __init__(self, verify: str | None = None):
        super().__init__(
            name="utility",
            title="Utility",
            tools=(
                "run_command",
                "net_scan",
                "vault_search",
                "vault_read",
                "vault_write",
                "asset_upsert",
            ),
            write_scope=("sessions", "kb"),
            instructions=INSTRUCTIONS,
            rules=tuple(brief_mod.RULES["utility"]),
            max_steps=4,
            max_iterations=6,
            verify=verify,
        )

    def stop_description(self) -> str:
        if self.verify:
            return f"the goal is satisfied and `{self.verify}` exits 0"
        return "the goal is satisfied and the agent submits evidence"

    def next_hint(self, ctx: Ctx) -> str:
        if not ctx.events:
            return (
                "Take the first action now. If the objective needs network facts, use "
                "net_scan or run_command. If it is about notes, use vault_write. "
                "Do not search the vault for this session's own goal."
            )
        if not ctx.commands and not any(e.tool == "vault_write" and e.ok for e in ctx.events):
            return "You have taken no real action yet. Pick one tool and use it now."
        if all(e.tool in {"vault_search", "vault_read"} for e in ctx.events):
            return (
                "Reading is not progress. Act: run the command or write the note, "
                "then verify the result."
            )
        return (
            "Take the single next step. If the objective is already satisfied, write "
            "the evidence into a note and call final_answer with status=done."
        )

    def accept(self, ctx: Ctx, verdict: brief_mod.Verdict) -> tuple[bool, str]:
        ok, pushback = super().accept(ctx, verdict)
        if not ok:
            return ok, pushback
        if self.verify:
            result = policy.run(self.verify, authorized=True, timeout=120)
            if not result.ok:
                return False, (
                    f"Your completion claim failed verification.\n"
                    f"command: {self.verify}\noutput:\n{result.output[:500]}\n"
                    "Fix the actual problem, then finish again."
                )
        return True, ""
