"""Thinking mode — offline review that turns operations into knowledge.

There is no target interaction here. The mode reads what the previous runs
produced and distils it into notes a 9B can actually reuse: technique cards
with preconditions, the exact command, what success looks like, and how it
fails. That is the "review attacks to improve the agent" loop.

The queue is built deterministically from the trees, so the model spends its
budget writing, not deciding what to read.
"""

from __future__ import annotations

from .. import brief as brief_mod
from .. import tree, vault
from ..context import Ctx
from .base import ModeSpec

INSTRUCTIONS = """You are TERA-NOVA in THINKING mode. You are offline.
Your job is to turn past operations into reusable knowledge.

Read journals, exploration trees and findings, then write short technique
notes into kb/techniques/ and skill cards into skills/.

Every technique note needs: when to use it, preconditions, the exact command
line, what success looks like, and the common failure modes. One concept per
note. Ground every claim in something already in the vault; do not speculate.
You may not touch the network in this mode.
Finish contract: when you stop, call final_answer with ONE JSON object:
{"status": "done" | "blocked" | "continue", "summary": "...", "evidence": ["..."], "next": "..."}.
No prose around it. status=done requires non-empty evidence; status=blocked
requires a concrete reason; status=continue means take another step next turn.
"""

RECENT_JOURNALS = 6
RECENT_ATTEMPTS = 12


def review_queue() -> list[str]:
    items: list[str] = []

    journals = list(vault.iter_notes("journal", kinds=("journal",)))
    for journal in journals[-RECENT_JOURNALS:]:
        status = journal.meta.get("status", "?")
        items.append(f"[[{journal.path.stem}]] journal ({status}) — {journal.title}")

    attempts: list = []
    for directory in vault.iter_notes("exploration"):
        attempts.append(directory)
    for note in attempts:
        verdict = note.meta.get("verdict", "info")
        if verdict in {"vuln", "progress", "dead_end"}:
            items.append(f"[[{note.path.stem}]] attempt ({verdict}) — {note.title}")

    for finding in tree.findings()[-10:]:
        items.append(f"[[{finding.path.stem}]] finding — {finding.title}")

    seen: set[str] = set()
    deduped: list[str] = []
    for item in reversed(items):
        key = item.split(" ")[0]
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return list(reversed(deduped))[-12:]


def coverage_gaps() -> list[str]:
    """Techniques seen in attempts that have no knowledge note yet."""
    covered = {n.path.stem for n in vault.iter_notes("kb/techniques")}
    gaps: list[str] = []
    for note in vault.iter_notes("exploration", kinds=("exploration",)):
        verdict = note.meta.get("verdict", "")
        if verdict not in {"vuln", "progress"}:
            continue
        stem = note.path.stem
        if stem in covered:
            continue
        gaps.append(f"{note.title} ({verdict}) — no kb/techniques note yet")
    return gaps[-8:]


class ThinkingMode(ModeSpec):
    def __init__(self):
        super().__init__(
            name="thinking",
            title="Thinking",
            model_key="4b",
            tools=("vault_search", "vault_read", "vault_write", "asset_upsert"),
            write_scope=("kb", "skills", "scratch"),
            instructions=INSTRUCTIONS,
            rules=tuple(brief_mod.RULES["thinking"]),
            max_steps=4,
            max_iterations=5,
        )

    def stop_description(self) -> str:
        return "at least one kb/ or skills/ note has been written this session"

    def focus(self, ctx: Ctx) -> str:
        return ctx.goal or "review recent operations and write reusable technique notes"

    def extra_sections(self, ctx: Ctx) -> list[tuple[str, int, str]]:
        sections: list[tuple[str, int, str]] = []
        queue = review_queue()
        if queue:
            sections.append(("REVIEW QUEUE", 82, "\n".join(f"- {item}" for item in queue)))
        gaps = coverage_gaps()
        if gaps:
            sections.append(("KNOWLEDGE GAPS", 78, "\n".join(f"- {item}" for item in gaps)))
        existing = [n.path.stem for n in vault.iter_notes("kb/techniques")][:15]
        if existing:
            sections.append(("EXISTING TECHNIQUE NOTES", 65, ", ".join(existing)))
        return sections

    def next_hint(self, ctx: Ctx) -> str:
        if not self._wrote_notes(ctx):
            return (
                "Pick one item from the review queue, read it with vault_read, then "
                "write a kb/techniques/<name>.md note using vault_write."
            )
        return "Write one more distinct note, or call final_answer with status=done."

    @staticmethod
    def _wrote_notes(ctx: Ctx) -> bool:
        return any(
            event.tool == "vault_write" and event.ok
            and (event.detail.startswith(("kb/", "skills/")))
            for event in ctx.events
        )

    def accept(self, ctx: Ctx, verdict: brief_mod.Verdict) -> tuple[bool, str]:
        ok, pushback = super().accept(ctx, verdict)
        if not ok and pushback:
            return ok, pushback
        if not self._wrote_notes(ctx):
            return False, (
                "No knowledge was written. This mode is only useful if it leaves "
                "behind a note in kb/techniques/ or skills/."
            )
        return True, pushback
