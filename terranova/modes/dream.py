"""Dream mode — consolidation, offline.

This is the maintenance pass. Most of it is deterministic Python: rebuilding
the index, spotting duplicates, promoting what demonstrably worked into
runbooks, and reporting what is stale. The model then writes the narrative
summary that gives the next session its bearings.

Division of labour matters here. A 9B is bad at noticing that two notes are
the same; Python is good at it. A 9B is good at writing a compact summary;
Python is not. Each does its own half.
"""

from __future__ import annotations

import time

from .. import brief as brief_mod
from .. import index, tree, vault
from ..context import Ctx
from .base import ModeSpec

INSTRUCTIONS = """You are TERA-NOVA in DREAM mode. You are offline.
This is the consolidation pass over everything the agent has learned.

Python has already merged and indexed what it can; you are given a report.
Your job is to write the compact narrative that keeps the vault usable:
- promote repeat successes into a runbook note
- collapse stale or redundant notes into one denser note
- keep summaries short enough that a later brief can carry them

Never invent findings. Only reorganise and compress what already exists.
You may not touch the network.
Finish contract: when you stop, call final_answer with ONE JSON object:
{"status": "done" | "blocked" | "continue", "summary": "...", "evidence": ["..."], "next": "..."}.
No prose around it. status=done requires non-empty evidence; status=blocked
requires a concrete reason; status=continue means take another step next turn.
"""

SCRATCH_TTL_DAYS = 14


def duplicates() -> list[str]:
    """Notes that look like the same thing recorded twice."""
    seen: dict[str, list[str]] = {}
    for note in vault.iter_notes("kb/techniques"):
        key = note.path.stem
        seen.setdefault(key, []).append(note.rel)
    return [f"{len(paths)} copies of {key}" for key, paths in seen.items() if len(paths) > 1]


def successes() -> dict[str, list[str]]:
    """Attempts that actually worked, grouped by hypothesis."""
    groups: dict[str, list[str]] = {}
    for note in vault.iter_notes("exploration", kinds=("exploration",)):
        if note.meta.get("verdict") not in {"vuln", "progress"}:
            continue
        key = " ".join(note.title.lower().split()[:4]) or "unspecified"
        groups.setdefault(key, []).append(note.path.stem)
    return {key: stems for key, stems in groups.items() if len(stems) >= 2}


def promote_runbooks() -> list[str]:
    """Write a runbook note for anything that succeeded repeatedly."""
    written: list[str] = []
    groups = successes()
    if not groups:
        return written
    lines = ["# Observed successes", "", "## Summary", ""]
    for key, stems in sorted(groups.items(), key=lambda item: -len(item[1]))[:10]:
        lines.append(f"- {key} — succeeded {len(stems)}x")
    lines += ["", "## Evidence", ""]
    for key, stems in sorted(groups.items(), key=lambda item: -len(item[1]))[:10]:
        lines.append(f"### {key}")
        lines += [f"- [[{stem}]]" for stem in stems[:6]]
        lines.append("")
    rel = "kb/runbooks/observed-successes.md"
    meta = {
        "type": "runbook",
        "title": "Observed successes",
        "created": vault.now_iso(),
        "tags": ["runbook", "dream"],
    }
    try:
        note = vault.write(rel, meta, "\n".join(lines))
        index.upsert(note)
        written.append(rel)
    except (OSError, ValueError):
        pass
    return written


def stale_scratch() -> list[str]:
    cutoff = time.time() - SCRATCH_TTL_DAYS * 86400
    out = []
    try:
        for note in vault.iter_notes("scratch"):
            if note.path.stat().st_mtime < cutoff:
                out.append(note.rel)
    except OSError:
        pass
    return out


def prepare(ctx: Ctx) -> str:
    """Deterministic consolidation. Returns a report for the brief."""
    changed = index.reindex(force=False)
    runbooks = promote_runbooks()
    stats = index.stats()

    hosts = tree.hosts()
    findings = tree.findings()
    attempts_total = len(tree.attempts(ctx.session)) if ctx.session else 0
    dups = duplicates()
    stale = stale_scratch()
    won = successes()

    lines = [
        f"notes_indexed={stats['notes']} changed_this_pass={changed}",
        f"hosts={len(hosts)} findings={len(findings)} attempts_in_session={attempts_total}",
        f"repeated_successes={len(won)} runbooks_written={len(runbooks)}",
    ]
    if dups:
        lines.append("possible duplicates: " + "; ".join(dups[:5]))
    if stale:
        lines.append(f"stale scratch notes ({SCRATCH_TTL_DAYS}d+): " + ", ".join(stale[:8]))
    if runbooks:
        lines.append("wrote: " + ", ".join(runbooks))
    return "\n".join(lines)


class DreamMode(ModeSpec):
    def __init__(self, aggressive: bool = False):
        super().__init__(
            name="dream",
            title="Dream",
            model_key="4b",
            tools=("vault_search", "vault_read", "vault_write"),
            write_scope=("kb", "skills", "scratch", "targets"),
            instructions=INSTRUCTIONS,
            rules=tuple(brief_mod.RULES["dream"]),
            max_steps=3,
            max_iterations=3,
        )
        self.aggressive = aggressive
        self._report = ""

    def stop_description(self) -> str:
        return "a consolidation summary note exists and the index is rebuilt"

    def bootstrap(self, ctx: Ctx) -> str:
        rel = super().bootstrap(ctx)
        self._report = prepare(ctx)
        return rel

    def focus(self, ctx: Ctx) -> str:
        return ctx.goal or "consolidate the vault so the next run starts smarter"

    def extra_sections(self, ctx: Ctx) -> list[tuple[str, int, str]]:
        sections: list[tuple[str, int, str]] = []
        if self._report:
            sections.append(("CONSOLIDATION REPORT", 88, self._report))
        if self.aggressive:
            stale = stale_scratch()
            if stale:
                sections.append(("STALE NOTES TO COLLAPSE", 75, "\n".join(f"- {item}" for item in stale[:10])))
        return sections

    def next_hint(self, ctx: Ctx) -> str:
        wrote = any(e.tool == "vault_write" and e.ok for e in ctx.events)
        if not wrote:
            return (
                "Write a consolidation summary to kb/consolidation-<date>.md: what changed, "
                "what to remember next time, and what is now redundant."
            )
        return "Call final_answer with status=done and the note path as evidence."

    def accept(self, ctx: Ctx, verdict: brief_mod.Verdict) -> tuple[bool, str]:
        wrote = any(
            e.tool == "vault_write" and e.ok and e.detail.startswith(("kb/", "skills/"))
            for e in ctx.events
        )
        if not wrote:
            return False, "No consolidation note was written; the pass produced nothing durable."
        return super().accept(ctx, verdict)
