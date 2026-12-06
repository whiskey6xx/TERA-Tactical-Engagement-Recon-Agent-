"""TERA's own sheet — an RPG panel built from real evidence.

XP is **derived from the vault**, never incremented by the agent. That matters:
a counter can be farmed by repeating a command, whereas a host only counts once,
a credential only counts when it is verified, and a root only counts when the
transcript says `uid=0`. The sheet cannot lie about progress.

    host      +10   a live host recorded
    service   +5    an open port on a host
    finding   +25   something true and evidenced
    credential +50  a credential that actually authenticated
    root      +150  uid=0 / admin proven
    session   +200  an exploit that opened a shell

Levels use a square-root curve so early progress feels fast and the last level
is a grind, which is the honest shape of a pentest.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from . import tree

WEIGHTS = {
    "host": 10,
    "service": 5,
    "finding": 25,
    "credential": 50,
    "root": 150,
    "session": 200,
}

# rank names, one per level band
RANKS = (
    (1, "SCRIPT KITTEN"),
    (2, "OPERATOR"),
    (3, "RECON"),
    (4, "NETRUNNER"),
    (5, "GHOST"),
    (6, "BREAKER"),
    (7, "SOVEREIGN"),
)
MAX_LEVEL = len(RANKS)


def xp_for_level(level: int) -> int:
    """Total XP needed to *reach* a level."""
    if level <= 1:
        return 0
    return int(40 * (level - 1) ** 1.9)


def level_for(xp: int) -> int:
    level = 1
    while level < MAX_LEVEL and xp >= xp_for_level(level + 1):
        level += 1
    return level


def rank_for(level: int) -> str:
    name = RANKS[0][1]
    for threshold, label in RANKS:
        if level >= threshold:
            name = label
    return name


@dataclass
class Sheet:
    hosts: int = 0
    services: int = 0
    findings: int = 0
    credentials: int = 0
    roots: int = 0
    sessions: int = 0
    xp: int = 0
    level: int = 1
    rank: str = ""
    into_level: int = 0
    to_next: int = 0
    progress: float = 0.0
    phase: str = ""
    elapsed: str = ""
    next_up: str = ""
    milestones: str = ""

    def bar(self, width: int = 10) -> str:
        filled = int(round(self.progress * width))
        filled = max(0, min(width, filled))
        return "█" * filled + "▓" * (width - filled) if filled < width else "█" * width


def _root_evidence(title: str, body: str) -> bool:
    text = f"{title} {body}".lower()
    return "uid=0" in text or "root access" in text or "admin-" in text or "pwn3d" in text


def build(phase: str = "", elapsed: str = "", next_up: str = "",
          facts: set[str] | None = None, session: str = "") -> Sheet:
    """Compute the sheet from what is actually in the vault.

    `session` selects the engagement workspace (the asset graph moved there);
    without it the sheet reads the bookkeeping bucket and every counter looks
    dead even while a run is finding things.
    """
    sheet = Sheet()
    from . import sessionctx

    previous = sessionctx.get_session()
    if session:
        sessionctx.set_session(session)
    try:
        return _build(phase, elapsed, next_up, facts, sheet)
    finally:
        sessionctx.set_session(previous)


def _build(phase: str, elapsed: str, next_up: str,
           facts: set[str] | None, sheet: Sheet) -> Sheet:
    try:
        sheet.hosts = len(tree.hosts())
        sheet.services = len(tree.services())
        sheet.findings = len(tree.findings())
        sheet.credentials = len(tree.credentials())
    except Exception:  # noqa: BLE001
        pass

    for note in tree.findings():
        title = str(getattr(note, "title", ""))
        body = str(getattr(note, "body", ""))
        if _root_evidence(title, body):
            sheet.roots += 1
        if "session" in title.lower():
            sheet.sessions += 1

    try:
        from . import milestones
        sheet.milestones = milestones.summary(facts or set())
    except Exception:  # noqa: BLE001
        sheet.milestones = ""

    sheet.xp = (
        sheet.hosts * WEIGHTS["host"]
        + sheet.services * WEIGHTS["service"]
        + sheet.findings * WEIGHTS["finding"]
        + sheet.credentials * WEIGHTS["credential"]
        + sheet.roots * WEIGHTS["root"]
        + sheet.sessions * WEIGHTS["session"]
    )
    sheet.level = level_for(sheet.xp)
    sheet.rank = rank_for(sheet.level)

    floor = xp_for_level(sheet.level)
    ceiling = xp_for_level(sheet.level + 1) if sheet.level < MAX_LEVEL else floor
    span = max(1, ceiling - floor)
    sheet.into_level = sheet.xp - floor
    sheet.to_next = max(0, ceiling - sheet.xp) if sheet.level < MAX_LEVEL else 0
    sheet.progress = min(1.0, sheet.into_level / span) if sheet.level < MAX_LEVEL else 1.0

    try:
        from . import sessionreg

        sheet.sessions = len(sessionreg.entries())
    except Exception:  # noqa: BLE001
        pass

    sheet.phase = phase
    sheet.elapsed = elapsed
    sheet.next_up = next_up
    return sheet


def lines(sheet: Sheet, width: int) -> list[tuple[str, str]]:
    """TERA's panel: a compact sheet that fits the banner window."""
    rows: list[tuple[str, str]] = []

    # level, rank and the XP bar share one line
    head = f" LVL {sheet.level}  {sheet.rank}"
    bar = sheet.bar(10)
    tail = f"  {bar} {int(sheet.progress * 100):>3}%"
    rows.append(("class:stats.head", (head + tail)[:width]))

    def stat(label: str, value: int) -> tuple[str, str]:
        return ("class:stats.dim", f" {label:<10}{value:>4}")

    row = f" hosts {sheet.hosts:<4} services {sheet.services:<4} findings {sheet.findings:<4}"
    rows.append(("class:stats.line", row[:width]))
    row = f" creds {sheet.credentials:<4} roots    {sheet.roots:<4} sessions {sheet.sessions:<4}"
    rows.append(("class:stats.line", row[:width]))

    if sheet.phase:
        tail = f" phase {sheet.phase}"
        if sheet.elapsed:
            tail += f" · {sheet.elapsed}"
        rows.append(("class:stats.dim", tail[:width]))
    if sheet.milestones:
        rows.append(("class:stats.dim", f" {sheet.milestones}"[:width]))
    if sheet.next_up:
        rows.append(("class:stats.dim", f" next: {sheet.next_up}"[:width]))

    return rows
