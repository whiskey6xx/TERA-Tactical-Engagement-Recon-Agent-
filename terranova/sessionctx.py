"""Which session is being worked on right now.

Graphs, assets, devices and notes are session state: they live in
`vault/sessions/<id>/` and vanish with the session. Only the runbooks
(`vault/runbooks/`) and Tera's personal journal (`vault/journal/`) are global.
This tiny module carries the current session id so the tree, graph and device
helpers can place files correctly without threading the id through everything.
"""

from __future__ import annotations

_current: str = ""


def set_session(session: str) -> None:
    global _current
    _current = str(session or "")


def get_session() -> str:
    return _current


def reset() -> None:
    set_session("")


def session_root(default: str = "_global") -> str:
    """`sessions/<id>` when in a session, otherwise a bookkeeping bucket."""
    return f"sessions/{_current or default}"


__all__ = ["get_session", "reset", "session_root", "set_session"]
