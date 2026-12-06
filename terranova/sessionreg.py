"""Session ids: one session per engagement, numbered like 00001.

A "session" used to be one *run*: `2026-12-04_09-59_attack_scan-the-gateway-...`
- 60 characters, one per attempt, and every new run on the same network started
a new one. The operator works a network, not a run, so a session now belongs to
the engagement (the scope) and runs append to it:

    00001  scope 172.20.10.0/28   goal "scan the gateway for vulns"
           run 1: attack  · 09:59 · 8 iter · exhausted
           run 2: attack  · 10:14 · 3 iter · exhausted

Numbers are short because they are typed (`/sessions 00002`) and shown in the
footer, and they are allocated chronologically: 00001, 00002, ...
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import config, vault

STATE_FILE = "sessions.json"


def _path() -> Path:
    return config.VAULT_DIR / "sessions" / "_system" / STATE_FILE


def _load() -> dict:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("next", 1)
    data.setdefault("sessions", {})
    return data


def _save(state: dict) -> None:
    path = _path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def task_for(scope: str) -> str:
    """The engagement task id that a scope maps to (same naming as engagement.py)."""
    return f"eng-{vault.slug(scope, 40)}" if scope else "engagement"


def current(scope: str) -> str:
    """The session for this engagement, allocated if this network is new."""
    scope = (scope or "").strip()
    state = _load()
    sessions = state["sessions"]
    matches = [sid for sid, entry in sessions.items()
               if entry.get("scope", "") == scope]
    if matches:
        session = max(matches, key=lambda sid: sessions[sid].get("updated", ""))
        state["active"] = session
        _save(state)
        return session
    number = int(state.get("next", 1))
    while f"{number:05d}" in sessions:
        number += 1
    session = f"{number:05d}"
    now = vault.now_iso()
    sessions[session] = {
        "id": session,
        "scope": scope,
        "task": task_for(scope),
        "networks": networks_of(scope),
        "created": now,
        "updated": now,
        "runs": [],
    }
    state["next"] = number + 1
    state["active"] = session
    _save(state)
    return session


def start_run(session: str, mode: str, goal: str) -> None:
    """Register the beginning of a run inside a session."""
    state = _load()
    entry = state["sessions"].setdefault(session, {
        "id": session, "scope": "", "task": "engagement",
        "created": vault.now_iso(), "runs": [],
    })
    entry.setdefault("runs", []).append({
        "started": vault.now_iso(),
        "mode": mode,
        "goal": goal,
        "status": "running",
        "iterations": 0,
    })
    entry["updated"] = vault.now_iso()
    state["active"] = session
    _save(state)


def finish_run(session: str, status: str, iterations: int = 0,
               done: bool = False) -> None:
    """Close the newest run of a session with its outcome."""
    state = _load()
    entry = state["sessions"].get(session)
    if not entry or not entry.get("runs"):
        return
    run = entry["runs"][-1]
    run["status"] = status
    run["iterations"] = int(iterations)
    run["done"] = bool(done)
    run["ended"] = vault.now_iso()
    entry["updated"] = vault.now_iso()
    # prune the file on very long engagements, keeping the record readable
    entry["runs"] = entry["runs"][-200:]
    _save(state)


def get(session: str) -> dict | None:
    return _load()["sessions"].get(session)


def entries() -> list[dict]:
    """Every session, newest first."""
    sessions = list(_load()["sessions"].values())

    def freshness(entry):
        return str(entry.get("updated") or entry.get("created") or "")

    return sorted(sessions, key=freshness, reverse=True)


# ---------------------------------------------------------------------------
# active session + operator metadata
# ---------------------------------------------------------------------------


def active() -> str:
    """The session the interface is working in, or '' when none is chosen.

    This is separate from `current(scope)`: the scope resolver decides which
    session an *automatic* run belongs to, while `active` is the operator's
    explicit choice and survives a restart.
    """
    state = _load()
    session = str(state.get("active") or "")
    return session if session in state["sessions"] else ""


def activate(session: str) -> str:
    """Make a session the active one. Returns the id, or '' if unknown."""
    state = _load()
    session = resolve(session) or session
    if session not in state["sessions"]:
        return ""
    state["active"] = session
    _save(state)
    return session


def label(session: str) -> str:
    entry = get(session) or {}
    return str(entry.get("label") or "")


def set_label(session: str, text: str) -> str:
    state = _load()
    session = resolve(session) or session
    entry = state["sessions"].get(session)
    if entry is None:
        return ""
    entry["label"] = " ".join(str(text or "").split())[:60]
    entry["updated"] = vault.now_iso()
    _save(state)
    return entry["label"]


def last_run(session: str) -> dict:
    entry = get(session) or {}
    runs = entry.get("runs") or []
    return dict(runs[-1]) if runs else {}


def networks_of(scope_text: str) -> list[str]:
    """CIDRs embedded in a scope description, for re-activating an engagement."""
    import re

    found = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", scope_text or "")
    return list(dict.fromkeys(found))


def create_for_scope(scope: str, label_text: str = "") -> str:
    """Allocate a NEW session for a scope, even if the scope already has one.

    Automatic runs reuse a network's session; an operator asking for a fresh
    campaign gets one. The new entry becomes active so the next run uses it.
    """
    state = _load()
    number = int(state.get("next", 1))
    while f"{number:05d}" in state["sessions"]:
        number += 1
    session = f"{number:05d}"
    now = vault.now_iso()
    state["sessions"][session] = {
        "id": session,
        "scope": (scope or "").strip(),
        "task": task_for(scope),
        "networks": networks_of(scope),
        "label": " ".join(str(label_text or "").split())[:60],
        "created": now,
        "updated": now,
        "runs": [],
    }
    state["next"] = number + 1
    state["active"] = session
    _save(state)
    return session


def resolve(reference: str) -> str:
    """A session id from a prefix like `00002` or `2`, or '' when unknown."""
    text = (reference or "").strip().lstrip("#")
    if not text:
        return ""
    state = _load()
    if text in state["sessions"]:
        return text
    if text.isdigit():
        padded = f"{int(text):05d}"
        if padded in state["sessions"]:
            return padded
    matches = [sid for sid in state["sessions"] if sid.startswith(text)]
    return matches[0] if len(matches) == 1 else ""


__all__ = ["active", "activate", "create_for_scope", "current", "entries",
           "finish_run", "get", "label", "last_run", "networks_of", "resolve",
           "set_label", "start_run", "task_for"]
