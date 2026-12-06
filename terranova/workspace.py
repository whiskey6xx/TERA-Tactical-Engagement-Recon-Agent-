"""Per-session workspace: everything one engagement creates lives here.

The vault is the brain; a session is a piece of work. Keeping the two apart is
what makes the vault readable: notes and runbooks stay timeless, while plans,
scripts, logs, reports and the journal for one engagement sit together under
`vault/sessions/<id>/` and can be read, archived (or deleted) as a unit.

Layout for session `00001`:

    vault/sessions/00001/
        journal.md      diary entry per session (what happened, in order)
        trace.jsonl     machine trace of prompts and decisions
        events.jsonl    event stream
        scripts/        generated automation scripts and job logs
        plans/          rendered plan instances (audit)
        state/          todolist + facts + tried templates (working memory)
        notes/          findings, ideas, improvements for this session
        report.md       the engagement report
"""

from __future__ import annotations

from pathlib import Path

from . import config

SUBDIRS = ("scratch", "plans", "tasks", "scripts", "graphs", "notes", "assets")


def sessions_root() -> Path:
    return config.VAULT_DIR / "sessions"


def root(session: str) -> Path:
    return sessions_root() / (session or "unknown")


def ensure(session: str) -> Path:
    base = root(session)
    base.mkdir(parents=True, exist_ok=True)
    for name in SUBDIRS:
        (base / name).mkdir(parents=True, exist_ok=True)
    return base


def path(session: str, *parts: str) -> Path:
    return root(session).joinpath(*parts)


def journal(session: str) -> Path:
    return path(session, "journal.md")


def trace(session: str) -> Path:
    return path(session, "trace.jsonl")


def events(session: str) -> Path:
    return path(session, "events.jsonl")


def report(session: str) -> Path:
    return path(session, "report.md")


def scripts(session: str) -> Path:
    directory = path(session, "scripts")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def plans(session: str) -> Path:
    directory = path(session, "plans")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def state(session: str) -> Path:
    return tasks(session)


def tasks(session: str) -> Path:
    directory = path(session, "tasks")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def scratch(session: str) -> Path:
    directory = path(session, "scratch")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def graphs(session: str) -> Path:
    directory = path(session, "graphs")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def assets(session: str) -> Path:
    directory = path(session, "assets")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def notes(session: str) -> Path:
    directory = path(session, "notes")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def adopt(session: str) -> int:
    """Move work done before a session existed into that session.

    Scope selection, a one-off asset, notes written before the first run: these
    were created in the bookkeeping bucket, not in a session. The first run that
    gets a session id takes them with it.
    """
    import shutil

    legacy = sessions_root() / "_global"
    if not legacy.exists() or not session:
        return 0
    moved = 0
    for name in SUBDIRS + ("journal.md",):
        source = legacy / name
        if not source.exists():
            continue
        target = root(session) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            if source.is_dir():
                shutil.copytree(source, target, dirs_exist_ok=True)
            elif not target.exists():
                shutil.copy2(source, target)
            moved += 1
        except OSError:
            pass
    return moved


def rel(path_: Path | str) -> str:
    """Vault-relative POSIX path, for vault.write/append/read."""
    text = Path(path_)
    try:
        return text.relative_to(config.VAULT_DIR).as_posix()
    except ValueError:
        return text.as_posix()


def note(session: str, name: str) -> str:
    """Session note path relative to the vault (notes/ except journal/state)."""
    return rel(path(session, name))


def describe(session: str) -> str:
    return rel(root(session))


__all__ = ["SUBDIRS", "adopt", "assets", "describe", "ensure", "events", "journal", "note", "notes",
           "path", "plans", "rel", "report", "root", "scripts", "sessions_root",
           "state", "trace"]
