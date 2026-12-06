"""SQLite + FTS5 index over the vault.

The index is *derived* state: it can always be rebuilt from the markdown.
It exists so the agent can ask "what do I already know about this host?"
in one cheap query instead of walking the tree, which is the whole point
of keeping context small.

Deliberately not Chroma: FTS5 is in the stdlib, needs no model, needs no
network, and starts instantly on a Deck. Semantic search can be layered on
top later (dream mode) without changing callers.
"""

from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from . import config, vault

DB_PATH = config.VAULT_DIR / "sessions" / "_system" / "index.sqlite"

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS notes (
    rel      TEXT PRIMARY KEY,
    kind     TEXT,
    title    TEXT,
    updated  TEXT,
    mtime    REAL,
    body     TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
    rel UNINDEXED, title, body, tokenize='porter unicode61'
);
"""

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


@dataclass
class Hit:
    rel: str
    kind: str
    title: str
    snippet: str

    def render(self) -> str:
        return f"[[{Path(self.rel).stem}]] ({self.kind}) — {self.snippet}".strip()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.executescript(SCHEMA)
    return conn


def _fts_query(query: str) -> str:
    """Sanitize arbitrary text into a safe FTS5 OR-query.

    FTS5 treats many characters as operators; passing raw user/model text
    straight through raises OperationalError. Quoting each token avoids it.
    """
    tokens = _TOKEN_RE.findall(query or "")
    if not tokens:
        return ""
    seen: list[str] = []
    for token in tokens[:16]:
        if len(token) < 2:
            continue
        if token.lower() not in (t.lower() for t in seen):
            seen.append(token)
    if not seen:
        return ""
    return " OR ".join(f'"{token}"' for token in seen)


def upsert(note: vault.Note, conn: sqlite3.Connection | None = None) -> None:
    own = conn is None
    conn = conn or _connect()
    try:
        mtime = note.path.stat().st_mtime if note.path.exists() else time.time()
        conn.execute(
            "INSERT INTO notes (rel, kind, title, updated, mtime, body) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(rel) DO UPDATE SET kind=excluded.kind, title=excluded.title, "
            "updated=excluded.updated, mtime=excluded.mtime, body=excluded.body",
            (note.rel, note.kind, note.title, str(note.meta.get("updated", "")), mtime, note.body),
        )
        conn.execute("DELETE FROM notes_fts WHERE rel = ?", (note.rel,))
        conn.execute(
            "INSERT INTO notes_fts (rel, title, body) VALUES (?,?,?)",
            (note.rel, note.title, note.body),
        )
        if own:
            conn.commit()
    finally:
        if own:
            conn.close()


def reindex(force: bool = False) -> int:
    """Rebuild the index from markdown. Returns notes indexed."""
    conn = _connect()
    count = 0
    try:
        known = {rel: mtime for rel, mtime in conn.execute("SELECT rel, mtime FROM notes")}
        live: set[str] = set()
        for note in vault.iter_notes():
            rel = note.rel
            live.add(rel)
            mtime = note.path.stat().st_mtime
            if not force and abs(known.get(rel, -1.0) - mtime) < 1e-6:
                continue
            upsert(note, conn)
            count += 1
        for stale in set(known) - live:
            conn.execute("DELETE FROM notes WHERE rel = ?", (stale,))
            conn.execute("DELETE FROM notes_fts WHERE rel = ?", (stale,))
        conn.commit()
    finally:
        conn.close()
    return count


def search(query: str, limit: int = 5) -> list[Hit]:
    match = _fts_query(query)
    if not match:
        return []
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT n.rel, n.kind, n.title, "
            "snippet(notes_fts, 2, '[', ']', '…', 12) "
            "FROM notes_fts f JOIN notes n ON n.rel = f.rel "
            "WHERE notes_fts MATCH ? ORDER BY rank LIMIT ?",
            (match, int(limit)),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    hits: list[Hit] = []
    for rel, kind, title, snippet in rows:
        clean = " ".join(str(snippet).split())
        hits.append(Hit(rel=rel, kind=kind or "note", title=title or "", snippet=clean[:220]))
    return hits


def stats() -> dict[str, int]:
    conn = _connect()
    try:
        total = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
    except sqlite3.Error:
        total = 0
    finally:
        conn.close()
    return {"notes": int(total)}
