"""Obsidian-compatible markdown notes.

The vault is the source of truth. Notes are plain `.md` files with YAML
frontmatter and `[[wikilinks]]`, so the same data is browsable in Obsidian
and readable/greppable/citable by the agent without a database in the way.

Two rules keep this safe and useful:
  1. Every path is resolved and checked to stay inside the vault.
  2. Every write is atomic (temp file + os.replace) so a crash mid-write
     can never leave a half-written note that breaks the index.
"""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

import yaml

from . import config

FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n)?", re.S)
WIKILINK_RE = re.compile(r"\[\[([^\[\]|#]+)(?:[|#][^\[\]]*)?\]\]")
SAFE_RE = re.compile(r"[^a-z0-9._-]+")
HIDDEN_PARTS = {".obsidian", ".trash", "_meta", "_templates"}


def now_iso() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")


def stamp() -> str:
    """Human-friendly timestamp used in journals and headings."""
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")


def slug(text: str, limit: int = 48) -> str:
    """A filesystem-safe id fragment.

    When it has to truncate, it cuts at a word boundary - an id that ends
    mid-word ("…what-is-vu") reads as if it were cut off by the interface.
    """
    cleaned = SAFE_RE.sub("-", (text or "").strip().lower()).strip("-._")
    if len(cleaned) <= limit:
        return cleaned or "note"
    cut = cleaned[:limit]
    if "-" in cut:
        cut = cut.rsplit("-", 1)[0]
    return cut.strip("-._") or cleaned[:limit].strip("-._") or "note"


@dataclass
class Note:
    """A parsed vault note."""

    rel: str
    meta: dict[str, Any]
    body: str
    path: Path

    @property
    def kind(self) -> str:
        return str(self.meta.get("type", "note"))

    @property
    def title(self) -> str:
        if self.meta.get("title"):
            return str(self.meta["title"])
        for line in self.body.splitlines():
            if line.startswith("# "):
                return line[2:].strip()
        return Path(self.rel).stem

    @property
    def links(self) -> list[str]:
        found = WIKILINK_RE.findall(f"{self.body}")
        for value in self.meta.values():
            if isinstance(value, str):
                found.extend(WIKILINK_RE.findall(value))
        seen: list[str] = []
        for item in found:
            target = item.strip()
            if target and target not in seen:
                seen.append(target)
        return seen

    def summary_lines(self, limit: int = 6) -> list[str]:
        """Bullets under `## Summary`, else the first non-heading lines."""
        lines = self.body.splitlines()
        out: list[str] = []
        collecting = False
        for line in lines:
            stripped = line.strip()
            if stripped.lower().startswith("## summary"):
                collecting = True
                continue
            if collecting and stripped.startswith("## "):
                break
            if collecting and stripped.startswith(("- ", "* ")):
                out.append(stripped[2:].strip())
                if len(out) >= limit:
                    break
        if out:
            return out
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith(("#", "---", "|")):
                out.append(stripped)
            if len(out) >= 3:
                break
        return out

    def to_brief(self, max_chars: int = 320) -> str:
        head = f"[[{Path(self.rel).stem}]] ({self.kind}) {self.title}"
        bullets = " | ".join(self.summary_lines(4))
        text = f"{head}: {bullets}" if bullets else head
        return text[:max_chars]


# --------------------------------------------------------------------------
# path handling
# --------------------------------------------------------------------------
def resolve(rel: str) -> Path:
    """Resolve a vault-relative path, refusing anything that escapes."""
    if rel is None:
        raise ValueError("path is required")
    cleaned = str(rel).strip()
    if not cleaned or cleaned in (".", "./"):
        raise ValueError("path is required")
    if cleaned.startswith(("/", "~")):
        raise ValueError(f"path must be vault-relative, not absolute: {rel}")
    cleaned = cleaned.lstrip("/")
    root = config.VAULT_DIR
    candidate = (root / cleaned).resolve()
    if candidate != root and root not in candidate.parents:
        raise ValueError(f"path escapes vault: {rel}")
    return candidate


def relpath(path: Path) -> str:
    return path.resolve().relative_to(config.VAULT_DIR).as_posix()


def note_rel(directory: str, name: str) -> str:
    """Build `directory/name.md` with a safe slugged filename."""
    stem = slug(Path(name).stem if name.endswith(".md") else name)
    directory = directory.strip("/")
    return f"{directory}/{stem}.md"


# --------------------------------------------------------------------------
# reading / writing
# --------------------------------------------------------------------------
def parse(rel: str, path: Path, text: str) -> Note:
    meta: dict[str, Any] = {}
    match = FRONTMATTER_RE.match(text)
    body = text
    if match:
        raw = match.group(1)
        try:
            loaded = yaml.safe_load(raw) or {}
            if isinstance(loaded, dict):
                meta = loaded
        except yaml.YAMLError:
            meta = {"_frontmatter_error": True}
        body = text[match.end():]
    return Note(rel=rel, meta=meta, body=body.strip(), path=path)


def read(rel: str) -> Note | None:
    try:
        path = resolve(rel)
    except ValueError:
        return None
    if not path.is_file():
        return None
    return parse(relpath(path), path, path.read_text(encoding="utf-8"))


def exists(rel: str) -> bool:
    try:
        return resolve(rel).is_file()
    except ValueError:
        return False


def write(rel: str, meta: dict[str, Any], body: str) -> Note:
    """Atomically write a note. Returns the parsed result."""
    path = resolve(rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    clean_meta = {k: v for k, v in meta.items() if v is not None and v != []}
    clean_meta.setdefault("updated", now_iso())
    header = yaml.safe_dump(
        clean_meta, sort_keys=False, allow_unicode=True, default_flow_style=False
    ).strip()
    text = f"---\n{header}\n---\n\n{body.strip()}\n"
    if len(text) > config.Limits.max_note_bytes:
        text = text[: config.Limits.max_note_bytes] + "\n\n... truncated ...\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tn-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        # mkstemp creates 0600; notes are meant to be readable by editors,
        # sync tools and Obsidian, so normalise before publishing.
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    note = parse(relpath(path), path, text)
    _sync_index(note)
    return note


def _sync_index(note: Note) -> None:
    """Keep the search index current on every write.

    The index is derived, so it must never be able to break a write: any
    failure here is swallowed and the next `reindex()` repairs it.
    """
    try:
        from . import index

        index.upsert(note)
    except Exception:
        pass


def append(rel: str, heading: str, text: str, meta_updates: dict[str, Any] | None = None) -> Note:
    """Append a `## heading` section to an existing note."""
    note = read(rel)
    if note is None:
        raise FileNotFoundError(rel)
    body = note.body.rstrip()
    body = f"{body}\n\n## {heading}\n\n{text.strip()}\n" if body else f"## {heading}\n\n{text.strip()}\n"
    meta = dict(note.meta)
    if meta_updates:
        meta.update(meta_updates)
    return write(rel, meta, body)


def iter_notes(subdir: str = "", kinds: tuple[str, ...] | None = None) -> Iterator[Note]:
    """Yield every ordinary note under a subdirectory, sorted by path."""
    base = resolve(subdir) if subdir else config.VAULT_DIR
    if not base.exists():
        return
    for path in sorted(base.rglob("*.md")):
        rel = relpath(path)
        parts = Path(rel).parts
        if any(part in HIDDEN_PARTS or part.startswith(".") for part in parts):
            continue
        try:
            note = parse(rel, path, path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        if kinds and note.kind not in kinds:
            continue
        yield note


def add_wikilink(body: str, target: str) -> str:
    """Append a wikilink to a bullet list without duplicating it."""
    link = f"[[{target}]]"
    if link in body:
        return body
    return f"{body.rstrip()}\n- {link}\n"


# --------------------------------------------------------------------------
# layout bootstrap
# --------------------------------------------------------------------------
# Five folders, nothing else:
#   journal/    Tera's personal diary (not about one session)
#   kb/         knowledge notes
#   sessions/   one folder per engagement, everything about it inside
#   templates/  the working template library (seeded from terranova.seeddata)
#   runbooks/   reference runbooks (.md)
# Machine files (index, registry, jobs, outcomes, logs) live in
# sessions/_system/ so the root stays readable.
DIRECTORIES = (
    "journal",
    "kb",
    "sessions",
    "templates",
    "runbooks",
    "skills",
)

SYSTEM_DIR = "sessions/_system"

_TEMPLATE = """---
type: note
title: "{{title}}"
created: "{{created}}"
tags: []
---

# {{title}}

## Summary

-

## Notes

"""


def _seed_skills(folder) -> None:
    """A fresh vault gets TERA's internal operating skills."""
    try:
        if folder.exists() and any(folder.glob("*/SKILL.md")):
            return
        from .seedskills_internal import write_skills

        write_skills()
    except (OSError, ImportError):
        pass


def _seed_templates(folder) -> None:
    """A fresh vault gets the base library; afterwards the vault copy is the truth."""
    try:
        if any(folder.glob("*.yaml")):
            return
        from .seeddata import TEMPLATES

        folder.mkdir(parents=True, exist_ok=True)
        for template_id, text in TEMPLATES.items():
            path = folder / f"{template_id}.yaml"
            if not path.exists():
                path.write_text(text, encoding="utf-8")
    except (OSError, ImportError):
        pass


def system_dir():
    return config.VAULT_DIR / SYSTEM_DIR


def ensure_layout() -> None:
    """Create the vault skeleton on first run. Idempotent."""
    root = config.VAULT_DIR
    root.mkdir(parents=True, exist_ok=True)
    for directory in DIRECTORIES:
        (root / directory).mkdir(parents=True, exist_ok=True)
    for directory in ("journal", "runbooks", "skills", "sessions"):
        marker = root / directory / ".gitkeep"
        if not marker.exists():
            marker.touch()
    system = root / SYSTEM_DIR
    system.mkdir(parents=True, exist_ok=True)
    _seed_templates(root / "templates")
    _seed_skills(root / "skills")
    state = system / "state.json"
    if not state.exists():
        state.write_text('{\n  "engagement": null,\n  "mode": null,\n  "session": null\n}\n', encoding="utf-8")
