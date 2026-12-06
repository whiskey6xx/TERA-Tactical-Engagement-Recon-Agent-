"""Runbooks — the scenario flows the agent can follow for a given situation.

Structure, borrowed from how ARTEX-style skill libraries are laid out:

    vault/runbooks/<name>/
        RUNBOOK.md        thin router: front-matter + decision tree + index
        workflows/*.md    one step-by-step flow each
        references/*.md   command cheatsheets and flags
        payloads/         small curated test inputs

The point is context economy. A 9B cannot hold every technique in its head, and
dumping a whole runbook into the brief wastes the window. So:

    runbook_list(phase)         -> names + one-line purpose (cheap)
    runbook_read(name, section) -> only the part being executed

The front-matter is what makes selection automatic:

    phase: attack | recon | post-ex | report
    requires: [credential]        preconditions
    noise: low | medium | high
    blast_radius: none | low | high
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

RUNBOOKS_DIR = "runbooks"
ROUTER = "RUNBOOK.md"

# sections the brief is allowed to hint at
SECTIONS = ("workflows", "references", "payloads")


@dataclass(frozen=True)
class Runbook:
    name: str
    phase: str
    purpose: str
    requires: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    noise: str = "low"
    blast_radius: str = "none"
    rel: str = ""
    workflows: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    _mtime: float = 0.0

    def summary(self) -> str:
        bits = [f"[{self.phase}] {self.name}: {self.purpose}"]
        if self.noise != "low":
            bits.append(f"noise={self.noise}")
        if self.blast_radius != "none":
            bits.append(f"blast={self.blast_radius}")
        if self.requires:
            bits.append("needs " + ",".join(self.requires))
        return " | ".join(bits)


_CACHE: tuple[float, dict[str, Runbook]] | None = None


def root() -> Path:
    from . import config

    return config.VAULT_DIR / RUNBOOKS_DIR


def _front(text: str) -> tuple[dict, str]:
    """Split YAML front-matter from the body. Kept dependency-free."""
    if not text.startswith("---"):
        return {}, text
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}, text
    meta: dict = {}
    for line in parts[1].splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            meta[key.strip()] = [item.strip().strip("'\"") for item in value[1:-1].split(",") if item.strip()]
        else:
            meta[key.strip()] = value.strip("'\"")
    return meta, parts[2]


LEGACY_ROUTER = "SKILL.md"


def _load_one(directory: Path) -> Runbook | None:
    router = directory / ROUTER
    if not router.exists() and (directory / LEGACY_ROUTER).exists():
        router = directory / LEGACY_ROUTER
    if not router.is_file():
        return None
    try:
        text = router.read_text(encoding="utf-8")
    except OSError:
        return None
    meta, _body = _front(text)

    workflows = tuple(sorted(p.stem for p in (directory / "workflows").glob("*.md"))) \
        if (directory / "workflows").is_dir() else ()
    references = tuple(sorted(p.stem for p in (directory / "references").glob("*.md"))) \
        if (directory / "references").is_dir() else ()

    def as_tuple(value) -> tuple[str, ...]:
        if isinstance(value, list):
            return tuple(str(item) for item in value)
        return tuple(part.strip() for part in str(value or "").split(",") if part.strip())

    return Runbook(
        name=str(meta.get("name") or directory.name),
        phase=str(meta.get("phase") or "attack").strip().lower(),
        purpose=str(meta.get("description") or meta.get("purpose") or "").strip(),
        requires=as_tuple(meta.get("requires")),
        tools=as_tuple(meta.get("tools")),
        noise=str(meta.get("noise") or "low").strip().lower(),
        blast_radius=str(meta.get("blast_radius") or "none").strip().lower(),
        rel=f"{RUNBOOKS_DIR}/{directory.relative_to(root()).as_posix()}/{ROUTER}",
        workflows=workflows,
        references=references,
        _mtime=router.stat().st_mtime if router.exists() else 0.0,
    )


def catalog(refresh: bool = False) -> dict[str, Runbook]:
    """All runbooks, re-read only when a router file changes."""
    global _CACHE
    base = root()
    if not base.is_dir():
        return {}
    # Runbooks may be grouped in class folders (enterprise-firewalls/,
    # campaign/, ...), not only directly under runbooks/.
    routers = sorted(base.rglob(ROUTER))
    routers += sorted(base.rglob(LEGACY_ROUTER))
    stamp = max((p.stat().st_mtime for p in routers), default=0.0)
    if _CACHE is not None and not refresh and _CACHE[0] == stamp:
        return _CACHE[1]

    found: dict[str, Runbook] = {}
    for router in routers:
        book = _load_one(router.parent)
        if book is not None:
            found[book.name] = book
    _CACHE = (stamp, found)
    return found


def for_phase(phase: str) -> list[Runbook]:
    phase = str(phase or "").strip().lower()
    books = [b for b in catalog().values() if b.phase == phase]
    return sorted(books, key=lambda b: b.name)


def get(name: str) -> Runbook | None:
    return catalog().get(str(name or "").strip().lower())


def read(name: str, section: str = "") -> str:
    """Return the router, one workflow, or one reference. Never the whole tree."""
    from . import vault

    book = get(name)
    if book is None:
        known = ", ".join(sorted(catalog())) or "none"
        return f"ERROR: unknown runbook '{name}'. Available: {known}"

    from . import config

    if not section:
        return vault.read(book.rel).body if vault.read(book.rel) else "ERROR: unreadable"

    section = section.strip()
    for folder in SECTIONS[:2]:            # workflows, references
        for stem in (book.workflows if folder == "workflows" else book.references):
            if section.lower() in (stem.lower(), f"{folder}/{stem.lower()}"):
                path = (config.VAULT_DIR / Path(book.rel).parent / folder
                        / f"{stem}.md")
                try:
                    return path.read_text(encoding="utf-8")
                except OSError:
                    continue

    options = list(book.workflows) + list(book.references)
    return (
        f"ERROR: '{section}' not in {book.name}. "
        f"Sections: {', '.join(options) or 'none'}. Call with no section for the router."
    )


def index_for_phase(phase: str, limit: int = 3) -> str:
    """One compact line per applicable runbook, for the brief."""
    books = for_phase(phase)[:limit]
    if not books:
        return ""
    return "\n".join(f"- {book.name}: {book.purpose}" for book in books)


def stats() -> str:
    books = catalog()
    if not books:
        return "no runbooks"
    by_phase: dict[str, int] = {}
    for book in books.values():
        by_phase[book.phase] = by_phase.get(book.phase, 0) + 1
    detail = ", ".join(f"{phase}={count}" for phase, count in sorted(by_phase.items()))
    return f"{len(books)} runbooks ({detail})"
