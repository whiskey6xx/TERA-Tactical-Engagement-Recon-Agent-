"""Internal skills: how TERA operates.

Not the same thing as runbooks. A **runbook** (vault/runbooks/) is a scenario:
what an attacker does against a router, a printer, a Windows host. A **skill**
(vault/skills/) is how TERA herself works: which tools to reach for, how to
start and monitor an automation, where a session's files live, what the approval
gate means. Skills are read before acting; runbooks are read when planning.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import config, vault

SKILLS_DIR = "skills"


@dataclass(frozen=True)
class Skill:
    name: str
    title: str
    description: str
    body: str
    rel: str


def _root():
    return config.VAULT_DIR / SKILLS_DIR


def catalog(refresh: bool = False) -> dict[str, Skill]:
    found: dict[str, Skill] = {}
    root = _root()
    if not root.exists():
        return found
    for path in sorted(root.rglob("*.md")):
        try:
            note = vault.read(path.relative_to(config.VAULT_DIR).as_posix())
        except (OSError, ValueError):
            continue
        if note is None:
            continue
        meta = note.meta or {}
        name = str(meta.get("name") or path.parent.name or path.stem)
        found[name] = Skill(
            name=name,
            title=str(meta.get("title") or name),
            description=str(meta.get("description") or ""),
            body=note.body,
            rel=note.rel,
        )
    return found


def read(name: str) -> Skill | None:
    return catalog().get(str(name or "").strip())


def render_list() -> str:
    books = catalog()
    if not books:
        return "no internal skills yet - run scripts/seed-skills.py"
    lines = [f"internal skills ({len(books)}):"]
    for name in sorted(books):
        skill = books[name]
        lines.append(f"  {name:<22} {skill.description}")
    return "\n".join(lines)


def brief() -> str:
    """One-line pointer for prompts."""
    return ("Internal skills: vault/skills/ (how you work). "
            "Scenario runbooks: vault/runbooks/ (what an attacker does).")


__all__ = ["SKILLS_DIR", "Skill", "brief", "catalog", "read", "render_list"]
