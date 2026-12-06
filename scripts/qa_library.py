#!/usr/bin/env python3
"""Validate the template, KB and runbook library.

    ./venv/bin/python scripts/qa_library.py

Checks that every template parses, every tool and argument is real, IDs are
unique, every KB note has front-matter, and every runbook has a name and phase.
This is the guard against a fast-growing library of plausible-looking YAML that
the planner cannot execute.
"""

from __future__ import annotations

import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from terranova import config, planner, tools, vault  # noqa: E402


def main() -> int:
    vault.ensure_layout()
    problems: list[str] = []
    loaded = planner.load()
    by_id: dict[str, int] = {}
    for template in loaded:
        by_id[template.id] = by_id.get(template.id, 0) + 1
    for template_id, count in by_id.items():
        if count > 1:
            problems.append(f"duplicate template id: {template_id} x{count}")

    known_facts = {
        "host:live", "web:ui", "web:login", "web:luci", "web:title",
        "web:soft404", "path:hidden", "tls:selfsigned", "device:model",
        "device:vendor", "device:serial", "device:firmware", "device:macos",
        "device:windows", "device:family", "upnp:exposed",
        "upnp:unauth_mapping", "smb:signing_off", "share:smb", "share:nfs",
        "share:nfs_root_squash", "snmp:community", "service:exposed",
        "service:redis_unauth", "service:mongo_unauth", "service:docker_unauth",
        "service:ldap_anon", "service:es_unauth", "service:memcached_unauth",
        "service:advertised", "cve:candidate", "credential:any", "credential:web",
        "credential:ssh", "credential:verified", "credential:cracked",
        "access:admin", "access:user", "access:root", "privesc:path",
        "exploit:executed", "exec:command", "web:sqli", "adcs:template",
        "net:hotspot", "net:mobile", "net:isolated",
    }

    for template in loaded:
        for step in template.steps:
            if step.run:
                continue
            if step.tool not in tools.CATALOG:
                problems.append(f"{template.id}: unknown tool {step.tool}")
                continue
            try:
                signature = inspect.signature(tools.CATALOG[step.tool].forward)
            except (TypeError, ValueError):
                continue
            allowed = set(signature.parameters) - {"self"}
            for key in (step.args or {}):
                if key not in allowed:
                    problems.append(f"{template.id}: {step.tool} has no arg {key!r}")
        for need in (*template.requires, *template.signature, *template.success):
            base = need.split("=", 1)[0]
            # Custom predicates are allowed (wireless, router, ADCS, etc.) but a
            # predicate without a namespace is a typo, not a fact.
            if ":" not in base:
                problems.append(f"{template.id}: malformed fact predicate {need!r}")

    kb = [note for note in vault.iter_notes("kb") if note.rel.endswith(".md")]
    for note in kb:
        if not isinstance(note.meta, dict) or not note.meta.get("type"):
            problems.append(f"kb note without type front-matter: {note.rel}")
        if not note.body.strip():
            problems.append(f"empty kb note: {note.rel}")

    runbooks = [p for p in (config.VAULT_DIR / "runbooks").rglob("RUNBOOK.md")]
    for path in runbooks:
        text = path.read_text(encoding="utf-8", errors="replace")
        if "name:" not in text.split("---", 2)[1] if text.startswith("---") else "name:" not in text:
            problems.append(f"runbook without name: {path}")
        if "phase:" not in text:
            problems.append(f"runbook without phase: {path}")

    print(f"templates {len(loaded)} · kb {len(kb)} · runbooks {len(runbooks)}")
    if problems:
        print(f"\n{len(problems)} problem(s):")
        for problem in problems[:80]:
            print(f"  - {problem}")
        return 1
    print("library ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
