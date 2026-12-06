#!/usr/bin/env python3
"""Seed TERA's internal operating skills into the vault.

    ./venv/bin/python scripts/seed-skills.py          # write/refresh
    ./venv/bin/python scripts/seed-skills.py --check  # show what exists

Skills are how TERA operates: the workflow loop, background jobs, the session
workspace, template authorship, approvals, the container, graphs, sessions and
safety rules. They live in `vault/skills/<name>/SKILL.md`.

Scenario knowledge is NOT here: what an attacker does against a printer or a
router lives in `vault/runbooks/` and is seeded by `scripts/seed-runbooks.py`.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    from terranova import config
    from terranova.seedskills_internal import write_skills

    written = write_skills()
    print(f"  wrote {written} internal skills under {config.VAULT_DIR / 'skills'}")
    if "--check" in sys.argv:
        from terranova import skills

        for name in sorted(skills.catalog(refresh=True)):
            print(f"  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
