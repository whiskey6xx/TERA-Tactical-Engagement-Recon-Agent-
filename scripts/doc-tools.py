#!/usr/bin/env python3
"""Regenerate docs/TOOLS.md from the code, so the reference cannot drift.

    ./venv/bin/python scripts/doc-tools.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from terranova import phases, tools  # noqa: E402

HEADER = """# Tools

Generated from `terranova/tools.py` ({count} tools). Refresh with
`./venv/bin/python scripts/doc-tools.py`.

| tool | what it does | offered in |
|---|---|---|
"""

FOOTER = """
## Blast radius

`cred_test`, `sqlmap_scan` and `ad_enum` (ADCS mode) are blast-radius high.
The tool refuses with a one-shot token (`/confirm <token>`), bound to that tool
and host, and expiring in five minutes. `--allow-high-blast` pre-authorises a
whole session, visibly.

## Execution backend

Every tool runs through `sandbox.run()`, which wraps the command as
`distrobox enter tera-kali -- <argv>`. `TERA_SANDBOX=host` forces host execution;
container-only tools then refuse rather than falling back silently.

## Phases

A run is driven by the plan frontier, and the phase caps the tool surface:

{phases}
"""


def main() -> int:
    rows = []
    for name in sorted(tools.CATALOG):
        description = (tools.CATALOG[name].description or "").strip().split(".")[0]
        where = sorted(p.value for p in phases.ORDER if name in phases.PHASE_TOOLS[p])
        rows.append(f"| `{name}` | {description[:78]} | {', '.join(where) or 'always'} |")

    phase_lines = "\n".join(
        f"- **{p.label}** ({len(phases.PHASE_TOOLS[p])} tools) — "
        f"done when {phases.EXIT_CRITERIA[p]}"
        for p in phases.ORDER
    )

    text = HEADER.format(count=len(tools.CATALOG)) + "\n".join(rows) + "\n"
    text += FOOTER.format(phases=phase_lines)

    target = Path(__file__).resolve().parent.parent / "docs" / "TOOLS.md"
    target.write_text(text, encoding="utf-8")
    print(f"wrote {target} ({len(rows)} tools)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
