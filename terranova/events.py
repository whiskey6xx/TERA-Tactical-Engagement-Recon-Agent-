"""Command-level event log.

Every tool call the runtime makes is appended here with a timestamp, so the
engagement has a complete, replayable record independent of what the model
chose to write into the vault. Kept deliberately dumb: it is a log, not a
feature, and other tooling can consume it.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import config


def path_for(session: str) -> Path:
    from . import workspace

    return workspace.events(session)


def append(session: str, events) -> None:
    path = path_for(session)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            for event in events:
                handle.write(
                    json.dumps(
                        {
                            "at": event.at,
                            "tool": event.tool,
                            "detail": event.detail,
                            "ok": event.ok,
                            "iteration": event.iteration,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
    except (OSError, AttributeError):
        pass


def load(path: str | Path) -> list[dict]:
    out: list[dict] = []
    path = Path(path)
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out
