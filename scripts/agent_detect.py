#!/usr/bin/env python3
"""Standalone blue-team tool: score an event log for agentic behaviour.

Split out of TERA-NOVA on request — the offensive engine stays offensive, and
this is the defensive artifact you can hand to a SOC or build into a separate
agent. Consumes the `.events.jsonl` log that TERA-NOVA writes.

    python scripts/agent_detect.py vault/_meta/trace/<session>.events.jsonl
    python scripts/agent_detect.py --demo
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json
import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT = re.compile(r"(?:-p\s*|:)(\d{1,5})\b")

# weights sum to 1.0
WEIGHTS = {
    "cadence": 0.26,
    "no_repeat": 0.20,
    "coverage_order": 0.16,
    "tool_chain": 0.12,
    "zero_dwell": 0.14,
    "off_hours": 0.12,
}

AGENT_THRESHOLD = 0.65
HUMAN_THRESHOLD = 0.35


@dataclass
class Event:
    ts: float
    action: str
    tool: str = ""
    target: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "Event":
        action = str(data.get("detail") or data.get("action") or "")
        return cls(
            ts=float(data.get("at") or data.get("ts") or 0.0),
            action=action,
            tool=str(data.get("tool", "")),
            target=extract_target(action),
        )


def extract_target(action: str) -> str:
    hosts = _IPV4.findall(action or "")
    if hosts:
        return hosts[-1]
    ports = _PORT.findall(action or "")
    return f"port:{ports[-1]}" if ports else ""


@dataclass
class Feature:
    name: str
    value: float
    agent_like: float
    note: str


@dataclass
class Result:
    score: float
    label: str
    events: int
    features: list[Feature] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)

    def explain(self) -> str:
        lines = [
            f"score  {self.score:.2f}  ->  {self.label.upper()}   ({self.events} events)",
            "",
        ]
        for feature in self.features:
            weight = WEIGHTS.get(feature.name, 0.0)
            bar = "#" * int(round(feature.agent_like * 20))
            lines.append(f"  {feature.name:<16} {feature.agent_like:>4.2f} x{weight:.2f} |{bar:<20}|")
            lines.append(f"  {'':<16} {feature.note}")
        if self.caveats:
            lines.append("")
            for caveat in self.caveats:
                lines.append(f"  ! {caveat}")
        return "\n".join(lines)


def _num_target(target: str) -> float:
    hosts = _IPV4.findall(target or "")
    if hosts:
        parts = hosts[0].split(".")
        try:
            return float(int(parts[-1]) + 256 * int(parts[-2]))
        except (ValueError, IndexError):
            return 0.0
    return 0.0


def features(events: list[Event]) -> list[Feature]:
    out: list[Feature] = []
    actors = [event for event in events if event.target or event.tool]
    if len(actors) < 3:
        return out

    times = sorted(event.ts for event in actors if event.ts)
    gaps = [b - a for a, b in zip(times, times[1:]) if b >= a]
    if len(gaps) >= 2 and statistics.mean(gaps) > 0:
        cv = statistics.pstdev(gaps) / statistics.mean(gaps)
        agent_like = max(0.0, min(1.0, (0.9 - cv) / 0.7))
        out.append(Feature("cadence", cv, agent_like,
                           f"inter-arrival CV {cv:.2f} (agent ~<0.4, human ~>1.0)"))

    targets = [event.target for event in actors if event.target]
    if targets:
        unique = len(set(targets)) / len(targets)
        out.append(Feature("no_repeat", unique, unique,
                           f"{unique:.0%} unique targets (humans revisit, agents sweep once)"))

        numeric = [_num_target(target) for target in targets]
        ascending = sum(1 for a, b in zip(numeric, numeric[1:]) if b >= a)
        ratio = ascending / max(1, len(numeric) - 1)
        agent_like = max(0.0, (ratio - 0.5) / 0.5)
        out.append(Feature("coverage_order", ratio, agent_like,
                           f"{ratio:.0%} of steps move forward in address order"))

    window = 600.0
    if times:
        best_chain = 0
        for start in times:
            tools = {event.tool for event in actors if start <= event.ts <= start + window and event.tool}
            best_chain = max(best_chain, len(tools))
        agent_like = min(1.0, best_chain / 5.0)
        out.append(Feature("tool_chain", float(best_chain), agent_like,
                           f"{best_chain} distinct tools inside one 10-min window"))

    if len(gaps) >= 2:
        median = statistics.median(gaps)
        # A human needs ~1-3 minutes to read scan output before the next action.
        # Anything under ~30s is machine pace; 180s is comfortably human.
        agent_like = max(0.0, min(1.0, (180.0 - median) / 180.0))
        out.append(Feature("zero_dwell", median, agent_like,
                           f"median gap {median:.0f}s (no time to read output)"))

    if times:
        import datetime

        hours = [datetime.datetime.fromtimestamp(t).hour for t in times]
        night = sum(1 for hour in hours if 0 <= hour < 6) / len(hours)
        agent_like = min(1.0, night * 2.5)
        out.append(Feature("off_hours", night, agent_like,
                           f"{night:.0%} of activity between 00:00-06:00 local"))
    return out


def score(events: list[Event]) -> Result:
    measured = features(events)
    if not measured:
        return Result(0.0, "insufficient data", len(events),
                      caveats=["need at least 3 events with a tool or target"])
    total = sum(WEIGHTS.get(feature.name, 0.0) for feature in measured) or 1.0
    value = sum(WEIGHTS.get(feature.name, 0.0) * feature.agent_like for feature in measured) / total

    if value >= AGENT_THRESHOLD:
        label = "automated agent"
    elif value <= HUMAN_THRESHOLD:
        label = "human operator"
    else:
        label = "inconclusive"

    caveats: list[str] = []
    by_name = {feature.name: feature for feature in measured}
    cadence = by_name.get("cadence")
    no_repeat = by_name.get("no_repeat")
    order = by_name.get("coverage_order")

    if cadence and cadence.agent_like < 0.4 and no_repeat and no_repeat.agent_like > 0.85:
        caveats.append(
            "PACED OR EVASIVE AGENT: cadence looks human but targets never repeat and "
            "coverage is complete. Pacing jitter defeats a cadence-only detector, so "
            "correlate over a longer horizon (hours/days) where volume gives it away."
        )
    if len(events) < 12:
        caveats.append("low event count: treat the score as a hint, not a verdict")

    return Result(round(value, 3), label, len(events), measured, caveats)


# --------------------------------------------------------------------------
# io
# --------------------------------------------------------------------------
def load(path: str | Path) -> list[Event]:
    """Read a runtime event log (one JSON object per line)."""
    out: list[Event] = []
    path = Path(path)
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and (data.get("tool") or data.get("detail") or data.get("action")):
            out.append(Event.from_dict(data))
    return out




def _main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(__doc__)
        return 0
    if argv[0] == "--demo":
        import detect_demo

        return detect_demo.main()
    events = load(argv[0])
    if not events:
        print(f"no events in {argv[0]}")
        return 1
    print(score(events).explain())
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
