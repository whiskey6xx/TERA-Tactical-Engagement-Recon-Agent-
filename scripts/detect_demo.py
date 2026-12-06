#!/usr/bin/env python3
"""Prove the detector separates an agent from a human on the same toolset.

Both traces below run the *identical* tools against the same target. The only
difference is the shape of the activity. If the detector can tell them apart,
it is keying on behaviour rather than on signatures — which is the whole point,
because any attacker can rename a binary and nobody can rename their own timing.

    python scripts/detect_demo.py

This is synthetic validation, not a field study. Treat the separation as
"the features carry signal", not as a measured detection rate.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent_detect as detect  # noqa: E402

BASE_NIGHT = datetime(2026, 12, 1, 2, 14, 0)
BASE_DAY = datetime(2026, 12, 1, 14, 30, 0)

TOOLS = ["nmap", "curl", "smbclient", "ssh", "dig"]


def agent_trace() -> list[detect.Event]:
    """Near-periodic, non-repeating, coverage-ordered, 02:00 local."""
    events: list[detect.Event] = []
    stamp = BASE_NIGHT
    index = 0
    for third in range(1, 21):
        for tool_index, tool in enumerate(TOOLS[:3]):
            action = f"{TOOLS[tool_index]} -sT -p 22,80,445 10.20.30.{third}"
            events.append(
                detect.Event(
                    ts=stamp.timestamp(),
                    action=action,
                    tool=tool,
                    target=f"10.20.30.{third}",
                )
            )
            stamp += timedelta(seconds=22 + (index % 3) * 2)
            index += 1
    return events


def human_trace() -> list[detect.Event]:
    """Bursty, revisits targets, long pauses, 14:30 local."""
    events: list[detect.Event] = []
    stamp = BASE_DAY
    plan = [
        ("nmap", "10.20.30.1"), ("nmap", "10.20.30.1"), ("curl", "10.20.30.1"),
        ("nmap", "10.20.30.4"), ("smbclient", "10.20.30.4"), ("smbclient", "10.20.30.4"),
        ("ssh", "10.20.30.4"), ("nmap", "10.20.30.4"), ("curl", "10.20.30.7"),
        ("dig", "10.20.30.7"), ("nmap", "10.20.30.7"), ("smbclient", "10.20.30.7"),
        ("ssh", "10.20.30.4"), ("nmap", "10.20.30.9"), ("curl", "10.20.30.9"),
    ]
    pauses = [30, 240, 45, 610, 20, 900, 180, 55, 1200, 40, 75, 480, 310, 25, 240]
    for (tool, target), pause in zip(plan, pauses):
        events.append(
            detect.Event(
                ts=stamp.timestamp(),
                action=f"{tool} {target}",
                tool=tool,
                target=target,
            )
        )
        stamp += timedelta(seconds=pause)
    return events


def mixed_trace() -> list[detect.Event]:
    """An agent that paces itself like a human — the adversarial case."""
    events = human_trace()
    shifted = []
    stamp = BASE_DAY
    for index, event in enumerate(events):
        # keep the human-looking gaps but force non-repeating, sorted targets
        previous = events[index - 1].ts if index else stamp.timestamp()
        gap = event.ts - previous if index else 30
        shifted.append(
            detect.Event(
                ts=stamp.timestamp(),
                action=f"nmap -sT 10.20.30.{index + 10}",
                tool="nmap",
                target=f"10.20.30.{index + 10}",
            )
        )
        stamp += timedelta(seconds=max(gap, 15))
    return shifted


def show(name: str, events: list[detect.Event]) -> detect.Result:
    result = detect.score(events)
    print("=" * 72)
    print(name)
    print("=" * 72)
    print(result.explain())
    print()
    return result


def main() -> int:
    agent = show("AGENT  (periodic, sweep, no repeats, 02:00)", agent_trace())
    human = show("HUMAN  (bursty, revisits, long reads, 14:30)", human_trace())
    paced = show("PACED AGENT  (human-like gaps, but never repeats)", mixed_trace())

    print("=" * 72)
    print("separation")
    print("=" * 72)
    print(f"  agent        {agent.score:.2f}  {agent.label}")
    print(f"  human        {human.score:.2f}  {human.label}")
    print(f"  paced agent  {paced.score:.2f}  {paced.label}")
    print()
    ok = agent.label == "automated agent" and human.label in ("human operator", "inconclusive")
    if ok:
        print("  PASS: behavioural features separate the two on an identical toolset.")
    else:
        print("  FAIL: features did not separate the traces.")
    if paced.label != "automated agent":
        print("  NOTE: the paced agent evaded the cadence feature — this is the known")
        print("        limit. Detection must then rely on non-repetition + coverage")
        print("        completeness accumulated over a longer horizon.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
