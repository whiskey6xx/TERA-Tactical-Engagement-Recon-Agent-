"""Debounce graph changes, so the planner wakes once per burst.

ARTEX's loop: a change in the graph wakes the planner - **debounced, about
800 ms**. The debounce is not a nicety. A single tool call writes several
nodes (an intent, a fact, a hint, an updated asset), and without it the planner
would wake four times for one action, re-plan four times, and burn the budget
re-deriving the same decision.

The rule: keep a timestamp of the last write. The graph is "settled" only when
it has been quiet for the window. Planning happens on the settled graph, so
the plan always reflects a complete write, never a half-written one.

Defaults are configurable because tests must not sleep:
`TERANOVA_DEBOUNCE_MS=0` makes every write settled immediately.
"""

from __future__ import annotations

import os
import time

DEFAULT_WINDOW = 0.8        # seconds, as ARTEX uses


def _window_from_env() -> float:
    raw = os.environ.get("TERANOVA_DEBOUNCE_MS")
    if raw is None:
        return DEFAULT_WINDOW
    try:
        return max(0.0, float(raw) / 1000.0)
    except ValueError:
        return DEFAULT_WINDOW


class Debouncer:
    """Coalesce graph writes into one planning wake-up."""

    def __init__(self, window: float | None = None):
        self.window = _window_from_env() if window is None else max(0.0, window)
        self._last = 0.0
        self._dirty = False
        self.writes = 0
        self.wakes = 0

    # -------------------------------------------------------------- writes
    def touch(self, what: str = "") -> None:
        """A graph write happened."""
        self._last = time.monotonic()
        self._dirty = True
        self.writes += 1
        if what:
            self.last_write = what

    @property
    def dirty(self) -> bool:
        return self._dirty

    def quiet_for(self) -> float:
        if not self._dirty:
            return float("inf")
        return max(0.0, time.monotonic() - self._last)

    def settled(self) -> bool:
        """True when the graph has been quiet for the whole window."""
        if not self._dirty:
            return True
        return self.quiet_for() >= self.window

    # --------------------------------------------------------------- waking
    def take(self) -> bool:
        """Consume a settled change. False when there is nothing to plan for."""
        if not self.settled():
            return False
        if not self._dirty:
            return False
        self._dirty = False
        self.wakes += 1
        return True

    def wait(self, timeout: float = 5.0) -> bool:
        """Block until settled, then consume. Used before a planning pass."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.take():
                return True
            if not self._dirty:
                return False
            time.sleep(min(0.05, self.window or 0.01))
        # timeout: plan on what we have rather than stall the run
        self._dirty = False
        self.wakes += 1
        return True

    def describe(self) -> str:
        return (f"{self.writes} graph write(s) coalesced into {self.wakes} "
                f"planning wake(s), window {int(self.window * 1000)}ms")


__all__ = ["DEFAULT_WINDOW", "Debouncer"]
