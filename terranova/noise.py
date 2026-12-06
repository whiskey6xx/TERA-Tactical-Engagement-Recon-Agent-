"""Noise control — how loudly TERA touches a target.

Adopted from ARTEX's noise governor: the tool shape matters less than the rate
at which it is used. A `quiet` profile runs the same nmap as `aggressive`, just
slower and narrower.

Three knobs, per profile:
    delay       seconds of enforced gap between actions against the same host
    burst       how many actions may land back-to-back before the delay applies
    backoff     multiplier applied after a 429/503, decaying back to normal

Everything that emits traffic routes through `Governor.wait()`: scans, probes,
browser renders and credential tests. That is the whole point — pacing one tool
while another hammers the target is not pacing.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Profile:
    """Concrete pacing and flag choices for one noise level."""

    name: str
    delay: float          # seconds between actions to one host
    burst: int            # actions allowed before the delay applies
    jitter: float         # +/- fraction applied to delay
    backoff_max: float    # ceiling for the backoff multiplier
    nmap_timing: str
    top_ports: int
    nuclei_rate: int
    hydra_threads: int

    def describe(self) -> str:
        return f"{self.name} (delay {self.delay}s, burst {self.burst}, nmap {self.nmap_timing})"


PROFILES: dict[str, Profile] = {
    "quiet": Profile(
        name="quiet", delay=2.0, burst=1, jitter=0.35, backoff_max=8.0,
        nmap_timing="-T2", top_ports=50, nuclei_rate=20, hydra_threads=2,
    ),
    "balanced": Profile(
        name="balanced", delay=0.6, burst=3, jitter=0.25, backoff_max=6.0,
        nmap_timing="-T3", top_ports=100, nuclei_rate=50, hydra_threads=4,
    ),
    "aggressive": Profile(
        name="aggressive", delay=0.0, burst=20, jitter=0.0, backoff_max=4.0,
        nmap_timing="-T4", top_ports=200, nuclei_rate=150, hydra_threads=8,
    ),
}

DEFAULT_PROFILE = "quiet"


def get(name: str | None) -> Profile:
    return PROFILES.get((name or "").strip().lower(), PROFILES[DEFAULT_PROFILE])


@dataclass
class HostState:
    last: float = 0.0
    count: int = 0
    backoff: float = 1.0
    throttled: int = 0


@dataclass
class Governor:
    """Per-host token bucket with adaptive backoff."""

    profile: Profile = field(default_factory=lambda: PROFILES[DEFAULT_PROFILE])
    hosts: dict[str, HostState] = field(default_factory=dict)
    clock: callable = time.monotonic
    sleep: callable = time.sleep

    def _state(self, host: str) -> HostState:
        return self.hosts.setdefault(host, HostState())

    def wait(self, host: str) -> float:
        """Block until it is polite to touch `host`. Returns seconds slept."""
        state = self._state(host)
        now = self.clock()
        elapsed = now - state.last

        if state.count < self.profile.burst:
            slept = 0.0
        else:
            target = self.profile.delay * state.backoff
            if self.profile.jitter and target:
                target *= 1.0 + random.uniform(-self.profile.jitter, self.profile.jitter)
            slept = max(0.0, target - elapsed)
            if slept:
                self.sleep(slept)

        state.count += 1
        state.last = self.clock()
        return slept

    def note_status(self, host: str, status: int | None) -> None:
        """Adapt pacing to what the target is telling us."""
        state = self._state(host)
        if status in (429, 503):
            state.throttled += 1
            state.backoff = min(self.profile.backoff_max, state.backoff * 2)
        elif status is not None and status < 400:
            # ease off the backoff slowly once the target is healthy again
            state.backoff = max(1.0, state.backoff * 0.9)

    def report(self) -> str:
        if not self.hosts:
            return f"noise {self.profile.name}: no traffic yet"
        worst = max(self.hosts.items(), key=lambda item: item[1].count)
        return (
            f"noise {self.profile.name}: {len(self.hosts)} host(s), "
            f"busiest {worst[0]} x{worst[1].count}, throttled {sum(s.throttled for s in self.hosts.values())}"
        )


_ACTIVE: Governor | None = None


def active() -> Governor:
    """The process-wide governor, created from the engagement profile on demand."""
    global _ACTIVE
    if _ACTIVE is None:
        _ACTIVE = Governor(profile=PROFILES[DEFAULT_PROFILE])
    return _ACTIVE


def configure(name: str | None) -> Governor:
    global _ACTIVE
    _ACTIVE = Governor(profile=get(name))
    return _ACTIVE


def reset() -> None:
    global _ACTIVE
    _ACTIVE = None


GOVERNOR_TOOLS = ("net_scan", "http_probe", "browse", "web_login", "validate_access", "run_command")
