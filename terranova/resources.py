"""Memory headroom.

A Steam Deck has 14 GB and no separate VRAM: the APU's graphics memory comes out
of the same pool, so a 7.4 GB model plus its KV cache leaves a few gigabytes for
Konsole, the browser, the Kali container and this process. When that runs out
the kernel does not ask - it kills the largest task, which is us. The screen is
left mid-frame, the terminal is not restored, and from the outside it looks like
the interface broke.

The kernel log is unambiguous about it:

    Out of memory: Killed process 262617 (python) ... app-org.kde.konsole-...
    total-vm:892116kB, anon-rss:302640kB, oom_score_adj:200

This module reads the same signal early enough to stop cleanly: save the plan,
tell the operator, and leave the terminal intact.
"""

from __future__ import annotations

import shutil
from pathlib import Path

MEMINFO = Path("/proc/meminfo")
DISK_FLOOR_GB = 1.0

# Below this the next allocation is a coin toss. 400 MB is roughly what a model
# reply plus a Playwright page costs, so stopping here still leaves room to write
# the journal and tear the UI down properly.
CRITICAL_MB = 400
WARN_MB = 900


def available_mb() -> int:
    """MemAvailable in megabytes, or -1 when it cannot be read."""
    try:
        for line in MEMINFO.read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return -1
    return -1


def guard(floor: int = CRITICAL_MB) -> str:
    """A reason to stop now, or '' when there is room to keep going."""
    free = available_mb()
    if free < 0:
        return ""
    if free >= floor:
        return ""
    return (
        f"only {free} MB of memory free (floor {floor} MB). The model alone needs "
        "several gigabytes and the kernel will kill this process rather than "
        "throttle it. Free memory, or switch to a smaller model with /model 4b."
    )


def disk_free_gb(path=None) -> float:
    """Free space on the volume holding the vault, in GB (or -1)."""
    try:
        from . import config

        target = path or config.VAULT_DIR
        return shutil.disk_usage(target).free / (1024 ** 3)
    except OSError:
        return -1.0


def disk_guard(path=None, floor: float = DISK_FLOOR_GB) -> str:
    """A reason the run must stop before the vault fills the disk, or ''."""
    free = disk_free_gb(path)
    if free < 0 or free >= floor:
        return ""
    return (
        f"only {free:.1f} GB of disk free (floor {floor:.0f} GB). Campaign "
        "logs and scripts grow; free space or move the vault to the SD card "
        "before the next long run."
    )


def describe() -> str:
    free = available_mb()
    disk = disk_free_gb()
    disk_text = f" · disk {disk:.1f} GB" if disk >= 0 else ""
    if free < 0:
        return f"memory: unknown{disk_text}"
    state = "ok"
    if free < CRITICAL_MB:
        state = "critical"
    elif free < WARN_MB:
        state = "low"
    return f"memory: {free} MB free ({state}){disk_text}"


__all__ = ["CRITICAL_MB", "DISK_FLOOR_GB", "WARN_MB", "available_mb",
           "describe", "disk_free_gb", "disk_guard", "guard"]
