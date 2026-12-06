"""Keep the Kali workbench frozen when nobody is using it.

The container is a battery-powered Deck's most expensive idle resident: a
running `tera-kali` holds a few hundred MB and wakes the CPU for every log line.
When the interface is closed there is no reason for it to exist, so TERA freezes
it (`podman pause` - CPU stopped, memory kept, resume is instant) and thaws it
when the interface opens.

Freezing is only safe once nothing is still running inside. Killing a
`distrobox enter` wrapper does not kill the scanner it started, so a run that
was abandoned leaves nmap/nuclei/ffuf behind - exactly the processes that would
otherwise keep scanning while the container looks "idle". `cleanup_orphans()`
runs before every freeze and reports what it killed.

Set `TERANOVA_FREEZE_CONTAINER=0` to keep the old always-running behaviour.
"""

from __future__ import annotations

import os
import shutil
import subprocess

CONTAINER = os.environ.get("TERA_CONTAINER", "tera-kali")
ENABLED = os.environ.get("TERANOVA_FREEZE_CONTAINER", "1").strip().lower() not in (
    "0", "off", "no", "false")

# Processes that only exist because a run started them. A live interface run
# has a parent TERA process; these inside the container with no run going are
# leftovers.
SCANNERS = ("nmap", "nuclei", "ffuf", "feroxbuster", "nikto", "whatweb",
            "sqlmap", "hydra", "nxc", "netexec", "masscan", "chromium",
            "chromedriver", "gowitness", "responder")


def enabled() -> bool:
    return ENABLED


def _run(argv: list[str], timeout: float = 25) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          check=False, stdin=subprocess.DEVNULL)


def available() -> bool:
    """Do we have the tools to manage the container at all?"""
    return bool(shutil.which("podman"))


def state() -> str:
    """'running', 'paused', 'stopped' or 'absent'."""
    if not available():
        return "absent"
    try:
        result = _run(["podman", "inspect", CONTAINER, "--format",
                       "{{.State.Status}}"])
    except (OSError, subprocess.SubprocessError):
        return "absent"
    if result.returncode != 0:
        return "absent"
    return (result.stdout or "").strip() or "absent"


def wake() -> str:
    """Make sure the container can run commands. Returns a human note."""
    current = state()
    if current == "absent":
        return ""                      # nothing to thaw; distrobox will create it
    try:
        if current == "paused":
            _run(["podman", "unpause", CONTAINER])
            return f"workbench resumed ({CONTAINER})"
        if current in ("stopped", "exited", "created"):
            _run(["podman", "start", CONTAINER])
            return f"workbench started ({CONTAINER})"
    except (OSError, subprocess.SubprocessError) as exc:
        return f"workbench: could not wake {CONTAINER}: {exc}"
    return ""


def orphans() -> list[str]:
    """Scanner processes inside the container.

    Freezing happens when the interface is closing, so nothing is supposed to be
    running: every scanner found here is a leftover from a run that is gone. The
    earlier parent-pid filter missed real orphans because a containerised
    `nohup` chain does not always reparent to pid 1, so the check is simply
    "a scanner is alive while no run is".
    """
    if state() != "running":
        return []
    try:
        result = _run(["podman", "exec", CONTAINER, "ps", "-eo",
                       "pid=,ppid=,comm=,args="])
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    found: list[str] = []
    for line in (result.stdout or "").splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        pid, ppid, comm, args = parts
        name = comm.strip().lower()
        if name not in SCANNERS:
            continue
        found.append(f"{pid} {name}: {args[:90]}")
    return found


def cleanup_orphans(kill: bool = True) -> list[str]:
    """Kill scanners left behind by dead runs; returns what was found."""
    found = orphans()
    if found and kill:
        pattern = "|".join(SCANNERS)
        try:
            _run(["podman", "exec", CONTAINER, "sh", "-c",
                  f"pkill -9 -f '{pattern}' || true"], timeout=20)
        except (OSError, subprocess.SubprocessError):
            pass
    return found


def freeze() -> str:
    """Clean up, then pause the container. Returns a human note."""
    if not enabled() or not available():
        return ""
    if state() != "running":
        return ""
    killed = cleanup_orphans()
    try:
        result = _run(["podman", "pause", CONTAINER])
    except (OSError, subprocess.SubprocessError) as exc:
        return f"workbench: could not freeze: {exc}"
    if result.returncode != 0:
        return f"workbench: freeze failed: {(result.stderr or '').strip()[:120]}"
    note = f"workbench frozen ({CONTAINER})"
    if killed:
        note += f" - cleared {len(killed)} orphan process(es)"
    return note


__all__ = ["available", "cleanup_orphans", "enabled", "freeze", "orphans",
           "state", "wake", "SCANNERS"]
