"""Execution backend — where tool commands actually run.

TERA's tools were calling host binaries. The real toolset lives in the
`tera-kali` distrobox, so this routes commands there instead:

    host : subprocess.run(argv)                                  (fallback)
    kali : subprocess.run(["distrobox", "enter", "tera-kali",
                           "--", *argv])                          (default)

Selection is deliberate and visible: `TERA_SANDBOX=kali|host`, else auto-detect
(container present => kali). Every command still passes the policy gate before
it reaches this module, so routing never widens what is allowed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time as _time
from dataclasses import dataclass
from pathlib import Path

CONTAINER = os.environ.get("TERA_CONTAINER", "tera-kali")
_MODE_ENV = "TERA_SANDBOX"
_CANCEL_CHECK = None


def set_cancel_check(check) -> None:
    """Register a callable the runner sets while a run is active.

    It is what makes /stop stop the *scan*, not only the next iteration: the
    subprocess loop below polls it and kills the process group.
    """
    global _CANCEL_CHECK
    _CANCEL_CHECK = check


def _cancel_requested() -> bool:
    try:
        return bool(_CANCEL_CHECK and _CANCEL_CHECK())
    except Exception:  # noqa: BLE001
        return False

# Tools that only exist inside the container. Calling one on the host backend
# would fail obscurely, so we refuse with an actionable message instead.
KALI_ONLY = frozenset({
    "nuclei", "nikto", "sqlmap", "hydra", "ffuf", "feroxbuster",
    "whatweb", "nxc", "netexec", "certipy", "bloodhound-python",
    "enum4linux-ng", "masscan", "searchsploit",
})


@dataclass(frozen=True)
class Backend:
    name: str
    available: bool
    detail: str

    def wrap(self, argv: list[str]) -> list[str]:
        if self.name == "kali":
            return ["distrobox", "enter", CONTAINER, "--", *argv]
        return list(argv)


def _container_present() -> bool:
    if not shutil.which("distrobox"):
        return False
    try:
        out = subprocess.run(
            ["distrobox", "list"], capture_output=True, text=True, timeout=20, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return CONTAINER in out.stdout


_CACHED: Backend | None = None


def backend(refresh: bool = False) -> Backend:
    """Resolve the execution backend once, then remember it."""
    global _CACHED
    if _CACHED is not None and not refresh:
        return _CACHED

    wanted = (os.environ.get(_MODE_ENV) or "auto").strip().lower()
    if wanted == "host":
        _CACHED = Backend("host", True, "host binaries (TERA_SANDBOX=host)")
        return _CACHED

    if _container_present():
        _CACHED = Backend("kali", True, f"distrobox container {CONTAINER}")
        return _CACHED

    if wanted == "kali":
        _CACHED = Backend("host", False, f"container {CONTAINER} not found; falling back to host")
        return _CACHED

    _CACHED = Backend("host", True, "host binaries (no container found)")
    return _CACHED


_BINARY_CACHE: dict[str, bool] = {}


def _ensure_awake(current) -> None:
    """Thaw a frozen Kali workbench on first use.

    The interface freezes the container on exit; every other entry point (CLI,
    tools called directly, tests) would otherwise see podman's "container is
    paused" errors and report missing binaries. One unpause here makes all of
    them behave like a warm start.
    """
    if current.name != "kali":
        return
    try:
        from . import container

        if container.state() == "paused":
            container.wake()
    except Exception:  # noqa: BLE001
        pass


def has_binary(name: str) -> bool:
    """Is `name` available on the active backend? Cached: the check spawns a shell."""
    current = backend()
    _ensure_awake(current)
    if current.name == "host":
        return shutil.which(name) is not None
    if name in _BINARY_CACHE:
        return _BINARY_CACHE[name]
    try:
        proc = subprocess.run(
            current.wrap(["sh", "-lc", f"command -v {name}"]),
            capture_output=True, text=True, timeout=25, check=False,
        )
        found = bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        found = False
    _BINARY_CACHE[name] = found
    return found


def describe() -> str:
    current = backend()
    marker = "" if current.available else "  [degraded]"
    return f"sandbox {current.name}: {current.detail}{marker}"


def run(
    argv: list[str],
    timeout: float = 120,
    stdin: int | None = subprocess.DEVNULL,
    on_tick=None,
    tick_every: float = 10.0,
) -> subprocess.CompletedProcess:
    """Run a tool command on the active backend, waiting for it to finish.

    Container jobs are slow - nmap on a quiet host, a nuclei run, a protocol
    probe against a service that never answers. The agent WAITS for them; it
    does not spin. When `on_tick` is given it is called with the elapsed seconds
    every `tick_every`, so the interface can show that it is still working on
    the same command rather than appearing frozen.

    Returns the CompletedProcess unchanged, so callers keep their existing
    timeout/OSError handling.
    """
    current = backend()
    _ensure_awake(current)
    binary = argv[0] if argv else ""
    if current.name == "host" and binary in KALI_ONLY:
        raise FileNotFoundError(
            f"{binary} lives in the {CONTAINER} container, not on the host. "
            f"Start it with: distrobox enter {CONTAINER}"
        )
    wrapped = current.wrap(argv)
    if on_tick is None or timeout <= tick_every:
        return _run_plain(wrapped, timeout, stdin, current, argv)
    return _run_watched(wrapped, timeout, stdin, on_tick, tick_every, current, argv)


def _run_watched(wrapped: list[str], timeout: float, stdin: int | None,
                 on_tick, tick_every: float,
                 current=None, argv: list[str] | None = None) -> subprocess.CompletedProcess:
    """Wait for the command, reporting progress instead of going silent."""
    started = _time.monotonic()
    proc = subprocess.Popen(
        wrapped,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        stdin=stdin,
    )
    while True:
        try:
            out, err = proc.communicate(timeout=tick_every)
            break
        except subprocess.TimeoutExpired:
            elapsed = _time.monotonic() - started
            if _cancel_requested():
                proc.kill()
                out, err = proc.communicate()
                _kill_stragglers(current, argv)
                return subprocess.CompletedProcess(
                    wrapped, -9, out, (err or "") + "\n[cancelled by operator]")
            if elapsed >= timeout:
                proc.kill()
                proc.communicate()
                _kill_stragglers(current, argv)
                raise subprocess.TimeoutExpired(wrapped, timeout) from None
            try:
                on_tick(elapsed)
            except Exception:  # noqa: BLE001
                pass
    return subprocess.CompletedProcess(
        wrapped, proc.returncode, out, err
    )


def _kill_stragglers(current, argv: list[str]) -> None:
    """Kill what a timeout left behind inside the container.

    Killing the `podman exec` wrapper does not kill the process it started, so a
    timed-out nmap kept scanning long after the run had moved on - two of them
    were still sweeping the LAN half an hour later. The pattern is the binary
    plus the target, so a concurrent scan of a different target is untouched.
    """
    if not argv or getattr(current, "name", "") == "host":
        return
    binary = Path(argv[0]).name
    target = argv[-1] if argv else ""
    pattern = f"{binary} .*{target}" if target else binary
    try:
        subprocess.run(
            ["podman", "exec", CONTAINER, "pkill", "-9", "-f", pattern],
            capture_output=True, text=True, timeout=20, check=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _run_plain(wrapped: list[str], timeout: float,
               stdin: int | None, current=None,
               argv: list[str] | None = None) -> subprocess.CompletedProcess:
    """subprocess.run with a cancel check.

    The original one-shot call could not be interrupted: /stop only took effect
    at the next iteration, so a seven-minute nuclei run kept the pane frozen.
    """
    proc = subprocess.Popen(
        wrapped,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        stdin=stdin,
        start_new_session=True,
    )
    started = _time.monotonic()
    while True:
        try:
            out, err = proc.communicate(timeout=0.2)
            return subprocess.CompletedProcess(wrapped, proc.returncode, out, err)
        except subprocess.TimeoutExpired:
            if _cancel_requested():
                _terminate(proc)
                out, err = proc.communicate()
                _kill_stragglers(current, argv)
                return subprocess.CompletedProcess(
                    wrapped, -9, out, (err or "") + "\n[cancelled by operator]")
            if _time.monotonic() - started >= timeout:
                _terminate(proc)
                out, err = proc.communicate()
                _kill_stragglers(current, argv)
                raise subprocess.TimeoutExpired(wrapped, timeout) from None


def _terminate(proc: subprocess.Popen) -> None:
    import signal as _signal

    try:
        os.killpg(os.getpgid(proc.pid), _signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
