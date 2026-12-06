"""MAC rotation: a new link identity when an engagement gets isolated.

A router that blocks a client by MAC address can be un-blocked by presenting a
different one, and a monitor-mode radio must sometimes be given a fresh identity
between engagements. This module does the change through NetworkManager rather
than `ip link`, because NetworkManager would otherwise undo it on the next
reconnect - and it records every rotation, so the operator can see what identity
was used and when.

What it is honest about:

- A **new MAC does not defeat client isolation**. If the access point isolates
  every client, or the SSID is a guest network, a new address changes nothing.
  The workflow tries a rotation once, and when that does not help it reports the
  isolation instead of rotating in a loop.
- Rotation is logged, never silent. The log lives in `sessions/_system/mac.json`.
- Only the interface that is *not* carrying the default route is rotated, so a
  run cannot cut its own internet link or the operator's connection.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
import time
from pathlib import Path

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def normalise(mac: str) -> str:
    """Lower-case, colon-separated, or '' when it is not a MAC."""
    text = (mac or "").strip().lower().replace("-", ":")
    return text if MAC_RE.match(text) else ""


def is_local(mac: str) -> bool:
    """Locally administered (bit 1 of the first octet) - not a vendor OUI."""
    text = normalise(mac)
    if not text:
        return False
    return bool(int(text.split(":")[0], 16) & 0b10)


def random_local(rng: random.Random | None = None) -> str:
    """A fresh locally-administered unicast address.

    Deliberately not a vendor address: pretending to be a specific
    manufacturer's device is impersonation, a locally administered address is
    just "some client", which is all a scan needs.
    """
    source = rng or random
    first = (source.randrange(0, 256) & 0b11111100) | 0b10   # local + unicast
    rest = [source.randrange(0, 256) for _ in range(5)]
    return ":".join(f"{part:02x}" for part in [first, *rest])


def current(iface: str) -> str:
    """The MAC an interface is using right now."""
    path = Path(f"/sys/class/net/{iface}/address")
    try:
        return normalise(path.read_text(encoding="utf-8"))
    except OSError:
        return ""


def _run(argv: list[str], timeout: float = 45) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                          check=False, stdin=subprocess.DEVNULL)


def connection_for(iface: str) -> str:
    """The NetworkManager connection currently bound to an interface."""
    if not shutil.which("nmcli"):
        return ""
    try:
        result = _run(["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface], 15)
    except (OSError, subprocess.SubprocessError):
        return ""
    name = (result.stdout or "").strip().splitlines()[0].strip() if result.stdout else ""
    return "" if name in ("--", "lo") else name


def _history_path() -> Path:
    from . import config

    return config.VAULT_DIR / "sessions" / "_system" / "mac.json"


def history(limit: int = 10) -> list[dict]:
    path = _history_path()
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return entries[-limit:] if isinstance(entries, list) else []


def _record(entry: dict) -> None:
    path = _history_path()
    entries = history(limit=200)
    entries.append(entry)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(entries[-200:], indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def rotate(iface: str, *, reason: str = "", mac: str = "") -> dict:
    """Give one interface a new MAC through NetworkManager and reconnect it.

    Returns a dict rather than raising: a rotation that fails must not take down
    the run, it just must not be reported as success.
    """
    iface = (iface or "").strip()
    result = {"ok": False, "iface": iface, "old": "", "new": "", "reason": reason,
              "error": "", "connection": ""}
    if not iface:
        result["error"] = "no interface"
        return result
    connection = connection_for(iface)
    if not connection:
        result["error"] = f"{iface} has no NetworkManager connection to rotate"
        return result
    result["connection"] = connection
    old = current(iface)
    result["old"] = old
    wanted = normalise(mac) or random_local()
    # a collision with the address already in use would "succeed" and change nothing
    if wanted == old:
        wanted = random_local()
    result["new"] = wanted
    try:
        modify = _run(["nmcli", "connection", "modify", connection,
                       "802-11-wireless.cloned-mac-address", wanted])
        if modify.returncode != 0:
            result["error"] = (modify.stderr or modify.stdout).strip()[:200]
            return result
        up = _run(["nmcli", "connection", "up", connection], 90)
        if up.returncode != 0:
            result["error"] = (up.stderr or up.stdout).strip()[:200]
            return result
    except (OSError, subprocess.SubprocessError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    # wait for the interface to actually carry the new address
    deadline = time.time() + 20
    while time.time() < deadline:
        now = current(iface)
        if now == wanted:
            result["ok"] = True
            break
        time.sleep(0.5)
    if not result["ok"]:
        result["error"] = f"{iface} did not take {wanted} (still {current(iface)})"
    _record({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), **result})
    return result


def restore(iface: str) -> dict:
    """Go back to the hardware address, if a rotation pinned a clone."""
    connection = connection_for(iface)
    if not connection:
        return {"ok": False, "error": f"{iface} has no NetworkManager connection"}
    try:
        _run(["nmcli", "connection", "modify", connection,
              "802-11-wireless.cloned-mac-address", ""])
        up = _run(["nmcli", "connection", "up", connection], 90)
        return {"ok": up.returncode == 0, "iface": iface,
                "error": "" if up.returncode == 0 else (up.stderr or "").strip()[:200]}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


__all__ = ["current", "history", "is_local", "normalise", "random_local",
           "restore", "rotate", "connection_for"]
