#!/usr/bin/env python3
"""Watch the USB board's link: does it stay attached, and who drops it?

The CH340 on the 5Ghost board attached and disappeared three times in a row
while sitting untouched, which is the kind of fault that is invisible from a
single `lsusb`. This watches sysfs for the device and prints every appearance
and disappearance with the port's power state, so the cause is on the record:
a real USB drop, a power/autosuspend event, or the node disappearing while the
device stays.

    ./venv/bin/python scripts/board_watch.py            # 120 seconds
    ./venv/bin/python scripts/board_watch.py --seconds 600
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

VENDOR = "1a86"


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def _usb_devices() -> dict[str, dict[str, str]]:
    """USB devices matching the board's vendor, with their port state."""
    found: dict[str, dict[str, str]] = {}
    for entry in Path("/sys/bus/usb/devices").iterdir():
        if not entry.name.startswith(("1-", "2-", "3-", "4-")):
            continue
        vendor = _read(entry / "idVendor")
        if vendor != VENDOR:
            continue
        found[entry.name] = {
            "product": _read(entry / "idProduct"),
            "product_name": _read(entry / "product"),
            "power/control": _read(entry / "power" / "control"),
            "autosuspend_delay_ms": _read(entry / "power" / "autosuspend_delay_ms"),
            "speed": _read(entry / "speed"),
            "busnum": _read(entry / "busnum"),
            "devnum": _read(entry / "devnum"),
        }
    return found


def _tty_nodes() -> list[str]:
    return sorted(str(path) for pattern in ("ttyUSB*", "ttyACM*")
                  for path in Path("/dev").glob(pattern)
                  if VENDOR in _read(Path("/sys/class/tty") / path.name / "device"
                                     / "uevent"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=120)
    parser.add_argument("--interval", type=float, default=0.5)
    args = parser.parse_args()

    started = time.time()
    seen: dict[str, dict[str, str]] = {}
    seen_ttys: list[str] = []
    print(f"watching for {args.seconds:.0f}s - plug the board in now "
          f"(vendor {VENDOR})", flush=True)

    while time.time() - started < args.seconds:
        devices = _usb_devices()
        ttys = _tty_nodes()
        stamp = time.strftime("%H:%M:%S")
        for name, info in devices.items():
            if name not in seen:
                print(f"{stamp}  attached {name}: {info}", flush=True)
        for name in seen:
            if name not in devices:
                print(f"{stamp}  DISCONNECTED {name}", flush=True)
        for tty in ttys:
            if tty not in seen_ttys:
                print(f"{stamp}  serial node {tty}", flush=True)
        for tty in seen_ttys:
            if tty not in ttys:
                print(f"{stamp}  serial node GONE {tty}", flush=True)
        seen, seen_ttys = devices, ttys
        time.sleep(args.interval)

    print(f"done: {'attached' if seen else 'not attached'} at the end", flush=True)
    if seen:
        print("power state while attached:", flush=True)
        for name, info in seen.items():
            print(f"  {name}: {info}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
