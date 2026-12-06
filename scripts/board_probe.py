#!/usr/bin/env python3
"""Probe the 5Ghost/BW16 board over its USB-C serial port.

The board speaks a plain-text protocol at 115200 (recovered from the Flipper
app's source), so this does not guess baud rates: it says HELLO and shows what
comes back, then optionally asks for the AP list.

    ./venv/bin/python scripts/board_probe.py
    ./venv/bin/python scripts/board_probe.py --scan
    ./venv/bin/python scripts/board_probe.py --port /dev/ttyUSB0
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from terranova import board, ifaces  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="", help="device node (default: detect)")
    parser.add_argument("--scan", action="store_true", help="also run LISTAP")
    parser.add_argument("--seconds", type=float, default=20.0)
    args = parser.parse_args()

    ports = [args.port] if args.port else board.candidate_ports()
    if not ports:
        print("no board-like serial device found - is the USB-C connected?")
        return 1
    print("candidate ports:", ", ".join(ports))

    for port in ports:
        props = ifaces.udev_properties(port)
        print(f"\n== {port}  ({props.get('ID_VENDOR_ID')}:{props.get('ID_MODEL_ID')})")
        try:
            with board.Board(port=port) as link:
                reply = link.hello(timeout=5.0)
                if not reply:
                    print("  no HELLO reply - wrong firmware, or the port is not the board")
                    continue
                print(f"  HELLO: {reply}")
                if args.scan:
                    print("  scanning both bands…")
                    aps = link.scan(timeout=args.seconds)
                    print(f"  {len(aps)} AP(s):")
                    for ap in aps:
                        print(f"    {ap.bssid} ch={ap.channel:<3} {ap.band:<6} "
                              f"sec={ap.security} rssi={ap.rssi:<4} "
                              f"ssid={ap.ssid or '<hidden>'}")
        except PermissionError:
            print("  permission denied - the CH340 needs the uaccess udev rule "
                  "(docs/WIRELESS.md) or chmod a+rw for now")
            return 2
        except Exception as exc:  # noqa: BLE001
            print(f"  failed: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
