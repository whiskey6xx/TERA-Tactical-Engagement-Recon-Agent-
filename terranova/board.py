"""Drive the 5Ghost/BW16 Wi-Fi board directly, with no Flipper in the loop.

The board is a Realtek RTL8720DN (BW16) behind a CH340 USB-UART bridge. The
Flipper app is only a serial console: the protocol it speaks is plain text,
one line per message, at 115200 baud. That protocol was recovered from the
open-source app (`fap/ghost5.c` in pingequalab/5ghost-wifi-lab):

    HELLO                         handshake, announces firmware + capabilities
    LISTAP                        scan both bands; every AP: line, then SCAN:OK
    CAPTURE <bssid> <channel>     ​capture a WPA handshake
    CAPSTOP                       stop the capture
    PMKID <bssid> <channel>       clientless PMKID capture
    CHANNEL <n>                   park the radio on one channel
    DEAUTHADD <bssid> <client> <ch>   arm a deauth target (client FFFFFFFFFFFF = broadcast)
    DEAUTHRUN                     start the armed deauth round-robin
    STOP                          stop whatever is running
    BEACONSPAM RANDOM|GHOST       fake-AP beacon flood
    PASSWORD <psk>                password for the fake AP
    BLESCAN                       BLE scan

Responses:

    AP:<idx>|<ssid>|<bssid>|<ch>|<security>|<rssi>|<pmf>
    SCAN:OK
    HSFRAME:<hex 802.11 frame>    a captured handshake frame (PCAP evidence)
    HSBEACON:<hex 802.11 frame>   the target's beacon (PCAP evidence)
    HSDONE:<count>
    HSERR:<message>
    PMKID:<fields>
    ERR:<message>

Because the frames arrive as hex, this module assembles the PCAP itself
(linktype 105, plain 802.11 - what aircrack-ng reads) instead of proxying a
Flipper. That is the whole point: attach the board's USB-C to the machine,
no Flipper, and the board becomes a capture device the agent can drive.

Everything needs the serial port; on this Deck the CH340 needs a udev rule
(`TAG+="uaccess"`) because it comes up root:dialout.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

BAUD = 115200
# USB serial bridges a Wi-Fi board can sit behind: 1a86 CH340, 10c4 CP210x,
# 303a Espressif, 0403 FTDI, 2e8a Raspberry Pi, 0483 STM32.
USB_IDS = ("1a86", "10c4", "303a", "0403", "2e8a", "0483")
PCAP_LINKTYPE_IEEE802_11 = 105

HELLO_TOKENS = ("5GHOST", "5 Ghost", "GHOST", "HELLO", "FW:", "caps=")


@dataclass
class AccessPoint:
    """One AP as the board reports it (a superset of our asset facts)."""

    index: int = 0
    ssid: str = ""
    bssid: str = ""
    channel: int = 0
    security: int = 0
    rssi: int = 0
    pmf: int = -1

    @property
    def band(self) -> str:
        return "5GHz" if self.channel > 14 else "2.4GHz"

    def fact(self) -> str:
        return f"ap:bssid={self.bssid}"


def parse_ap(line: str) -> AccessPoint | None:
    """`AP:idx|ssid|bssid|ch|security|rssi[|pmf]` - empty SSID allowed."""
    text = (line or "").strip()
    if not text.startswith("AP:"):
        return None
    fields = text[3:].split("|")            # manual split: hidden APs have empty SSID
    if len(fields) < 6:
        return None
    try:
        return AccessPoint(
            index=int(fields[0] or 0),
            ssid=fields[1],
            bssid=fields[2].strip().lower(),
            channel=int(fields[3] or 0),
            security=int(fields[4] or 0),
            rssi=int(fields[5] or 0),
            pmf=int(fields[6]) if len(fields) >= 7 and fields[6] else -1,
        )
    except ValueError:
        return None


def hex_frame(line: str, prefix: str) -> bytes | None:
    """Decode a `PREFIX:<hex>` frame, rejecting anything that is not exact hex."""
    text = (line or "").strip()
    if not text.startswith(prefix):
        return None
    payload = text[len(prefix):].strip()
    if not payload or len(payload) % 2:
        return None
    try:
        return bytes.fromhex(payload)
    except ValueError:
        return None


def parse_hello(line: str) -> dict[str, str]:
    """Pick the firmware and capability key=value pairs out of a HELLO reply."""
    fields: dict[str, str] = {}
    for token in (line or "").replace("\t", " ").split():
        key, sep, value = token.partition("=")
        if sep and key:
            fields[key.strip().lower()] = value.strip()
    return fields


class PcapWriter:
    """Write 802.11 frames as a libpcap file aircrack-ng can read."""

    HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                         PCAP_LINKTYPE_IEEE802_11)

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("wb")
        self._file.write(self.HEADER)
        self.frames = 0

    def add(self, frame: bytes) -> None:
        now = time.time()
        seconds = int(now)
        micros = int((now - seconds) * 1_000_000)
        self._file.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        self._file.write(frame)
        self.frames += 1

    def close(self) -> None:
        try:
            self._file.close()
        except OSError:
            pass

    def __enter__(self) -> "PcapWriter":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def candidate_ports() -> list[str]:
    """Serial nodes that look like a board (by USB vendor), never a controller."""
    from . import ifaces

    found: list[str] = []
    for name in sorted(Path("/dev").glob("ttyUSB*")) + sorted(Path("/dev").glob("ttyACM*")):
        props = ifaces.udev_properties(name)
        vendor = props.get("ID_VENDOR_ID", "")
        if vendor in USB_IDS:
            found.append(str(name))
    return found


@dataclass
class Board:
    """A line-oriented client for the board's UART protocol."""

    port: str = ""
    baud: int = BAUD
    timeout: float = 3.0
    link: object = field(default=None, repr=False)

    # ---------------------------------------------------------------- plumbing
    def open(self) -> "Board":
        import serial

        port = self.port or (candidate_ports() or [""])[0]
        if not port:
            raise RuntimeError("no board serial port found (is the USB-C connected?)")
        self.port = port
        self.link = serial.Serial(port, self.baud, timeout=self.timeout)
        time.sleep(0.2)
        self.link.reset_input_buffer()
        return self

    def close(self) -> None:
        try:
            self.link.close()          # type: ignore[union-attr]
        except (AttributeError, OSError):
            pass
        self.link = None

    def __enter__(self) -> "Board":
        return self.open()

    def __exit__(self, *_exc) -> None:
        self.close()

    def send(self, line: str) -> None:
        if self.link is None:
            raise RuntimeError("board not open")
        self.link.write((line.rstrip("\n") + "\n").encode("ascii", "replace"))  # type: ignore[union-attr]
        self.link.flush()                                                    # type: ignore[union-attr]

    def lines(self, timeout: float | None = None):
        """Yield decoded lines until the deadline passes with no data."""
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        while time.time() < deadline:
            raw = self.link.readline()          # type: ignore[union-attr]
            if not raw:
                continue
            yield raw.decode("latin-1", "replace").rstrip("\r\n")

    # ---------------------------------------------------------------- protocol
    def hello(self, timeout: float = 3.0) -> str:
        """Handshake, returning the firmware line (or '' if the board is mute)."""
        self.send("HELLO")
        heard = []
        for line in self.lines(timeout):
            heard.append(line)
            upper = line.upper()
            if any(token.upper() in upper for token in HELLO_TOKENS):
                return line
        return ""

    def scan(self, timeout: float = 20.0) -> list[AccessPoint]:
        """LISTAP: both bands, every AP, until SCAN:OK."""
        self.send("LISTAP")
        found: list[AccessPoint] = []
        for line in self.lines(timeout):
            ap = parse_ap(line)
            if ap is not None:
                found.append(ap)
                continue
            if line.startswith("SCAN:OK"):
                break
        return found

    def capture(self, bssid: str, channel: int, out: str | Path,
                seconds: float = 60.0) -> dict:
        """Capture a handshake to a PCAP. Returns a small report."""
        bssid = normalise_bssid(bssid)
        if not bssid:
            return {"ok": False, "error": "invalid bssid", "frames": 0, "path": ""}
        frames = 0
        report: dict = {"ok": False, "error": "", "frames": 0, "path": str(out),
                        "eapol": 0}
        with PcapWriter(out) as pcap:
            self.send(f"CAPTURE {bssid} {int(channel)}")
            deadline = time.time() + seconds
            for line in self.lines(seconds):
                if time.time() > deadline:
                    break
                if line.startswith("HSFRAME:"):
                    frame = hex_frame(line, "HSFRAME:")
                    if frame:
                        pcap.add(frame)
                        frames += 1
                        report["eapol"] += int(is_eapol(frame))
                    continue
                if line.startswith("HSBEACON:"):
                    frame = hex_frame(line, "HSBEACON:")
                    if frame:
                        pcap.add(frame)
                        frames += 1
                    continue
                if line.startswith("HSDONE:"):
                    report["ok"] = True
                    break
                if line.startswith("HSERR:"):
                    report["error"] = line[6:].strip()
                    break
        self.send("CAPSTOP")
        report["frames"] = frames
        return report

    def pmkid(self, bssid: str, channel: int, seconds: float = 30.0) -> list[str]:
        """Clientless PMKID attempt; returns the PMKID: report lines."""
        self.send(f"PMKID {normalise_bssid(bssid)} {int(channel)}")
        lines: list[str] = []
        for line in self.lines(seconds):
            if line.startswith("PMKID:"):
                lines.append(line)
                continue
            if line.startswith(("HSDONE:", "ERR:")):
                break
        return lines

    def channel(self, channel: int) -> None:
        self.send(f"CHANNEL {int(channel)}")

    def stop(self) -> None:
        self.send("STOP")

    # ------------------------------------------------------- high blast (gated)
    def deauth_add(self, bssid: str, channel: int, client: str = "FFFFFFFFFF") -> None:
        self.send(f"DEAUTHADD {normalise_bssid(bssid)} {client.replace(':', '').upper()} "
                  f"{int(channel)}")

    def deauth_run(self) -> None:
        self.send("DEAUTHRUN")


def normalise_bssid(bssid: str) -> str:
    """AA:BB:CC:DD:EE:FF / aabbccddeeff -> AA:BB:CC:DD:EE:FF, or ''."""
    text = (bssid or "").lower().replace("-", "").replace(":", "").strip()
    if len(text) != 12 or any(ch not in "0123456789abcdef" for ch in text):
        return ""
    return ":".join(text[i:i + 2] for i in range(0, 12, 2)).upper()


def is_eapol(frame: bytes) -> bool:
    """EAPOL-Key frames are what a WPA handshake consists of (EtherType 0x888e)."""
    return len(frame) >= 34 and frame[30:32] == b"\x88\x8e"


# ---------------------------------------------------------------------- CLI
def _main(argv: list[str]) -> int:
    """Host-side entry point for templates: python -m terranova.board <action>."""
    import argparse
    import json

    parser = argparse.ArgumentParser(description="drive the 5Ghost/BW16 board")
    parser.add_argument("action", choices=("hello", "scan", "capture", "pmkid", "stop"))
    parser.add_argument("--port", default="")
    parser.add_argument("--bssid", default="")
    parser.add_argument("--channel", type=int, default=0)
    parser.add_argument("--seconds", type=float, default=45)
    parser.add_argument("--out", default="sessions/_system/handshake.pcap")
    args = parser.parse_args(argv)

    try:
        board = Board(port=args.port).open()
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {type(exc).__name__}: {exc}")
        return 1
    try:
        if args.action == "hello":
            line = board.hello()
            print(line or "ERROR: no HELLO reply (wrong firmware or baud?)")
            return 0 if line else 1
        if args.action == "scan":
            aps = board.scan()
            print(json.dumps([vars(ap) | {"band": ap.band} for ap in aps], indent=2))
            for ap in aps:
                print(f"AP {ap.bssid} ch={ap.channel:<3} {ap.band:<6} "
                      f"sec={ap.security} rssi={ap.rssi:<4} ssid={ap.ssid or '<hidden>'}")
            return 0
        if args.action == "capture":
            report = board.capture(args.bssid, args.channel, args.out, args.seconds)
            print(json.dumps(report, indent=2))
            return 0 if report.get("ok") else 1
        if args.action == "pmkid":
            for line in board.pmkid(args.bssid, args.channel, args.seconds):
                print(line)
            return 0
        board.stop()
        return 0
    finally:
        board.close()


__all__ = ["AccessPoint", "BAUD", "Board", "PcapWriter", "candidate_ports",
           "hex_frame", "is_eapol", "normalise_bssid", "parse_ap", "parse_hello"]

if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
