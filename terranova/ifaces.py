"""Network interfaces: what this machine can send packets with.

The Deck started with one radio. A USB adapter adds a second, and that changes
what a scan can do: pin a sweep to a specific interface, or use a monitor-mode
radio for wireless work while the built-in one stays connected.

Everything here is readable without root. The privileged parts - bringing an
interface up, putting it in monitor mode, scanning for access points - are
*printed as commands*, not executed: TERA runs as the operator's user, and a
sudo prompt inside an unattended loop would hang the run.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SYS_NET = Path("/sys/class/net")

# interface kinds the wireless stack reports, best first
KIND_ORDER = ("monitor", "managed", "AP", "AP/VLAN", "P2P-client", "P2P-GO",
              "P2P-device")


@dataclass
class Iface:
    name: str
    mac: str = ""
    state: str = ""
    driver: str = ""
    phy: str = ""
    kind: str = ""
    ssid: str = ""
    addresses: list[str] = field(default_factory=list)
    bands: list[str] = field(default_factory=list)
    monitor: bool = False
    ap: bool = False

    @property
    def wireless(self) -> bool:
        return bool(self.phy)

    def line(self) -> str:
        """One readable row for /net."""
        bits = [self.name]
        if self.wireless:
            bits.append(f"{self.phy}")
        bits.append(self.state or "?")
        if self.ssid:
            bits.append(f"“{self.ssid}”")
        if self.kind:
            bits.append(self.kind)
        if self.monitor:
            bits.append("monitor-capable")
        if self.driver:
            bits.append(self.driver)
        if self.addresses:
            bits.append(",".join(self.addresses))
        return "  " + " · ".join(bits)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _wireless_details() -> tuple[dict[str, dict], dict[str, dict]]:
    """Parse `iw dev` (interfaces) and `iw phy` (capabilities)."""
    interfaces: dict[str, dict] = {}
    phys: dict[str, dict] = {}
    if not shutil.which("iw"):
        return interfaces, phys
    try:
        dev = subprocess.run(["iw", "dev"], capture_output=True, text=True,
                             timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return interfaces, phys
    current_phy = ""
    current_name = ""
    for line in dev.stdout.splitlines():
        text = line.strip()
        if text.startswith("phy#"):
            current_phy = text
        elif text.startswith("Interface "):
            current_name = text.split(None, 1)[1]
            interfaces[current_name] = {"phy": current_phy, "type": "", "ssid": ""}
        elif current_name and text.startswith("type "):
            interfaces[current_name]["type"] = text.split(None, 1)[1]
        elif current_name and text.startswith("ssid "):
            interfaces[current_name]["ssid"] = text.split(None, 1)[1]

    for phy in interfaces.values():
        name = phy["phy"]
        if not name or name in phys:
            continue
        try:
            info = subprocess.run(["iw", name, "info"], capture_output=True,
                                  text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        modes: list[str] = []
        bands: list[str] = []
        in_modes = False
        for line in info.stdout.splitlines():
            text = line.strip()
            if text.startswith("Supported interface modes"):
                in_modes = True
                continue
            if in_modes and text.startswith("* "):
                modes.append(text[2:])
                continue
            if in_modes and text and not text.startswith("*"):
                in_modes = False
            if text.startswith("Band "):
                bands.append(text)
        phys[name] = {"modes": modes, "bands": bands}
    return interfaces, phys


def all() -> list[Iface]:
    """Every interface, wireless ones first."""
    wireless, phys = _wireless_details()
    found: list[Iface] = []
    for path in sorted(SYS_NET.iterdir()):
        name = path.name
        if name == "lo":
            continue
        details = wireless.get(name, {})
        phy = details.get("phy") or _read(path / "phy80211" / "name")
        phy_key = f"phy#{phy}" if phy and not phy.startswith("phy#") else phy
        capabilities = phys.get(phy_key or "", {})
        modes = capabilities.get("modes", [])
        iface = Iface(
            name=name,
            mac=_read(path / "address"),
            state=_read(path / "operstate"),
            driver=_driver(path),
            phy=phy or "",
            kind=details.get("type", ""),
            ssid=details.get("ssid", ""),
            bands=list(capabilities.get("bands", [])),
            monitor="monitor" in modes,
            ap="AP" in modes,
        )
        found.append(iface)

    found.sort(key=lambda iface: (not iface.wireless, iface.name))
    return found


def _driver(path: Path) -> str:
    try:
        return path.joinpath("device", "driver").resolve().name
    except OSError:
        return ""


def addresses(iface: Iface) -> list[str]:
    """IPv4 addresses on one interface (kept separate so `all()` stays cheap)."""
    try:
        result = subprocess.run(["ip", "-4", "-brief", "addr", "show", iface.name],
                                capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    parts = result.stdout.split()
    return [part for part in parts if "/" in part]


def describe(verbose: bool = False) -> str:
    """The `/net` answer."""
    interfaces = all()
    if not interfaces:
        return "no interfaces found"
    for iface in interfaces:
        iface.addresses = addresses(iface)
    lines = [f"interfaces ({len(interfaces)}):"]
    lines += [iface.line() for iface in interfaces]
    wireless = [iface for iface in interfaces if iface.wireless]
    if not wireless:
        lines.append("  no wireless interface")
        return "\n".join(lines)
    if verbose:
        for iface in wireless:
            capabilities = []
            if iface.monitor:
                capabilities.append("monitor")
            if iface.ap:
                capabilities.append("AP")
            if capabilities:
                lines.append(f"  {iface.name} can do: {', '.join(capabilities)}")
            if iface.bands:
                lines.append(f"  {iface.name} bands: {', '.join(iface.bands)}")
    lines.append("  privileged setup (needs root, run it yourself):")
    for iface in wireless:
        lines.append(f"    sudo iw dev {iface.name} set type monitor   # monitor mode")
    lines.append("  a scan can be pinned with net_scan(iface=\"<name>\")")
    return "\n".join(lines)


def default_interface() -> str:
    """The interface the default route leaves by."""
    try:
        result = subprocess.run(["ip", "route", "show", "default"], capture_output=True,
                                text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    for line in result.stdout.splitlines():
        if " via " in line and " dev " in line:
            return line.split(" dev ", 1)[1].split()[0]
    return ""


def lan_interface() -> str:
    """The wireless interface that carries the engagement network, not the
    default route.

    That is the one worth rotating: it is the radio pointed at the target, and
    rotating it cannot cut the operator's internet.
    """
    default = default_interface()
    routes = []
    try:
        result = subprocess.run(["ip", "route", "show"], capture_output=True,
                                text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        result = None
    if result is not None:
        for line in result.stdout.splitlines():
            if " dev " not in line or line.startswith("default"):
                continue
            name = line.split(" dev ", 1)[1].split()[0]
            metric = 0
            if " metric " in line:
                try:
                    metric = int(line.split(" metric ", 1)[1].split()[0])
                except (ValueError, IndexError):
                    metric = 0
            routes.append((metric, name))
    routes.sort()
    candidates = []
    for _metric, name in routes:
        iface = find(name)
        if iface is not None and iface.wireless and name != default:
            candidates.append(name)
    return candidates[0] if candidates else ""


def udev_properties(node: str | Path) -> dict[str, str]:
    """udev properties for a device node, without root."""
    try:
        result = subprocess.run(["udevadm", "info", "-q", "property", "-n", str(node)],
                                capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    props: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, _sep, value = line.partition("=")
        if key:
            props[key] = value
    return props


def find(name: str) -> Iface | None:
    """Look one interface up by name, for scan pinning."""
    wanted = (name or "").strip()
    for iface in all():
        if iface.name == wanted:
            return iface
    return None


__all__ = ["Iface", "addresses", "all", "describe", "find", "KIND_ORDER"]
