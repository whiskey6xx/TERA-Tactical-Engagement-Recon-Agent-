"""Work out where we actually are, before pointing anything at a network.

The operator should not have to hand-type a scope that the machine already
knows. `ip addr` and `ip route` say which interface carries the default route,
what subnet it is on, and what the gateway is — which is exactly the engagement
an internal test starts from.

Deliberately read-only: this makes no traffic beyond the local kernel tables.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field

from . import sandbox

# interfaces that are never the operator's network
_IGNORED = ("lo", "docker", "br-", "veth", "virbr", "tun", "tap", "tailscale",
            "podman", "cni", "flannel", "zt", "wg")


@dataclass
class Interface:
    name: str
    address: str
    prefix: int
    gateway: str = ""
    is_default: bool = False

    @property
    def network(self) -> str:
        return str(
            ipaddress.ip_network(f"{self.address}/{self.prefix}", strict=False)
        )

    def describe(self) -> str:
        role = "default route" if self.is_default else "local"
        via = f" via {self.gateway}" if self.gateway else ""
        return f"{self.name}: {self.address}/{self.prefix} ({self.network}){via} [{role}]"


@dataclass
class Context:
    interfaces: list[Interface] = field(default_factory=list)
    hostname: str = ""
    error: str = ""

    @property
    def primary(self) -> Interface | None:
        for iface in self.interfaces:
            if iface.is_default:
                return iface
        return self.interfaces[0] if self.interfaces else None

    def suggest(self) -> tuple[str, str]:
        """(scope, focus). Focus starts as the gateway: the box worth attacking."""
        primary = self.primary
        if primary is None:
            return "", ""
        scope = primary.network
        focus = primary.gateway or primary.address
        return scope, focus

    def describe(self) -> str:
        if self.error:
            return f"local_context unavailable: {self.error}"
        if not self.interfaces:
            return "local_context: no routable interface found"
        lines = [f"local network — host {self.hostname or 'unknown'}"]
        for iface in self.interfaces:
            lines.append(f"- {iface.describe()}")
        scope, focus = self.suggest()
        if scope:
            lines.append(
                f"\nsuggested engagement: scope {scope}, focus {focus} "
                "(the gateway is usually the appliance worth testing)."
            )
            lines.append("confirm with /local or set it explicitly with /scope.")
        return "\n".join(lines)


def _ignored(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.startswith(prefix) for prefix in _IGNORED)


def discover() -> Context:
    """Read the local addressing. Never raises."""
    context = Context()
    try:
        context.hostname = sandbox.run(["hostname"], timeout=15).stdout.strip()
    except Exception:  # noqa: BLE001
        context.hostname = ""

    try:
        raw = sandbox.run(["ip", "-j", "addr"], timeout=20).stdout
        interfaces = json.loads(raw or "[]")
    except Exception as exc:  # noqa: BLE001
        context.error = f"ip addr failed: {type(exc).__name__}"
        return context

    try:
        routes = json.loads(sandbox.run(["ip", "-j", "route"], timeout=20).stdout or "[]")
    except Exception:  # noqa: BLE001
        routes = []

    default_dev = ""
    default_gw = ""
    for route in routes:
        if route.get("dst") == "default":
            default_dev = route.get("dev", "")
            default_gw = route.get("gateway", "")
            break

    for iface in interfaces:
        name = iface.get("ifname", "")
        if _ignored(name) or iface.get("operstate") == "DOWN":
            continue
        for addr in iface.get("addr_info") or []:
            if addr.get("family") != "inet":
                continue
            try:
                prefix = int(addr.get("prefixlen", 24))
            except (TypeError, ValueError):
                prefix = 24
            context.interfaces.append(
                Interface(
                    name=name,
                    address=str(addr.get("local", "")),
                    prefix=prefix,
                    gateway=default_gw if name == default_dev else "",
                    is_default=(name == default_dev),
                )
            )

    return context


def render() -> str:
    return discover().describe()
