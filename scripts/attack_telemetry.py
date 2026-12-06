#!/usr/bin/env python3
"""STANDALONE purple-team export — not part of TERA-NOVA.

Maps each offensive action to the defender-visible signal it produces. Kept as
a separate tool so the offensive engine stays offensive; feed it the task id
and it writes a detection-opportunities note for that engagement.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import re
import shlex
from dataclasses import dataclass, field

from terranova import vault

# binary -> (observable, source, signal, detection, noise)
RULES: dict[str, tuple[str, str, str, str, str]] = {
    "nmap": (
        "TCP connect / SYN to many ports on many hosts; ICMP echo; ARP",
        "Zeek conn.log, Suricata, firewall, switch NetFlow",
        "One source touching many destinations or ports inside a short window",
        "alert conn if distinct_dst_subnet > 20 AND distinct_ports > 100 "
        "within 60s from a single internal src",
        "high",
    ),
    "masscan": (
        "Very high-rate SYN sweep with a single source port",
        "Zeek conn.log, firewall, NetFlow",
        "Line-rate scan; packet loss on the collector",
        "ratio of SYN to SYN-ACK with no completed handshake, > 1000/s",
        "high",
    ),
    "curl": (
        "HTTP GET/POST with a fixed or unusual User-Agent",
        "nginx/apache access.log, WAF, proxy",
        "Same UA hammering varied paths, or UA absent from the org's fleet",
        "group by user_agent where count(path) > 200 AND distinct_paths > 50 "
        "in 5m",
        "medium",
    ),
    "ssh": (
        "TCP 22 session setup; auth attempts",
        "auth.log / secure, Windows 4624/4625, sshd",
        "Password spraying cadence: one attempt each across many accounts",
        "count(failed_auth via ssh) > 10 in 5m from one IP, "
        "OR many distinct users with 1 attempt each",
        "medium",
    ),
    "smbclient": (
        "SMB session setup, share enumeration, IPC$ access",
        "Windows 4624/4625/5140, Zeek smb_files, DC logs",
        "Anonymous/null session enumeration",
        "event 4625 type 3 followed by 5140 share access with no prior "
        "logon, from a non-server subnet",
        "medium",
    ),
    "nc": (
        "Bare TCP connects with immediate close",
        "Zeek conn.log, firewall",
        "Port reachability probing without a protocol",
        "conn state S0 with duration < 100ms, many ports, one src",
        "high",
    ),
    "dig": (
        "DNS A/PTR/TXT queries, possible zone transfer attempts",
        "DNS server query log, Zeek dns.log",
        "PTR sweep of a subnet, or AXFR",
        "qr_type == AXFR from a non-secondary, OR > 50 PTR for one /24",
        "medium",
    ),
    "host": (
        "DNS PTR lookups",
        "DNS query log",
        "Reverse-lookup sweep",
        "many PTR queries from one client in 60s",
        "medium",
    ),
    "ping": (
        "ICMP echo sweep",
        "Zeek icmp.log, firewall, IDS",
        "Sequential address space sweep",
        "echo requests to > 20 hosts in one /24 within 10s",
        "high",
    ),
    "traceroute": (
        "ICMP/UDP TTL-laddered packets",
        "firewall, NetFlow",
        "Path discovery from an internal host",
        "ttl values 1..n in ascending order from one src",
        "low",
    ),
    "whois": (
        "Outbound TCP 43",
        "egress proxy, firewall",
        "Recon of owned domains from an internal host",
        "outbound 43 from a non-server host",
        "low",
    ),
    "ip": ("local interface enumeration", "EDR process telemetry", "not network-visible", "process lineage, low priority", "low"),
    "ss": ("local socket enumeration", "EDR process telemetry", "not network-visible", "process lineage, low priority", "low"),
}

VERSION_PROBE = re.compile(r"-sV|--version|--script|banner", re.I)


@dataclass
class Signal:
    action: str
    observable: str
    source: str
    signal: str
    detection: str
    noise: str
    note: str = ""

    def row(self) -> str:
        return f"| `{self.action}` | {self.source} | {self.signal} | {self.noise} |"


@dataclass
class Engagement:
    """Accumulated telemetry for one engagement."""

    signals: list[Signal] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)

    def add(self, signal: Signal) -> None:
        key = f"{signal.action}|{signal.signal}"
        if key in self.seen:
            return
        self.seen.add(key)
        self.signals.append(signal)


def classify(command: str) -> list[Signal]:
    """Map one command line to the signals it generates."""
    raw = (command or "").strip()
    if not raw:
        return []
    try:
        argv = shlex.split(raw)
    except ValueError:
        argv = raw.split()
    if not argv:
        return []

    binary = argv[0].rsplit("/", 1)[-1]
    out: list[Signal] = []

    # net_scan is our wrapper; treat it as the nmap it runs.
    display = raw
    if binary == "net_scan":
        binary = "nmap"
    elif raw.upper().startswith("GET "):
        binary = "curl"

    rule = RULES.get(binary)
    if rule:
        observable, source, signal, detection, noise = rule
        if binary == "nmap" and VERSION_PROBE.search(raw):
            signal = "Service/version fingerprinting: protocol-specific banner grabs"
            detection = (
                "per-destination service probes across > 5 hosts, "
                "connections lasting 2-30s with payload exchange"
            )
        out.append(
            Signal(
                action=display[:90],
                observable=observable,
                source=source,
                signal=signal,
                detection=detection,
                noise=noise,
            )
        )
    return out


def cadence_note(commands: list[str]) -> str:
    """The part that is specific to an *agent*, not to a scanner.

    A human pentester's traffic has gaps, coffee breaks, and long pauses to
    read output. An agent's does not. That difference is often the single
    most reliable detector available, and it costs nothing to add.
    """
    if len(commands) < 3:
        return ""
    return (
        "AGENTIC CADENCE: these actions ran back-to-back with no human think-time "
        "and no repetition of the same target. Model the inter-arrival time of "
        "recon actions from a single internal host: a machine-driven run has a "
        "near-constant interval and a monotonic coverage order, where a human "
        "operator is bursty and revisits targets. A detector on "
        "'>8 distinct recon tool invocations from one host in 10 minutes with "
        "<=2 repeats' catches this class of agent regardless of which tools it uses."
    )


def from_events(events: list) -> Engagement:
    engagement = Engagement()
    for event in events:
        if not event.ok:
            continue
        if event.tool not in {"run_command", "net_scan", "http_probe"}:
            continue
        for signal in classify(event.detail):
            engagement.add(signal)
    return engagement


def render(task: str, engagement: Engagement, commands: list[str] | None = None) -> str:
    lines = [f"# Detection opportunities — {task}", "", "## Summary", ""]
    if not engagement.signals:
        lines.append("- no network actions recorded")
        return "\n".join(lines)

    high = sum(1 for signal in engagement.signals if signal.noise == "high")
    lines.append(f"- {len(engagement.signals)} distinct action signatures")
    lines.append(f"- {high} are high-noise and need correlation, not a single alert")
    lines.append("- detections below are written for the *source* side, from the same graph the red team used")
    lines += ["", "## Signals", "", "| action | log source | why it stands out | noise |", "|---|---|---|---|"]
    for signal in engagement.signals:
        lines.append(signal.row())

    lines += ["", "## Detection detail", ""]
    for signal in engagement.signals:
        lines += [
            f"### `{signal.action}`",
            "",
            f"- **observable:** {signal.observable}",
            f"- **source:** {signal.source}",
            f"- **signal:** {signal.signal}",
            f"- **detection:** `{signal.detection}`",
            f"- **noise:** {signal.noise}",
            "",
        ]

    cadence = cadence_note(commands or [])
    if cadence:
        lines += ["## Cross-cutting", "", cadence, ""]
    return "\n".join(lines)


def write(task: str, engagement: Engagement, commands: list[str] | None = None) -> str:
    rel = f"detections/{vault.slug(task)}.md"
    meta = {
        "type": "detections",
        "title": f"Detection opportunities — {task}",
        "created": vault.now_iso(),
        "task": vault.slug(task),
        "tags": ["detections", "blue-team"],
    }
    note = vault.write(rel, meta, render(task, engagement, commands))
    return note.rel


def from_task(task: str) -> Engagement:
    """Rebuild telemetry from the exploration graph (for offline reporting)."""
    from . import graph

    engagement = Engagement()
    for node in graph.nodes(task, "intent"):
        action = str(node.meta.get("action", "") or "")
        for signal in classify(action):
            engagement.add(signal)
    return engagement


def _main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: attack_telemetry.py TASK")
        return 1
    engagement = from_task(argv[0])
    if not engagement.signals:
        print("no network actions recorded for that task")
        return 1
    print(f"wrote {write(argv[0], engagement)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
