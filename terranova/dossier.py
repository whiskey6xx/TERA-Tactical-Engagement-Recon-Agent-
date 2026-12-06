"""The target dossier: exact context, computed, not remembered.

A small model cannot hold a network in its head, and it should not have to. The
campaign keeps the truth in the asset tree and the campaign state; this module
renders the one screen a strategist needs for one host:

    identity        what the box says it is, with confidence
    network         ports, services, versions
    web             schemes, titles, paths, TLS
    auth            login surfaces, credentials tried, lockout
    evidence        hypotheses already tested, with their outcome
    research        credentials / CVEs / exploits from the public web
    next            the single best next action and why

Everything is omitted when it is unknown. A 9B fills gaps with invention, so
the dossier says "not yet known" rather than leaving an empty field it can
hallucinate into.
"""

from __future__ import annotations

from . import config


def _facts(facts) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {}
    for fact in sorted(facts or ()):
        key, _sep, value = fact.partition("=")
        buckets.setdefault(key, []).append(value or key)
    return buckets


def render(host, state=None) -> str:
    """Render one host's dossier, capped to a cheap prompt block."""
    facts = set(getattr(host, "facts", set()) or set())
    buckets = _facts(facts)

    def values(*keys: str) -> list[str]:
        out: list[str] = []
        for key in keys:
            out.extend(value for value in buckets.get(key, []) if value)
        return out

    lines: list[str] = [f"HOST {getattr(host, 'address', '?')}"]
    kind = getattr(host, "kind", "unknown")
    lines.append(f"class: {kind}")

    identity = values("device:vendor", "device:model", "device:firmware",
                      "device:serial", "app:version", "web:title")
    lines.append("identity: " + (", ".join(dict.fromkeys(identity)) or "not yet known"))

    ports = []
    for fact in facts:
        if fact.startswith("port:"):
            number = fact.split(":", 1)[1]
            services = [service.split(":", 1)[1] for service in facts
                        if service.startswith("service:")
                        and service.split(":", 1)[1] not in ("exposed",)]
            ports.append(number)
    services = values("service:")
    network = "ports " + ", ".join(sorted(set(ports), key=lambda value: int(value))) \
        if ports else "no open ports proven"
    if services:
        network += " · " + ", ".join(dict.fromkeys(services))[:120]
    lines.append("network: " + network)

    web = values("web:ui", "web:login", "web:luci", "path:hidden", "tls:selfsigned",
                 "web:title")
    lines.append("web: " + (", ".join(dict.fromkeys(web)) or "none seen"))

    auth = []
    if any(fact.startswith(("credential:", "access:")) for fact in facts):
        auth = [fact.split(":", 1)[1] for fact in facts
                if fact.startswith(("credential:", "access:"))]
    if getattr(host, "access", ""):
        auth.append(f"current access {host.access}")
    lines.append("auth: " + (", ".join(dict.fromkeys(auth)) or "no credential proven"))

    hypotheses = []
    if state is not None:
        for hypothesis in getattr(state, "hypotheses", []):
            if hypothesis.host != getattr(host, "address", ""):
                continue
            if hypothesis.state in ("pending", "failed", "validated", "deferred"):
                hypotheses.append(f"{hypothesis.vector} [{hypothesis.state}]")
    if hypotheses:
        lines.append("tested: " + ", ".join(hypotheses[:8]))

    research = values("cve:")
    if research:
        lines.append("cves: " + ", ".join(dict.fromkeys(research))[:160])

    lines.append(f"attempts: {getattr(host, 'attempts', 0)} · "
                 f"access: {getattr(host, 'access', '') or 'none'}")
    return "\n".join(lines)[: config.Budget.brief_chars // 2]


def next_action(state, host) -> str:
    """The next pending hypothesis for this host, in one line."""
    if state is None:
        return ""
    for hypothesis in getattr(state, "hypotheses", []):
        if hypothesis.host == getattr(host, "address", "") \
                and hypothesis.state == "pending":
            return (f"{hypothesis.vector}: {hypothesis.action}"
                    f"{' — ' + hypothesis.evidence if hypothesis.evidence else ''}")
    return "no pending hypothesis; research or move to another host"


__all__ = ["next_action", "render"]
