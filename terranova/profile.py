"""Work out what we are up against.

One question, answered from facts: **what is this thing?** The answer decides
which attack templates apply, because a template declares the kinds it is for
and the planner will not run a printer plan against a Windows box.

The factors are the ones an expert uses, and the ones the decision-modelling
literature names: target service, target privilege, known vulnerability,
auxiliary intel such as credentials, and network filtering.

When the evidence is thin the answer is `unknown`, and no template claims it -
which is the correct signal that more reconnaissance is needed, not that we
should guess.
"""

from __future__ import annotations

from dataclasses import dataclass

# Everything a target can turn out to be.
KINDS = ("mobile-hotspot", "phone", "printer", "camera", "nas", "iot",
         "macos", "web-appliance", "network-device", "embedded", "windows",
         "linux", "server", "unknown")


@dataclass(frozen=True)
class Profile:
    kind: str
    evidence: tuple[str, ...] = ()

    def describe(self) -> str:
        return f"{self.kind} ({', '.join(self.evidence[:4]) or 'no evidence'})"


def _has(facts: set[str], *prefixes: str) -> bool:
    return any(fact.startswith(prefixes) for fact in facts)


def classify(facts: set[str]) -> Profile:
    """Decide what the target is, by weighing the evidence rather than the first
    branch that matches.

    The old order broke on a single stray fact: one `share:nfs` made a router
    classify as `server`, which then matched no template at all and the run
    idled to its iteration limit. Evidence is now counted per kind and the
    strongest wins, so three appliance signals outvote one odd service.
    """
    facts = set(facts or ())

    scores: dict[str, int] = {}
    evidence: dict[str, list[str]] = {}

    def credit(kind: str, weight: int, matched) -> None:
        scores[kind] = scores.get(kind, 0) + weight
        evidence.setdefault(kind, []).extend(list(matched))

    # --- device classes that are decided by what the box *is*, first -----
    # A phone tethering a hotspot is not a router with a web UI: the gateway
    # is the phone, there is no management surface to log into, and every
    # router template is wasted work. Known tethering ranges are the evidence.
    if "net:hotspot" in facts:
        credit("mobile-hotspot", 8, _pick(facts, "net:hotspot", "net:mobile"))
    phoneish = _pick(facts, "iphone", "ipad", "android", "pixel", "galaxy",
                     "oneplus", "xiaomi", "huawei")
    if phoneish:
        credit("phone", 5, phoneish)
    printerish = _pick(facts, "ipp", "printer", "631", "9100")
    if printerish:
        credit("printer", 4, printerish)
    cameraish = _pick(facts, "rtsp", "onvif", "554", "camera")
    if cameraish:
        credit("camera", 4, cameraish)
    nasish = _pick(facts, "synology", "qnap", "truenas", "freenas",
                   "western digital")
    if "share:nfs" in facts:
        nasish = nasish + ("share:nfs",)
    if nasish:
        credit("nas", 3, nasish)
    windows_smb = _has(facts, "service:smb", "smb:") or "service:winrm" in facts
    if windows_smb and _has(facts, "device:windows", "device:build", "service:rdp"):
        credit("windows", 2, _pick(facts, "windows", "rdp"))
    elif windows_smb and "port:445" in facts:
        # 445 + SMB is the Windows file service surface; a stray share:nfs
        # must not turn it into a NAS
        credit("windows", 1, ("service:smb", "port:445"))
    iotish = _pick(facts, "iot", "tuya", "smart", "hue", "sonoff")
    if iotish:
        credit("iot", 3, iotish)
    macish = _pick(facts, "macos", "afp", "bonjour", "airplay")
    if macish:
        credit("macos", 4, macish)

    # appliance identity is the strongest signal there is: the device said what
    # it is, and a router that runs a file service is still a router
    if _has(facts, "device:model", "device:serial", "upnp:"):
        credit("web-appliance", 3, _pick(facts, "model", "serial", "upnp"))
    if _has(facts, "web:ui", "web:title", "web:tech", "service:http", "service:https"):
        credit("web-appliance", 2, _pick(facts, "web", "http", "https"))
    if _has(facts, "service:ipp", "port:631", "port:9100"):
        credit("embedded", 2, _pick(facts, "ipp", "631", "9100"))
    if _has(facts, "device:macos", "service:afp"):
        credit("embedded", 2, _pick(facts, "macos", "afp"))
    if _has(facts, "service:smb", "service:rdp", "service:winrm", "smb:"):
        credit("windows", 3, _pick(facts, "smb", "rdp", "winrm"))
    if _has(facts, "snmp:", "device:vendor"):
        credit("network-device", 2, _pick(facts, "snmp", "vendor"))
    if _has(facts, "service:ssh"):
        credit("linux", 2, _pick(facts, "ssh"))
    family = next((fact.split("=", 1)[1] for fact in facts
                   if fact.startswith("device:family=")), "")
    if family in ("firewall", "network"):
        credit("network-device", 4, (f"device:family={family}",))
    elif family in ("hypervisor", "load-balancer"):
        credit("server", 3, (f"device:family={family}",))
    elif family in ("ups", "voip"):
        credit("embedded", 3, (f"device:family={family}",))
    serverish = _pick(facts, "nfs", "docker", "redis", "ldap", "mongo",
                      "elasticsearch", "memcached")
    if serverish:
        credit("server", 1, serverish)
    if _has(facts, "port:554", "service:rtsp", "service:onvif"):
        credit("embedded", 2, _pick(facts, "554", "rtsp", "onvif"))

    if not scores:
        kind = "unknown"
        return Profile(kind, _pick(facts, "port"))

    # ties go to the more specific class
    order = ("mobile-hotspot", "phone", "printer", "camera", "nas", "iot",
             "macos", "windows", "network-device", "web-appliance", "embedded",
             "server", "linux", "unknown")
    best = max(scores.items(), key=lambda item: (item[1], -order.index(item[0])))
    kind = best[0]
    return Profile(kind, tuple(dict.fromkeys(evidence.get(kind, ())))[:6])


def _pick(facts: set[str], *needles: str) -> tuple[str, ...]:
    """The facts that justified the classification, for the brief and report."""
    out = []
    for fact in sorted(facts):
        low = fact.lower()
        if any(needle in low for needle in needles):
            out.append(fact)
    return tuple(out[:6])


__all__ = ["KINDS", "Profile", "classify"]
