"""The perceptor: turn tool output into facts, in code.

The PEP split (planner / executor / perceptor, arXiv:2512.11143) exists because
an LLM reading raw scanner output is unreliable: it skips fields, invents
versions, and forgets what it saw. Everything below is a parser, so a fact is
either present in the output or it is not.

Facts are short predicate strings:

    host:live           port:80            service:http
    web:ui              tls:selfsigned     app:version=15.2
    device:model=CR1000B                   device:serial=XZ12...
    smb:signing_off     share:nfs          snmp:community=public
    credential:web      access:root        privesc:path

They feed the action catalogue's preconditions, the milestone score, and the
report.
"""

from __future__ import annotations

import re

# port -> service name, for the ports our scanners actually report
_PORT_SERVICE = {
    22: "ssh", 23: "telnet", 53: "dns", 80: "http", 88: "kerberos",
    135: "rpc", 139: "smb", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 548: "afp", 631: "ipp", 636: "ldaps", 902: "vmware",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 2375: "docker", 2376: "docker-tls", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 5985: "winrm",
    5986: "winrm-tls", 6379: "redis", 7547: "tr069", 8080: "http-alt",
    8443: "https-alt", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb", 21: "ftp", 25: "smtp", 515: "lpd", 9100: "jetdirect",
    8000: "http-alt", 8888: "http-alt", 9000: "http-alt", 1900: "upnp",
    5353: "mdns", 62078: "iphone-sync", 8081: "http-alt", 3000: "http-alt",
}

_OPEN_PORT = re.compile(
    r"\b(\d{1,5})/(?:tcp|udp)\b"          # nmap: 22/tcp open ssh
    r"|\bport[=: ]+(\d{1,5})\b"            # port=22
    r"|\bports?=(\d{1,5})(?:/([a-z0-9-]+))?"  # TERA net_scan: ports=22/ssh
    , re.I)
_PORT_LIST = re.compile(r"\bports?=([0-9a-z/.,_-]+)", re.I)
_VERSION = re.compile(r"(?:version[=: ]+|v)(\d+(?:\.\d+){1,3})", re.I)
_MODEL = re.compile(r"(?:model(?:name)?|modelNumber)[=: ]+([A-Za-z0-9_.\-]{2,40})", re.I)
_SERIAL = re.compile(r"(?:serial(?:Number)?)[=: ]+([A-Za-z0-9]{8,20})", re.I)
_VENDOR = re.compile(r"manufacturer[=: ]+([A-Za-z0-9_.&\- ]{2,40})", re.I)
_FIRMWARE = re.compile(r"(?:firmware|softwareVersion)[=: ]+([A-Za-z0-9_.\-]{2,24})", re.I)
_COMMUNITY = re.compile(r"community '?([A-Za-z0-9_.\-]+)'? READABLE", re.I)
_NFS_EXPORT = re.compile(r"^-\s+/\S+.*(?:no_root_squash|rw)", re.M)
_WEB_UI = re.compile(r"(?:^|\n)(?:status=(?:200|30[0-9])|title=\S+)", re.M)


_VENDORS = (
    ("sonicwall", "SonicWall"), ("sonicos", "SonicWall"),
    ("fortinet", "Fortinet"), ("fortigate", "Fortinet"),
    ("palo alto", "Palo Alto"), ("pan-os", "Palo Alto"),
    ("check point", "Check Point"), ("sophos", "Sophos"),
    ("watchguard", "WatchGuard"), ("zyxel", "Zyxel"),
    ("draytek", "DrayTek"), ("juniper", "Juniper"), ("cisco", "Cisco"),
    ("aruba", "Aruba"), ("extreme networks", "Extreme"), ("brocade", "Brocade"),
    ("ruckus", "Ruckus"), ("mikrotik", "MikroTik"), ("routeros", "MikroTik"),
    ("ubiquiti", "Ubiquiti"), ("unifi", "Ubiquiti"), ("pfsense", "pfSense"),
    ("opnsense", "OPNsense"),
    # consumer / ISP
    ("tp-link", "TP-Link"), ("tplink", "TP-Link"), ("mercusys", "Mercusys"),
    ("netgear", "Netgear"), ("orbi", "Netgear"), ("nighthawk", "Netgear"),
    ("asus", "Asus"), ("asuswrt", "Asus"), ("linksys", "Linksys"),
    ("d-link", "D-Link"), ("dlink", "D-Link"), ("belkin", "Belkin"),
    ("xiaomi", "Xiaomi"), ("redmi", "Xiaomi"), ("huawei", "Huawei"),
    ("zte", "ZTE"), ("tenda", "Tenda"), ("eero", "eero"),
    ("google nest", "Google"), ("nest wifi", "Google"), ("starlink", "Starlink"),
    ("arris", "Arris"), ("technicolor", "Technicolor"), ("sagemcom", "Sagemcom"),
    ("actiontec", "Actiontec"), ("calix", "Calix"), ("nokia", "Nokia"),
    # appliances
    ("synology", "Synology"), ("qnap", "QNAP"), ("truenas", "TrueNAS"),
    ("western digital", "Western Digital"), ("hikvision", "Hikvision"),
    ("dahua", "Dahua"), ("reolink", "Reolink"), ("axis communications", "Axis"),
    ("apc", "APC"), ("eaton", "Eaton"), ("vmware", "VMware"),
    ("proxmox", "Proxmox"), ("f5 networks", "F5"), ("big-ip", "F5"),
    ("citrix", "Citrix"), ("netscaler", "Citrix"), ("avaya", "Avaya"),
    ("mitel", "Mitel"), ("asterisk", "Asterisk"), ("freepbx", "FreePBX"),
    ("veeam", "Veeam"), ("barracuda", "Barracuda"),
)


def _vendor(text: str) -> str:
    # A probe's own target path (e.g. /+CSCOE+/logon.html) is not evidence that
    # the device is Cisco. Ignore URL-bearing lines when fingerprinting.
    clean = "\n".join(line for line in str(text or "").splitlines()
                       if "http://" not in line and "https://" not in line)
    low = clean.lower()
    for needle, name in _VENDORS:
        if needle in low:
            return name
    return ""


_FAMILY = {
    "SonicWall": "firewall", "Fortinet": "firewall", "Palo Alto": "firewall",
    "Check Point": "firewall", "Sophos": "firewall", "pfSense": "firewall",
    "OPNsense": "firewall", "WatchGuard": "firewall", "Zyxel": "firewall",
    "DrayTek": "firewall", "Juniper": "network", "Cisco": "network",
    "Aruba": "network", "Extreme": "network", "Dell": "network",
    "Netgear": "network", "TP-Link": "network", "Ubiquiti": "network",
    "MikroTik": "network", "Brocade": "network", "Ruckus": "network",
    "VMware": "hypervisor", "Proxmox": "hypervisor", "APC": "ups",
    "Eaton": "ups", "F5": "load-balancer", "Citrix": "load-balancer",
    "Asterisk": "voip", "FreePBX": "voip", "Avaya": "voip", "Mitel": "voip",
    "TP-Link": "network", "Mercusys": "network", "Netgear": "network",
    "Asus": "network", "Linksys": "network", "D-Link": "network",
    "Belkin": "network", "Xiaomi": "network", "Huawei": "network",
    "ZTE": "network", "Tenda": "network", "eero": "network",
    "Google": "network", "Starlink": "network", "Arris": "network",
    "Technicolor": "network", "Sagemcom": "network", "Actiontec": "network",
    "Calix": "network", "Nokia": "network", "Synology": "nas",
    "QNAP": "nas", "TrueNAS": "nas", "Western Digital": "nas",
    "Hikvision": "camera", "Dahua": "camera", "Reolink": "camera",
    "Axis": "camera", "Veeam": "server", "Barracuda": "server",
}


def family_of(vendor: str) -> str:
    return _FAMILY.get(vendor, "")


def vendor_of(text: str) -> str:
    """Public fingerprint helper for tools that can read headers/certificates."""
    return _vendor(text)


def extract(tool: str, output: str) -> set[str]:
    """Facts proven by one tool's output. No model involved."""
    text = str(output or "")
    low = text.lower()
    facts: set[str] = set()
    if not text.strip() or text.strip().upper().startswith(("BLOCKED", "ERROR")):
        return facts
    # Do not fingerprint from arbitrary URLs in a probe's own output: a Cisco
    # path like /+CSCOE+/logon.html would otherwise label a SonicWall as Cisco.
    # http_probe emits an explicit `vendor=` line computed from body+headers.
    if tool in ("net_scan", "run_command", "web_scan", "upnp_probe",
                "mdns_discover", "snmp_probe", "smb_enum", "service_probe"):
        vendor = _vendor(text)
        if vendor:
            facts.add(f"device:vendor={vendor}")
            facts.add("device:vendor")
            family = family_of(vendor)
            if family:
                facts.add(f"device:family={family}")

    if tool in ("net_scan", "run_command", "local_context"):
        for match in _OPEN_PORT.finditer(text):
            port = int(match.group(1) or match.group(2) or match.group(3) or 0)
            named = (match.group(4) or "").lower() if match.lastindex and match.lastindex >= 4 else ""
            if 0 < port < 65536:
                facts.add(f"port:{port}")
                service = named or _PORT_SERVICE.get(port, "")
                if service:
                    facts.add(f"service:{service}")
        # TERA's own summary: "ports=22/ssh,80/http,445/smb"
        for match in _PORT_LIST.finditer(text):
            for entry in match.group(1).split(","):
                entry = entry.strip()
                if not entry or "/" not in entry:
                    continue
                number, _sep, name = entry.partition("/")
                try:
                    port = int(number)
                except ValueError:
                    continue
                if 0 < port < 65536:
                    facts.add(f"port:{port}")
                    if name and name not in ("unknown", "open"):
                        facts.add(f"service:{name.lower()}")
        if tool == "net_scan" and re.search(r"^\s*-\s+\S+", text, re.M):
            facts.add("host:live")
        elif "host" in low or facts:
            facts.add("host:live")
        version = _VERSION.search(text)
        if version:
            facts.add("app:version")
            facts.add(f"app:version={version.group(1)}")
        if "smb-signing:false" in low.replace(" ", "") or "signing: false" in low:
            facts.add("smb:signing_off")

    elif tool in ("http_probe", "browse", "web_surface"):
        if _WEB_UI.search(text) or "status=200" in low or "status=30" in low:
            facts.add("web:ui")
        if "self-signed" in low or "tls_verified=false" in low:
            facts.add("tls:selfsigned")
        title = re.search(r"title=(.+)", text)
        if title and title.group(1).strip() not in ("-", ""):
            value = title.group(1).strip()[:80]
            facts.add("web:title")
            if value.lower() not in ("authentication", "login", "log in", "welcome"):
                facts.add(f"web:title={value}")
        vendor = _vendor(text)
        if vendor:
            facts.add(f"device:vendor={vendor}")
            facts.add("device:vendor")
            family = family_of(vendor)
            if family:
                facts.add(f"device:family={family}")
        if "sonicwall" in low or "sonicos" in low:
            facts.add("device:family=firewall")
        if any(word in low for word in ("tr-069", "tr069", "cwmp", "7547")):
            facts.add("tr069:exposed")
        if "wps" in low:
            facts.add("wifi:wps")
        if "ssid" in low and ("pre-shared" in low or "password" in low):
            facts.add("wifi:config_leak")
        if vendor in ("eero", "Netgear", "TP-Link", "Google", "Ubiquiti") \
                and any(word in low for word in ("mesh", "satellite", "node")):
            facts.add("mesh:controller")
        if vendor in ("Verizon", "Comcast", "AT&T", "Spectrum", "Frontier"):
            facts.add("isp:gateway")
        version = _VERSION.search(text)
        if version:
            facts.add("app:version")

    elif tool == "web_scan":
        facts.add("web:ui")
        vendor = _vendor(text)
        if vendor:
            facts.add(f"device:vendor={vendor}")
            facts.add("device:vendor")
        version = _VERSION.search(text)
        if version:
            facts.add("app:version")
            facts.add(f"app:version={version.group(1)}")
        if "self-signed" in low:
            facts.add("tls:selfsigned")
        # LuCI-family firmware says so in a header. Its login is JSON, not a
        # form, so the browser path has to fall back to a cookie login.
        if "x-luci-login-required" in low or "luci" in low:
            facts.add("web:luci")
        if "login" in low:
            facts.add("web:login")

    elif tool == "content_discovery":
        if "soft-404" in low:
            facts.add("web:soft404")
        elif re.search(r"^\s*-\s+\d{3}\s+http", text, re.M):
            facts.add("path:hidden")

    elif tool == "upnp_probe":
        if "upnp is enabled" in low:
            facts.add("upnp:exposed")
            facts.add("service:upnp")
            facts.add("port:1900")
        if "addportmapping is offered unauthenticated" in low:
            facts.add("upnp:unauth_mapping")
        model = _MODEL.search(text)
        if model:
            facts.add(f"device:model={model.group(1)}")
            facts.add("device:model")
        serial = _SERIAL.search(text)
        if serial:
            facts.add(f"device:serial={serial.group(1)}")
            facts.add("device:serial")
        # the vendor is what makes a web search useful: "Verizon CR1000B" finds
        # the device, "CR1000B" alone finds nothing
        vendor = _VENDOR.search(text)
        if vendor:
            # the fields are separated by " - ": "manufacturer: Verizon - modelName:"
            name = vendor.group(1).split(" - ")[0].strip(" -,")
            if name:
                facts.add(f"device:vendor={name}")
                facts.add("device:vendor")
        firmware = _FIRMWARE.search(text)
        if firmware:
            facts.add(f"device:firmware={firmware.group(1).strip()}")
            facts.add("device:firmware")

    elif tool == "mdns_discover":
        if "macos fingerprints present" in low:
            facts.add("device:macos")
        if re.search(r"^-\s+_", text, re.M):
            facts.add("service:advertised")
        for match in re.finditer(r"^-\s+(_[a-z]+\._tcp)", text, re.M):
            facts.add(f"service:{match.group(1)}")

    elif tool == "service_probe":
        for needle, fact in (
            ("nfs export", "share:nfs"),
            ("redis answered", "service:redis_unauth"),
            ("mongodb", "service:mongo_unauth"),
            ("docker api", "service:docker_unauth"),
            ("anonymous ldap", "service:ldap_anon"),
            ("elasticsearch answered", "service:es_unauth"),
            ("memcached stats", "service:memcached_unauth"),
        ):
            if needle in low:
                facts.add(fact)
                facts.add("service:exposed")
        if _NFS_EXPORT.search(text):
            facts.add("share:nfs_root_squash")

    elif tool == "smb_enum":
        if re.search(r"signing[:\s]+false", low):
            facts.add("smb:signing_off")
        if "share" in low:
            facts.add("share:smb")

    elif tool == "snmp_probe":
        community = _COMMUNITY.search(text)
        if community:
            facts.add("snmp:community")
            facts.add(f"snmp:community={community.group(1)}")
        model = _MODEL.search(text)
        if model:
            facts.add(f"device:model={model.group(1)}")
        if "vendor:" in low:
            facts.add("device:vendor")

    elif tool == "vuln_scan":
        if "cve-" in low or "vulnerab" in low:
            facts.add("cve:candidate")

    elif tool in ("web_login", "web_crack"):
        if ("valid credential" in low or " verified" in low or "login confirmed" in low
                or re.search(r"\bvalid[:\s]", low) or "authenticated" in low):
            facts.add("credential:web")
            facts.add("credential:any")
            facts.add("access:admin")
            facts.add("credential:verified")

    elif tool == "cred_test":
        if re.search(r"\b(valid|success|accepted)\b", low) and "invalid" not in low:
            facts.add("credential:ssh")
            facts.add("credential:any")
            facts.add("credential:verified")
            facts.add("access:user")

    elif tool == "validate_access":
        if re.search(r"\bvalid\b", low) or "authenticated" in low or "verified" in low:
            facts.add("credential:any")
            facts.add("credential:verified")
            if "root" in low or "admin" in low:
                facts.add("access:admin")
            else:
                facts.add("access:user")

    elif tool == "privesc_scan":
        if "already root" in low or "uid=0" in low or "nt authority\\system" in low:
            facts.add("access:root")
        if ("escalation lead" in low or "nopasswd" in low or "seimpersonate" in low
                or "passwordless sudo" in low or "suid" in low):
            facts.add("privesc:path")

    elif tool == "exploit_run":
        # Negative wording must be checked first: "no session", "inconclusive"
        # and "not vulnerable" all contain the substring "session"/"vulnerable".
        negative = any(marker in low for marker in (
            "inconclusive", "not vulnerable", "no session", "no shell",
            "no matching", "exploit failed", "check failed", "validation failed"))
        opened = bool(re.search(
            r"session \d+ opened|meterpreter session|command shell session|"
            r"shell session|session opened", low))
        if not negative and (opened or "vulnerable" in low):
            facts.add("exploit:executed")
            if opened:
                facts.add("access:user")
                facts.add("credential:verified")

    elif tool == "win_exec":
        if "pwn3d!" in low or "nt authority\\system" in low:
            facts.add("access:admin")
        if "seimpersonate" in low or "sebackupprivilege" in low:
            facts.add("privesc:path")
        if re.search(r"\b\$\s+\S", text):
            facts.add("exec:command")

    elif tool == "remote_exec":
        if "uid=0" in low or "root@" in low:
            facts.add("access:root")
        if re.search(r"\brc=0\b", low):
            facts.add("exec:command")

    elif tool == "sqlmap_scan":
        if "injectable" in low or "sqlmap identified" in low:
            facts.add("web:sqli")

    elif tool == "hash_crack":
        if "cracked" in low and "not cracked" not in low:
            facts.add("credential:cracked")
            facts.add("credential:any")

    elif tool == "ad_enum":
        for match in re.finditer(r"\bESC(\d{1,2})\b", text):
            facts.add(f"adcs:esc{match.group(1)}")
        if "certificate" in low and "template" in low:
            facts.add("adcs:template")

    elif tool == "web_surface":
        facts.add("web:ui")
        if "login" in low:
            facts.add("web:login")

    return facts


def record(ctx, tool: str, output: str, host: str = "") -> set[str]:
    """Extract and attach facts to the run. Returns only the new ones.

    `host` scopes the fact to one target as well as the session, so a mixed LAN
    cannot classify every later host by the first device's UPnP model.
    """
    try:
        found = extract(tool, output)
    except (re.error, ValueError):
        return set()
    known = getattr(ctx, "facts", None)
    if known is None:
        return found
    new = found - known
    known |= found
    if host:
        try:
            by_host = getattr(ctx, "facts_by_host", None)
            if by_host is None:
                by_host = {}
                ctx.facts_by_host = by_host
            bucket = by_host.setdefault(str(host), set())
            bucket |= found
        except Exception:  # noqa: BLE001
            pass
    return new


__all__ = ["extract", "record"]
