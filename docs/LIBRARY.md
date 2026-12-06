# The attack library

TERA 0.2 ships a generic template library plus a reasoning KB and scenario
runbooks. The campaign selects a template by facts, never by memorised commands.
Everything here is authorized-test material: read-only first, one credential
attempt at a time, and an explicit **never** in every class note.

## Counts (this build)

- **98 templates** in `vault/templates/` (37 shipped + 61 class templates)
- **41 curated KB notes** in `vault/kb/`
- **54 runbooks** in `vault/runbooks/`
- **9 internal skills** in `vault/skills/`

Validate everything:

```bash
./venv/bin/python scripts/qa_library.py
```

It checks YAML parsing, unique ids, tool names, tool argument names, KB
front-matter, and runbook discovery.

## Where each class lives

| path | covers |
|---|---|
| `templates/enterprise-firewalls/` | SonicWall, FortiGate, PAN-OS, ASA/FTD, Check Point, SRX, pfSense/OPNsense, Sophos/WatchGuard/Zyxel/DrayTek |
| `templates/enterprise-switching/` | Cisco IOS/NX-OS, Aruba, Juniper, UniFi, MikroTik, Extreme, Dell, WLCs, SNMP/LLDP/VLAN/config exposure |
| `templates/consumer-routers/` | TP-Link, Netgear/Orbi, ASUS, Linksys, D-Link, mesh, ISP gateways, UPnP/TR-069, Wi-Fi/WPS surface |
| `templates/appliances/` | printers, cameras/NVR, NAS, VoIP, BMC (iDRAC/iLO/IPMI), ESXi/Proxmox, load balancers, VPN concentrators, UPS/PDU, backup/mail/proxy |
| `templates/enterprise-identity/` | AD/DC, SMB, LDAP, Kerberos, ADCS, Exchange, Linux SSH, databases, Docker/K8s/CI |
| `kb/enterprise-*`, `kb/consumer-*`, `kb/appliances/` | vendor interfaces, defaults and lockout, fingerprint signals, CVE families, safe checks |
| `kb/techniques/` | identification ladder, credential discovery, exploit follow-up, loop prevention, evidence |
| `runbooks/attack-*` | scenario decision trees, including nested `attack-firewalls/`, `attack-switching/`, `attack-identity/`, `attack-appliances/`, `campaign/` |

## The rules the library encodes

1. **Identify before you attack.** Vendor/model/firmware from headers, body, TLS
   certificate, SSH banner, SNMP `sysDescr`, UPnP/mDNS. Record observed vs
   confirmed.
2. **A default credential is a policy, not a guarantee.** Labelled/serial
   passwords first; three attempts maximum on lockout-prone UIs; verify success
   with a protected page, not a status code.
3. **Exploits come last.** CVE → affected version → exploit availability →
   `check=true` → one fire → verify access → record. Never fire an RCE blind.
4. **Every class has a "never".** No printer firmware, no camera stream pull as
   proof, no BMC power action, no NAS delete, no switch config write, no
   persistence/evasion.
5. **One action at a time.** The campaign's attempt ledger fingerprints a
   target+tool+args; a failed attempt is not re-opened by a new banner.

## Adding a class

1. Write the template under the class folder. Required: `id`, `name`, `stage`,
   `applies_to`, `requires`, `signature`, `steps`, `success`, `noise`, `blast`.
2. Use only `tools.CATALOG` tools. If no tool exists, use a short read-only
   `run:` step (GET/HEAD/SNMP walk), never a write.
3. Add a KB note with sources and a "never" section.
4. Add a runbook if the class needs a decision tree.
5. Run `scripts/qa_library.py`; a template that cannot render is a bug.
