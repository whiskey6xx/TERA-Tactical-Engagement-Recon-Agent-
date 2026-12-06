---
name: attack-firewalls-palo-alto-panos
phase: attack
description: Assess a Palo Alto PAN-OS firewall and GlobalProtect portal from fingerprint to verified admin access, prioritising pre-auth exposure
requires: []
tools: [net_scan, http_probe, web_surface, snmp_probe, web_crack, vuln_scan, cve_lookup, exploit_search, research_device]
noise: medium
blast_radius: high
---

# Attack — Palo Alto PAN-OS / GlobalProtect

PAN-OS firewalls separate the management web interface (443/8443) from
GlobalProtect portals and gateways (often 443 on a dedicated interface). The
management plane and the VPN plane can be the same appliance or different
virtual systems; identify which listener you are on before touching a
credential.

The PAN-OS record includes a CVSS 10.0 GlobalProtect command-injection bug
(CVE-2024-3400), management-interface authentication bypasses
(CVE-2024-0012, CVE-2025-0108), and a long line of post-auth escalation
issues. The assessment priority is confirming the version and whether
GlobalProtect or the management interface is exposed.

## Generic enterprise firewall decision tree

```
Host live and in scope
├── management port open? (443/8443/22)
│   ├── no  -> SNMP 161/udp, VPN 443/500/4500, record
│   └── yes
│       ├── GET the console; read title, headers, cert, redirects
│       ├── vendor/model/version -> confirmed or candidate
│       ├── is this the management UI or the GlobalProtect portal?
│       │   ├── VPN portal -> identify product, check CVE, no credential spray
│       │   └── management UI
│       │       ├── factory-default evidence?
│       │       │   ├── yes -> web_crack max 3
│       │       │   └── no  -> do not spray; record and move on
│       │       ├── success -> access:admin, stop credential work
│       │       └── failure / lockout -> stop; SNMP or CVE triage
│       └── SNMP read-only -> interfaces, neighbours, VLANs
└── stop on lockout, MFA, 429, production-only edge, change freeze
```

## What identifies PAN-OS

| Signal | Meaning |
|---|---|
| `/global-protect/login.esp` responds | GlobalProtect portal or gateway |
| `/global-protect/portal/css/login.css` responds | GlobalProtect portal assets |
| `SESSID` cookie on the portal | PAN-OS GlobalProtect session handling |
| `Palo Alto Networks` certificate subject/issuer | vendor hint |
| `/php/login.php` or a management login page | PAN-OS management UI |
| `sysDescr` contains Palo Alto / PAN-OS | SNMP identity |
| `show system info` (authenticated) | model, serial, software version |

GlobalProtect can be enabled on a portal, a gateway, or both. CVE-2024-3400
requires a GlobalProtect portal or gateway configuration; a PAN-OS version
alone is not enough. Panorama is management-only; Prisma Access is a different
service.

## Access path

1. `http_probe` the management URL and the portal URL separately if they differ.
   Record title, headers, certificate and redirect chain.
2. `web_surface` the root to see whether it is the management UI or
   GlobalProtect; record login endpoints.
3. GET-only portal fingerprints: `/global-protect/login.esp`,
   `/global-protect/portal/css/login.css`, `/php/login.php`.
4. If the management UI looks factory-default and the client allows it, run
   `web_crack` with `max_attempts: 3`. PAN-OS documents `admin` / `admin` in
   standard mode and `admin` / `paloalto` in FIPS/CC; current releases force a
   change at first login.
5. On success, record `access:admin` and stop credential work. On failure or
   lockout, stop. Do not spray GlobalProtect with directory usernames.

## Verify and escalate

- **Version**: Dashboard > General Information or `show system info`. Capture
  the exact maintenance/hotfix level (for example `10.2.9-h1`).
- **GlobalProtect exposure**: confirm whether a portal/gateway is configured
  and reachable from the assessment network. CVE-2024-3400 is only applicable
  when GlobalProtect is configured. Fixed versions include 10.2.9-h1,
  11.0.4-h1 and 11.1.2-h3 per the PAN advisory.
- **Management interface**: CVE-2024-0012 and CVE-2025-0108 are
  management-web-interface authentication bypasses. CVE-2024-0012 is often
  discussed with CVE-2024-9474 privilege escalation; report the chain, not just
  one ID. CVE-2025-0108 invokes certain PHP scripts and is not direct RCE by
  itself.
- **Check-only**: `vuln_scan` with `severity: high,critical` and `tags: cve`.
  Do not run `exploit_run` on a production PAN-OS device.
- **SNMP**: read-only identity/interfaces/neighbours. Never write an OID.
- **Research**: `cve_lookup`, `exploit_search`, `research_device` for advisory
  context. Do not treat a scanner hit as confirmation.

## Stop conditions

- Lockout, MFA prompt, 429/403 on the management UI or GlobalProtect.
- Active remote users on GlobalProtect.
- The firewall is the only edge, or a change freeze is active.
- A CVE candidate is found: report it and stop; do not exploit to confirm.

## Workflows

- `workflows/identify.md` — management vs GlobalProtect, paths, SNMP
- `workflows/access.md` — factory-default check and capped credential pass
- `workflows/verify.md` — version, GlobalProtect applicability, advisory match

## Sources

- PAN-OS CLI quick start (default admin): https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/get-started-with-the-cli
- PAN-OS view settings (`show system info`): https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics
- Palo Alto, find the serial number: https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA1Ki000000wkIHKAY
- PAN-OS CVE-2024-3400: https://security.paloaltonetworks.com/CVE-2024-3400
- PAN-OS CVE-2024-0012: https://security.paloaltonetworks.com/CVE-2024-0012
- PAN-OS CVE-2025-0108: https://security.paloaltonetworks.com/CVE-2025-0108
- GlobalProtect portal login URL: https://docs.paloaltonetworks.com/globalprotect/user-guide/6-0/globalprotect-app-for-mac/download-and-install-the-globalprotect-app-for-mac
