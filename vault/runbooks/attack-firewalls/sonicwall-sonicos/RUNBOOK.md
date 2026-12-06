---
name: attack-firewalls-sonicwall-sonicos
phase: attack
description: Assess a SonicWall SonicOS firewall from management-plane fingerprint to verified admin access, without an outage
requires: []
tools: [net_scan, http_probe, web_surface, snmp_probe, web_crack, vuln_scan, cve_lookup, exploit_search, research_device]
noise: medium
blast_radius: high
---

# Attack — SonicWall SonicOS

SonicWall firewalls sit at the edge of small, mid-size and distributed
enterprises. The management plane is HTTPS (443 by default, configurable), SSH
(22) and, on many deployments, an SSL-VPN listener on 4433/tcp for NetExtender
and Mobile Connect. The SSL-VPN listener is a different service from the admin
UI; do not treat a 4433 portal as the management console.

The rule for this runbook: identify first, spend at most three credential
attempts, and stop at the first lockout. The device is production infrastructure
and the admin account is often shared with the customer's IT team.

## Generic enterprise firewall decision tree

```
Host live and in scope
├── management port open? (443/8443/22/4433)
│   ├── no  -> SNMP 161/udp, VPN 443/500/4500, record
│   └── yes
│       ├── GET the console; read title, headers, cert, redirects
│       ├── vendor/model/version -> confirmed or candidate
│       ├── is this the management UI or the SSL-VPN portal?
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

## What identifies SonicOS

| Signal | Meaning |
|---|---|
| `SonicWall` / `SonicOS` in title, certificate or login page | product family |
| `/sonicui/7/login/` responds | SonicOS 7.x web UI |
| `/auth.html`, `/cgi-bin/welcome` respond | older SonicOS UI / CGI surface |
| 4433/tcp responds with a NetExtender/Mobile Connect page | SSL-VPN listener |
| `sysDescr` contains SonicWall / SonicOS | SNMP identity confirmed |
| SSH banner | management SSH; do not attempt credentials yet |

Version and serial are reliably visible only after login on SonicOS 7 (sidebar)
or under System > Status. Before login, treat a version string in a page or
certificate as a candidate. The physical serial is on the bottom/back label.

## Access path

1. `http_probe` the management URL. Capture title, headers, redirect chain and
   the certificate. A self-signed certificate is normal; record it.
2. `web_surface` the console to see whether it is a modern SonicOS 7 SPA or an
   older CGI UI. This also surfaces login endpoints for a manual
   `web_login` if the engagement supplies a credential.
3. If the device looks factory-default (setup wizard, default hostname,
   default certificate, unconfigured interfaces), run `web_crack` with
   `max_attempts: 3`. It orders known credentials, serial-like tokens from the
   device's own pages, SonicWall vendor defaults, then appliance defaults.
4. A successful crack returns `credential:web` / `access:admin` and records a
   verified credential. Stop credential work at that point.
5. A failure returns explicit stop guidance. Do not run a second tool, a
   wordlist, or a raw request to keep guessing. A lockout on the admin UI is a
   denial of service against the customer.

SonicWall's documented factory-reset default is `admin` / `password`. That is a
factory state, not a universal password. The serial-as-password pattern is a
consumer/ISP-router behaviour, not a documented SonicOS enterprise default.

## Verify and escalate

Once admin access is verified, the work is read-only:

- **Version and model**: Dashboard/System, or the SonicOS 7 sidebar. Record the
  firmware build exactly (for example `7.0.1-5035`), not just "7.0".
- **CVE triage**: CVE-2024-40766 affects SonicOS management access and SSL-VPN
  on Gen7 ≤ 7.0.1-5035 and Gen5 ≤ 5.9.2.14-12o per CISA. Check the SonicWall
  PSIRT advisory for the exact build and fixed release. This is a candidate
  until the version is confirmed and the advisory matches.
- **Do not confuse product lines**: CVE-2021-20038 is SonicWall SMA100 SSL-VPN,
  not SonicOS. A SonicWall logo does not make every SonicWall CVE applicable.
- **SSL-VPN exposure**: note whether 4433/tcp is reachable from the assessment
  network and whether the portal is the same interface as management. A
  management UI reachable from the VPN/user network is a segmentation finding.
- **SNMP**: a read-only community can confirm `sysDescr`, `sysName`,
  `sysLocation`, interfaces and neighbours. Never write an OID.
- **CVE check**: `vuln_scan` with `severity: high,critical` and `tags: cve` is
  check-only. Do not run `exploit_run` on a production SonicWall.
- **Research**: `research_device` and `cve_lookup` are public/offline lookups;
  use them to build the advisory list, not to prove exploitability.

## Stop conditions

- Lockout, captcha, MFA prompt or repeated 401/403 on the admin UI.
- The device is the only edge for the site, or a change freeze is active.
- The SSL-VPN portal is serving active remote staff; do not test auth there
  with guessed credentials.
- A CVE check returns a candidate: report it and stop. Do not attempt an
  exploit to "confirm" it.

## Workflows

- `workflows/identify.md` — ports, certificate, UI paths, SNMP
- `workflows/access.md` — capped credential pass and lockout handling
- `workflows/verify.md` — version, advisory match, read-only escalation

## Sources

- SonicWall reset/recover admin password: https://www.sonicwall.com/support/knowledge-base/how-do-i-recover-or-reset-the-administrator-password-for-a-sonicwall-firewall-appliance/kA1VN0000000KI90AM
- SonicWall firmware version: https://www.sonicwall.com/support/knowledge-base/how-to-check-the-current-sonicwall-firewall-firmware-version/kA1VN0000000GHj0AM
- SonicWall SSL-VPN / NetExtender port: https://www.sonicwall.com/support/knowledge-base/how-do-i-configure-the-ssl-vpn-feature-for-use-with-netextender-or-mobile-connect/kA1VN0000000DYM0A2
- SonicWall PSIRT, CVE-2024-40766: https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0015
- CISA/MS-ISAC advisory: https://www.cisecurity.org/advisory/a-vulnerability-in-sonicwall-sonicos-management-access-and-sslvpn-could-allow-for-unauthorized-access_2024-097
