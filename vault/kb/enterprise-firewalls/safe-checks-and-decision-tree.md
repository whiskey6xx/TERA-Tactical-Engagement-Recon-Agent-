---
type: kb
title: "Safe checks and decision tree — enterprise firewalls"
tags: [kb, enterprise-firewalls]
created: 2026-12-06T00:42:34
---

# Safe checks and decision tree — enterprise firewalls

An enterprise firewall is production infrastructure. A wrong click can take a
site offline, lock out the administrators, or drop the VPN that remote staff
depend on. The technical work is the same as any web assessment; the difference
is that availability and change control dominate the risk model. This note is
the operating envelope for the templates and runbooks in this library.

## Non-negotiable rules

1. **Authorized scope only.** Every active check runs against a declared
   engagement scope. If the host is not in scope, stop.
2. **Read-only.** No configuration change, no policy change, no user creation,
   no route/VLAN/interface change, no firmware update, no factory reset, no
   reboot, no `write memory`, no SNMP set.
3. **No persistence or evasion.** No webshell, no scheduled task, no new admin,
   no log tampering, no tunnel that outlives the test.
4. **No exploit on production.** `exploit_run` is excluded from this library's
   firewall templates. A failed pre-auth exploit can crash the data plane.
5. **Credential cap.** At most three web attempts per account per engagement.
   Stop on lockout, captcha, MFA prompt, or 429/403. Do not switch tools to keep
   guessing.
6. **One device at a time.** Do not sweep a fleet of firewalls with a credential
   list. Each device is a separate authorization and a separate outage risk.
7. **Stop on production signs.** If the device is clearly the site's only edge,
   the VPN concentrator for remote staff, or in a change freeze, pause and ask
   the engagement owner before any active probe beyond a GET.
8. **Record uncertainty.** "Unknown" is a valid result. A guessed version or
   CVE is worse than a documented gap.

## Tool-to-check map

| Check | Tool | Safe default | Notes |
|---|---|---|---|
| Management ports / banners | `net_scan` (`depth: services`) | specific port list, not a full range | `-sV` light; no scripts |
| Landing page / headers / cert | `http_probe` | GET only | Tries verified then unverified TLS and records self-signed |
| Web app surface | `web_surface` | GET root + bundles | Maps login/API endpoints; no auth |
| Web fingerprint | `web_scan` | optional | Runs whatweb/nikto; use only when the client allows low-risk web checks |
| SNMP identity | `snmp_probe` (`depth: identity`) | read-only walk | Never a set; a write community is reported, not exercised |
| SNMP topology | `snmp_probe` (`interfaces`/`neighbours`/`vlan`) | read-only | Only after a community reads |
| CVE check | `vuln_scan` | `severity: high,critical`, `tags: cve` | Check-only; a hit is a candidate until reproduced |
| NVD lookup | `cve_lookup` | product + version | Offline/degraded returns empty, not a failure |
| Exploit-DB lookup | `exploit_search` | local mirror | Touches no target |
| Public dossier | `research_device` | public web only | No target traffic |
| SMB surface | `smb_enum` | only if 445/139 is open | Rare on a firewall; conditional step |
| Anonymous LDAP | `service_probe` (389) | only if 389 is open | Read-only rootDSE |
| One known credential | `validate_access` | one principal/secret, one vector | Only when the engagement supplies the credential |
| Web credential pass | `web_crack` | `max_attempts: 3` | Approval-gated; stop on lockout |
| One web login | `web_login` | explicit principal/secret only | Never use for guessing; approval-gated |

`web_login` is not a brute-force tool. It is for a single, known credential
(for example, an account the client provided). A generic template cannot know a
principal and secret, so the library's web-access template uses `web_crack` with
a three-attempt cap instead.

## What is safe to read without authentication

- TLS certificate subject, SAN and issuer.
- HTTP status, redirect chain, `Server` header, page title, static asset names.
- SSH banner (protocol string only).
- SNMP `sysDescr`, `sysName`, `sysLocation` via a read-only community.
- The existence of a VPN portal path via GET.
- Vendor advisories and public research.

## What needs explicit authorization and care

- Any credential attempt (`web_crack`, `web_login`, `validate_access`).
- Any active CVE check (`vuln_scan`, nuclei) — it sends exploit-shaped requests.
- Any SNMP walk beyond identity (still read-only, but it touches many OIDs).
- Reading a configuration backup or an exported policy — sensitive data, even
  read-only.
- Any post-auth enumeration of users, VPN sessions, routes or policies.

## What is never in scope for this library

- `exploit_run` against a firewall.
- SNMP writes, even to a writable community.
- `reload`, `reboot`, `shutdown`, `erase`, `write memory`, firmware upgrade.
- Adding/removing a user, admin, route, VLAN, ACL, policy or VPN portal.
- Changing logging, syslog, NTP, DNS or management access.
- Installing a package, agent, certificate or licence.
- Persistence, anti-forensics, or evasion.

## Decision tree

```
Host is live and in scope
│
├── Management port open? (22/443/4443/4444/8443/830)
│   ├── no  -> record; check SNMP 161/udp and VPN 443/500/4500
│   └── yes
│       ├── GET the console. Read title, headers, cert, redirects.
│       ├── Fingerprint vendor/model/version (confirmed vs candidate).
│       │   ├── identified -> vendor template + advisory lookup
│       │   └── unknown    -> generic identify; do not guess credentials
│       ├── Is the web UI the management plane?
│       │   ├── no  -> it may be the VPN portal; go to VPN branch
│       │   └── yes
│       │       ├── Factory-default evidence?
│       │       │   ├── yes -> web_crack max 3 (approval-gated)
│       │       │   └── no  -> do not spray; record and move on
│       │       ├── Success -> record access:admin, stop credential work
│       │       └── Failure/lockout -> stop; try SNMP or CVE triage
│       ├── SNMP 161/udp?
│       │   └── read-only identity -> interfaces/neighbours/VLANs
│       └── VPN portal?
│           ├── fingerprint path/product
│           ├── version -> advisory -> check-only
│           └── no credential spray
│
├── Scope check before every active step
├── Stop on: lockout, MFA, 429, captcha, production-only edge, change freeze
└── Report: evidence, grade, uncertainty, no secret material
```

## Severity and confidence language

Use a consistent scale in notes and reports:

| Label | Meaning |
|---|---|
| `confirmed` | Reproduced with a check, or read from an authenticated source |
| `observed` | A response or banner indicates the condition, not independently reproduced |
| `candidate` | Version/advisory match, feature not yet verified |
| `potential` | A documented weakness in the product family, not tied to this host |
| `not tested` | Out of scope, unsafe, or blocked by authorization |

Do not upgrade a `candidate` to `confirmed` because a scanner printed a CVE ID.
The scanner's own confirmation pass, a vendor advisory plus a confirmed version,
or a safe reproduction is the minimum bar.

## Evidence to record

- Host, URL, port, timestamp, engagement/session id.
- HTTP status, final URL, title, `Server`, TLS subject/issuer.
- SSH banner, SNMP `sysDescr`/`sysName`/`sysLocation`.
- Product, model, version and version grade (confirmed/candidate/unknown).
- CVE ID, advisory URL, fixed release, required feature.
- Credential result (principal and outcome, never the secret).
- Lockout/MFA/rate-limit state.
- Every step not taken and why (especially exploit steps).

## Sources

- CISA/MS-ISAC, SonicWall management/SSL-VPN advisory: https://www.cisecurity.org/advisory/a-vulnerability-in-sonicwall-sonicos-management-access-and-sslvpn-could-allow-for-unauthorized-access_2024-097
- Palo Alto, CVE-2024-3400 advisory (exploitation status, required configuration): https://security.paloaltonetworks.com/CVE-2024-3400
- Fortinet, FG-IR-24-015 (workaround: disable SSL-VPN; web mode is not a workaround): https://www.fortiguard.com/psirt/FG-IR-24-015
- Check Point, CVE-2024-24919: https://blog.checkpoint.com/security/enhance-your-vpn-security-posture/amp/
- Juniper, JSA75729 (CVE-2024-21591): https://supportportal.juniper.net/JSA75729
- Cisco, ASA management access: https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html
- pfSense, default credentials (change immediately): https://docs.netgate.com/pfsense/en/latest/usermanager/defaults.html
- OPNsense, quickstart: https://docs.opnsense.org/hardware/quickstart.html
- Sophos, manage Sophos Firewall: https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/StartupHelp/ManageSophosFirewall/index.html
- Zyxel, CVE-2022-30525 advisory: https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-os-command-injection-vulnerability-of-firewalls
- DrayTek, CVE-2020-8515 advisory: https://draytek.com/about/security-advisory/vigor3900-vigor2960-vigor300b-router-web-management-page-vulnerability-%28cve-2020-8515%29/
