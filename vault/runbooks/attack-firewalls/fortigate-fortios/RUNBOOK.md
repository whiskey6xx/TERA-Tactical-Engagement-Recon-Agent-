---
name: attack-firewalls-fortigate-fortios
phase: attack
description: Assess a FortiGate FortiOS firewall from management-plane fingerprint to verified admin access, with SSL-VPN treated as the primary exposure
requires: []
tools: [net_scan, http_probe, web_surface, snmp_probe, web_crack, vuln_scan, cve_lookup, exploit_search, research_device]
noise: medium
blast_radius: high
---

# Attack — FortiGate FortiOS

FortiGate is one of the most common edge firewalls in mid-size enterprises. The
management GUI is HTTPS (443, sometimes 8443), SSH is 22, and SSL-VPN web mode
is normally 443 or 10443. A factory-reset FortiGate has an `admin` account with
no password, and FortiOS prompts for a new password at first login; a
production device almost never still has the blank password.

The assessment priority is the SSL-VPN surface, not a password spray. FortiOS
SSL-VPN has a long record of pre-auth memory-corruption and credential-disclosure
bugs, and the feature is internet-facing by design.

## Generic enterprise firewall decision tree

```
Host live and in scope
├── management port open? (443/8443/22/10443)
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

## What identifies FortiOS

| Signal | Meaning |
|---|---|
| `FortiGate` in the login page title/body | product family |
| `/remote/login` responds | SSL-VPN web portal |
| `/remote/logincheck` responds | SSL-VPN login handler |
| 10443/tcp responds with a FortiGate portal | SSL-VPN on the alternate port |
| Fortinet certificate in the TLS chain | vendor hint, not proof of model |
| `sysDescr` contains FortiGate/FortiOS | SNMP identity |
| SSH banner / `get system status` (authenticated) | version confirmation |

FortiOS, FortiProxy and FortiWeb share branding. Confirm the product before
mapping a CVE. The model and firmware are reliable from `get system status`
(authenticated) or Dashboard > Status; a login-page string is a candidate.

## Access path

1. `http_probe` the management URL and record title, headers, certificate and
   redirect chain.
2. `web_surface` the console root. FortiOS is a server-rendered UI, but the
   endpoint map still helps distinguish admin, SSL-VPN and captive portal.
3. Check the SSL-VPN portal paths (`/remote/login`, `/remote/logincheck`, and
   port 10443) with GET only. This is a fingerprint, not a login.
4. If the device looks factory-default and the client allows a credential pass,
   run `web_crack` with `max_attempts: 3`. The tool orders known credentials,
   serial-like tokens, Fortinet defaults and appliance defaults.
5. On success, stop credential work. On failure, stop. On lockout, stop and
   report the lock. Do not spray a directory account against SSL-VPN.
6. A blank `admin` password is a documented factory-reset state. Do not report
   "FortiGate default admin" without evidence that the device is in that state.

## Verify and escalate

- **Version**: `get system status` or Dashboard > Status. Capture the exact
  build (for example `7.0.13`), not just "7.0".
- **SSL-VPN CVE families**:
  - CVE-2018-13379 — SSL-VPN web portal path traversal / credential disclosure.
  - CVE-2022-42475 — SSL-VPN heap overflow, pre-auth RCE (FG-IR-22-398).
  - CVE-2023-27997 — SSL-VPN heap overflow, pre-auth RCE (FG-IR-23-097).
  - CVE-2024-21762 — `sslvpnd` out-of-bounds write, pre-auth RCE
    (FG-IR-24-015). Fixed in 7.4.3, 7.2.7, 7.0.14, 6.4.15, 6.2.16, 6.0.18
    and later per the advisory. Disabling SSL-VPN is the workaround; disabling
    web mode is not.
  - CVE-2024-55591 — Node.js websocket / CSF authentication bypass to
    super-admin (FG-IR-24-535).
- **Feature check**: FortiOS SSL-VPN CVEs require SSL-VPN to be enabled. A
  version match with SSL-VPN disabled is not the same finding.
- **Check-only**: `vuln_scan` with `severity: high,critical` and `tags: cve`.
  Do not run `exploit_run` on a production FortiGate.
- **SNMP**: read-only `sysDescr`/interfaces/neighbours. Never write an OID.

## Stop conditions

- Lockout, MFA prompt, 429/403 on the admin UI or SSL-VPN portal.
- Active remote workers on the SSL-VPN portal.
- The firewall is the only edge, or a change freeze is active.
- A CVE candidate is found: report it and stop; do not exploit to confirm.

## Workflows

- `workflows/identify.md` — ports, portal paths, SNMP, version grade
- `workflows/access.md` — factory-default check and capped credential pass
- `workflows/verify.md` — SSL-VPN advisory match and read-only escalation

## Sources

- Fortinet, default administrator password: https://docs.fortinet.com/document/fortigate/7.6.8/administration-guide/099980/default-administrator-password
- Fortinet, firmware version: https://docs.fortinet.com/document/fortigate/7.0.0/firmware-upgrade-guide
- Fortinet, serial via CLI/GUI: https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-get-the-serial-number-via-CLI-and-GUI/ta-p/360003
- Fortinet, SSL-VPN web mode (10443): https://docs.fortinet.com/document/fortigate/7.4.14/administration-guide/579694
- Fortinet, FG-IR-24-015: https://www.fortiguard.com/psirt/FG-IR-24-015
- Fortinet, FG-IR-24-535: https://www.fortiguard.com/psirt/FG-IR-24-535
- Fortinet, FG-IR-22-398: https://www.fortiguard.com/psirt/FG-IR-22-398
- Fortinet, FG-IR-23-097: https://www.fortiguard.com/psirt/FG-IR-23-097
- Fortinet, CVE-2018-13379 background: https://www.fortinet.com/blog/psirt-blogs/fortios-ssl-vulnerability
