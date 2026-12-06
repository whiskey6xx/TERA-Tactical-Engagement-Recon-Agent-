---
name: aruba-unifi
phase: attack
description: read ArubaOS-CX, ProCurve, Instant On and UniFi switching/controllers through SNMP and their web APIs
requires: [host:live]
tools: [snmp_probe, net_scan, http_probe, web_surface, browse, cred_test, web_crack, vuln_scan, run_command]
noise: low
blast_radius: high
---

# Attack — Aruba / HPE and Ubiquiti UniFi switching

Two estates that look similar from a scan and behave differently: ArubaOS-CX and
ProCurve switches are classic SNMP + HTTPS management planes with a REST API on
newer builds, while UniFi switches are adopted and managed by a controller, so
the device itself may expose almost nothing until you find the console. Both
default to a documented first-login state, and both punish guessing.

## What tells you which one you have

| signal | Aruba / HPE | UniFi |
|---|---|---|
| `sysDescr` | `ArubaOS-CX`, `ProCurve`, `HP J9...` | `Ubiquiti`, `UniFi`, `EdgeSwitch`, `USW` |
| web title | `ArubaOS-CX` / `Instant On` / `ProCurve` | `UniFi Network`, `UniFi OS` |
| port shape | 22, 23, 80, 443, 161/udp | 22, 80, 443, 8443, 8080, 161/udp |
| controller | Aruba Central (cloud) or Mobility Conductor | self-hosted/cloud UniFi Network on 8443, devices inform to 8080 |
| default login | Instant On 1830: `admin`, no password; Instant AP 8.5+: `admin`, password = serial | factory: `ubnt`/`ubnt`; adopted devices use controller credentials |

## ArubaOS-CX / ProCurve path

1. `snmp_probe(identity)` — `ArubaOS-CX 10.x` or `ProCurve` plus model. Note the
   version exactly; AOS-CX advisories are version-range specific.
2. `snmp_probe(interfaces)`, `(vlan)`, `(neighbours)` — the same read-only map as
   any switch.
3. `net_scan(depth="services", ports="22,23,80,443")` + `http_probe` — AOS-CX
   serves its REST API on 443 (`/rest/v10.09/...`). The API root answering
   without a session is itself worth recording.
4. `web_surface(url)` — AOS-CX UIs are JavaScript apps; endpoint discovery is
   how the login API is found. `browse(url)` if the form never appears in HTML.
5. Defaults: `admin` with no password on Instant On 1830; `admin` plus the AP
   serial on Instant AP 8.5.0.0+. One attempt each, then stop — Aruba AAA
   lockout and Central's management account make repeated failures expensive.
6. CVEs to check by version: AOS-CX read-only-to-admin escalation
   (CVE-2022-23684), LLDP packet handling (CVE-2022-23686), and the 2026 AOS-CX
   daemon RCE / API authorization bypass (CVE-2026-73749, CVE-2026-73777).
   Version match plus the HPE advisory, never an exploit against production.

## UniFi path

1. `net_scan(depth="services", ports="22,80,443,8443,8080")` — 8443 is the
   console GUI/API; 8080 is the inform channel devices use to reach a
   controller. A switch alone answers 22 and maybe 80; the console answers 8443.
2. `http_probe("https://<target>:8443/")` and `web_surface` — UniFi Network is a
   JavaScript app; the login endpoint and the API version come from the bundles.
3. `snmp_probe(identity)` — UniFi switches can have SNMP enabled, often with a
   community set by the installer. A readable community gives ports, VLANs and
   the MAC table even when the controller is elsewhere.
4. The controller is the prize: it holds every device's credentials and every
   site's configuration. Record it as a high-value finding the moment it is
   reachable from a user segment.
5. Defaults: factory `ubnt`/`ubnt`; adopted devices have controller-generated
   credentials, so a default attempt only makes sense on an unadopted device.
   `web_crack` capped at three, then stop.

## Decision tree

```
Is 8443 answering?
├── yes -> UniFi console: web_surface, title, API version
│          -> SNMP identity on the switch side
└── no
    ├── 161/udp answers -> Aruba/ProCurve/UniFi switch: SNMP map first
    ├── 443 title "ArubaOS-CX" -> REST API root, login endpoint
    └── 22 only -> SSH banner; vendor from banner, then defaults capped
```

## Rules

- Read-only SNMP. Never `set` an OID; a bad write reconfigures a switch.
- No firmware changes, no `write memory`, no AP/switch adoption, no VLAN edits.
- No UniFi controller "forget"/"adopt"/"restart" actions — they orphan devices
  and strand sites.
- One to three credential attempts per account. Aruba and UniFi both log to a
  central place, and lockout is a management outage.
- `vuln_scan` with check-style tags only; never exploit AOS-CX or UniFi from a
  production segment.

## Workflows

- `aruba-aoscx` — AOS-CX / ProCurve read-only map and REST surface
- `unifi-controller` — console discovery, inform port, SNMP on the switch side

## Sources

- HPE Aruba Networking, *HPESBNW05134 — Multiple Vulnerabilities in AOS-CX* —
  https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05134en_us
- NVD, CVE-2022-23684, CVE-2022-23686, CVE-2026-73749, CVE-2026-73777 —
  https://nvd.nist.gov/vuln/detail/CVE-2022-23684
- Aruba, *Instant On 1830 Management and Configuration Guide* —
  https://www.arubanetworks.com/techdocs/InstantOn_1830_Switch/InstantOn_1830_MCG_222r.5.pdf
- Aruba, *New Default Management UI Password on Instant* —
  https://arubanetworking.hpe.com/techdocs/instant-mode/oxygen/Instant%20Consolidated%20Release%20Notes%20Portal/GUID-FFCC7B9D-348C-4CF4-8258-477C2DC37190.html
- Ubiquiti, *Required Ports Reference* (8443, 8080) —
  https://help.ui.com/hc/en-us/articles/218506997-Required-Ports-Reference
- Ubiquiti, *UniFi — Controller: Device Authentication* (ubnt/ubnt factory) —
  https://help.unificloud.co.uk/support/solutions/articles/16000086952--unifi-controller-device-authentication
