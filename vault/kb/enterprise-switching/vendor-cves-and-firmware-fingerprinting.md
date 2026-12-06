---
type: reference
title: Switch firmware fingerprinting and documented CVEs
tags: [switching, cve, firmware, fingerprint, nvd, kev]
---

# Switch firmware fingerprinting and documented CVEs

On a switch, the firmware version *is* the vulnerability assessment. Ports and
services rarely change between releases; what changes is whether the management
plane has a remotely exploitable bug. Get the version, map it to the vendor's
affected-release list, and only then decide whether there is a finding.

## Where the version lives

| source | what you get | access needed |
|---|---|---|
| SNMP `sysDescr.0` | vendor, platform and OS version in one string | read community |
| SNMP ENTITY-MIB `entPhysicalSoftwareRev` (`1.3.6.1.2.1.47.1.1.1.1.10`) | per-component software revision | read community |
| SNMP `sysObjectID.0` | platform identity in the vendor's OID tree | read community |
| HTTPS page title / `Server` header | family and sometimes build | none |
| SSH banner | vendor protocol generation, rarely the release | none |
| Vendor API (`/rest`, `/restconf`, `/redfish/v1/`) | product + firmware JSON | usually auth (Redfish root is not) |

Version strings have a shape per platform, and the shape tells you which
advisory page to read:

- **Cisco IOS** — `Cisco IOS Software, <platform> Software (<image>), Version
  <major>.<minor>(<release>)<rebuild>, RELEASE SOFTWARE`. The rebuild letter
  matters: `15.2(7)E7` and `15.2(7)E9` are different release trains.
- **Cisco IOS-XE** — `Cisco IOS XE Software, Version 17.09.04a`; the same
  release is also expressed as `17.9.4a`.
- **Cisco NX-OS** — `Cisco NX-OS(tm) n<series>, Software (n<series>-dk9),
  Version 9.3(10)`.
- **Juniper Junos** — `Juniper Networks, Inc. <model> ..., kernel JUNOS
  <release>, Build ...`; releases look like `21.4R3-S5.4` (R = release,
  S = service).
- **Aruba AOS-CX** — sysDescr carries the model and `AOS-CX 10.xx.yyyy`.
- **Extreme EXOS** — `ExtremeXOS (<platform>) version 32.7.4.15`; Switch Engine
  is the current name for the same OS.
- **Dell OS10** — `Dell EMC Networking OS10 Enterprise, Version 10.5.3.x`.
- **MikroTik RouterOS** — `RouterOS <version>` in sysDescr on older builds;
  newer RouterOS exposes it via `/system resource` (auth) and SNMP `sysDescr`
  variants.
- **Netgear ProSAFE** — platform in sysDescr, firmware via the web UI.

**Fingerprint is not proof of vulnerability.** The string identifies a release;
only the vendor advisory's affected-release list decides whether that release is
affected, and only the fixed-release list decides what "patched" means.

## Documented CVEs worth knowing

Every row was checked against NVD; "KEV" means the CISA Known Exploited
Vulnerabilities catalog lists it (checked 2026-12). Pre-auth, network-facing,
KEV entries are the ones that justify an urgent finding.

| CVE | platform / surface | what it is | CVSS | KEV |
|---|---|---|---|---|
| CVE-2018-0171 | Cisco IOS / IOS-XE, Smart Install TCP 4786 | crafted Smart Install message → RCE or reload | 9.8 | yes |
| CVE-2023-20198 | Cisco IOS-XE, HTTP Server (web UI) | unauth privilege escalation; attacker creates a priv-15 local user | 10.0 | yes |
| CVE-2023-20273 | Cisco IOS-XE, web UI | authenticated root command injection; chained after 20198 | 7.2 | yes |
| CVE-2024-20399 | Cisco NX-OS, CLI | authenticated admin can execute commands as root on the host OS | 6.0 | yes |
| CVE-2023-36845 | Juniper EX / SRX, J-Web | `PHPRC` environment variable modification → unauth RCE | 9.8 | yes |
| CVE-2022-23684 | ArubaOS-CX, web UI | read-only user escalates to admin | 8.8 | no |
| CVE-2022-23686 | ArubaOS-CX, LLDP service | malformed LLDP packets impact LLDP and the management plane | 4.3 | no |
| CVE-2026-73749 | ArubaOS-CX, network daemon | unauth remote code execution | 9.8 | no |
| CVE-2026-73777 | ArubaOS-CX, API endpoint | unauth authentication-control bypass | 8.1 | no |
| CVE-2026-105440 | Extreme Switch Engine (EXOS), JSON-RPC | read-only user reads restricted `show` output → config and password hashes | 6.5 | no |
| CVE-2018-14847 | MikroTik RouterOS ≤6.42, Winbox | directory traversal → arbitrary file read (and write when authenticated) | 9.1 | yes |
| CVE-2014-2969 | NETGEAR GS108PE ProSAFE Plus | hardcoded `debugpassword` for `ntgruser` → firmware upload / code execution | 8.3 (v2) | no |
| CVE-2013-4786 | IPMI 2.0 (BMCs), 623/udp | RAKP discloses password hashes for offline cracking | 7.8 | no |

Notes that matter operationally:

- **CVE-2023-20198 requires the HTTP Server feature to be enabled.** Cisco's
  advisory documents how to determine whether the HTTP Server feature is enabled,
  and the fixed releases; the implant question (a created local user, and modified
  filesystem) is a separate investigation from the vulnerability scan.
- **CVE-2023-36845 affects J-Web on EX and SRX.** A switch with J-Web disabled
  or unreachable is not exposed on that vector even if the release is affected.
- **CVE-2026-73749 / CVE-2026-73777 are recent AOS-CX issues** (published
  2026-09). Treat the HPE advisory as the authority for affected versions and
  fixed builds; the NVD entry alone does not list them.
- **CVE-2018-0171 is about a listening port, not a release alone.** A switch
  whose Smart Install client is disabled or blocked at the ACL is not exposed
  even on a vulnerable IOS build.
- **CVE-2013-4786 is a design property of IPMI 2.0**, not a patchable bug on
  most BMCs; the mitigation is network isolation of 623/udp.

## Turning a fingerprint into a finding

1. Record the exact version string as evidence, verbatim.
2. Look up the vendor advisory for that platform and match the release against
   its affected and fixed lists. NVD is the index; the vendor advisory is the
   authority.
3. Check the CISA KEV catalog. A KEV entry changes the priority from "patch at
   next window" to "urgent", because exploitation is confirmed in the wild.
4. State exposure separately from version: HTTP server disabled, J-Web not
   reachable, Smart Install ACL-blocked — each downgrades a vulnerable version
   to an unexploitable one and belongs in the finding.
5. Never run an exploit or a config-changing proof against production switching
   hardware without an approved maintenance window. A crashed switch is an
   outage with no console-free recovery, and a "successful" exploit is a
   changed device.

## What the tooling does

- `snmp_probe(depth="identity")` — sysDescr, sysName, uptime.
- `switch-firmware-cve` — reads sysDescr and ENTITY-MIB software rev, then
  builds a `research_device` dossier and runs a check-only `vuln_scan`.
- `cve_lookup(product, version)` — NVD lookup once a model/version is known;
  it adds `cve:<ID>` facts but does not test the device.
- `exploit_search(query)` — local Exploit-DB mirror; offline, no target contact.
- `vuln_scan(tags="default-login,exposure")` — web-side checks; keep it
  non-intrusive on network gear.

## Sources

- NVD entries: https://nvd.nist.gov/vuln/detail/CVE-2018-0171,
  /CVE-2023-20198, /CVE-2023-20273, /CVE-2024-20399, /CVE-2023-36845,
  /CVE-2022-23684, /CVE-2022-23686, /CVE-2026-73749, /CVE-2026-73777,
  /CVE-2026-105440, /CVE-2018-14847, /CVE-2014-2969, /CVE-2013-4786
- CISA, Known Exploited Vulnerabilities catalog —
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Cisco, *Multiple Vulnerabilities in Cisco IOS XE Software Web UI Feature*
  (CVE-2023-20198, CVE-2023-20273) —
  https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-iosxe-webui-privesc-j22SaA4z.html
- Cisco, *Action Required to Secure the Cisco IOS and IOS XE Smart Install
  Feature* — https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180409-smi
- HPE Aruba Networking, *HPESBNW05134 — Multiple Vulnerabilities in AOS-CX* —
  https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05134en_us
- Extreme Networks, *SA-2026-233 — Switch Engine (EXOS) JSON-RPC Authorization
  Bypass* — https://extreme-networks.my.site.com/ExtrArticleDetail?an=000140004
- Juniper, JSA72300 (CVE-2023-36845) — https://supportportal.juniper.net/
- Dell, *DSA security updates for Dell Networking OS10* —
  https://www.dell.com/support/kbdoc/en-us/000429176
