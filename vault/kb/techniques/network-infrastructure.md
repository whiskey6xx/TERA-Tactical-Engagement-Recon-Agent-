---
type: kb
title: Network infrastructure — switches, routers, firewalls, management planes
tags: [network-gear, snmp, lldp, cdp, vlan, config-exposure]
created: 2026-12-06T00:36:55-0500
---

# Network infrastructure

A switch, router or firewall *is* the building. Everything on this page is
read-only assessment: identity, topology, exposure, firmware. If a step could
drop a link, it is a no. One wrong OID write or one `reload` can take out every
port in the room, and unlike a server there is no "reboot it later" — there is a
site visit.

That constraint is not timidity; it is what keeps this class workable at all.

## Identification order

| order | probe | gives |
|---|---|---|
| 1 | 161/udp → `snmp_probe depth=identity` | `sysDescr` (vendor, model, firmware), `sysName`, `sysLocation`, `sysContact` |
| 2 | 22/tcp banner | `SSH-2.0-Cisco-1.25`, `SSH-2.0-JUNOS`, `SSH-2.0-OpenSSH` on an appliance |
| 3 | 443 cert CN | management certificate usually names the model |
| 4 | web title / footer | PAN-OS version in the login footer; FortiGate model in the page |
| 5 | 830/tcp | NETCONF over SSH — Junos |
| 6 | 4786/tcp | Cisco Smart Install (a finding, see CVEs) |
| 7 | 23/tcp | telnet admin — cleartext, a finding even if you never log in |

`sysDescr` is the single best value in network assessment. It routinely returns
vendor, model, firmware train and sometimes the serial in one string.

## SNMP: read everything, write nothing

SNMP v1/v2c authenticates with a **community string**, sent in cleartext.
`public` and `private` are the historical defaults; `private` is the read-write
one. Finding a write community that answers is **administrative access without a
password** — record it as a critical finding with the string as evidence, and do
not set a single OID.

What to walk, in order:

| object | OID | why |
|---|---|---|
| `sysDescr` | `1.3.6.1.2.1.1.1` | identity |
| `sysObjectID` | `1.3.6.1.2.1.1.2` | vendor enterprise OID |
| `sysName` / `sysLocation` / `sysContact` | `...1.1.5` / `.6` / `.4` | real hostname, physical location, owner |
| `ifDescr` / `ifOperStatus` | `1.3.6.1.2.1.2.2.1.2` / `.8` | interface inventory |
| LLDP neighbours | `1.0.8802.1.1.2.1.4.1.1` | topology without scanning |
| CDP neighbours (Cisco) | `1.3.6.1.4.1.9.9.23.1.2.1.1` | topology, platform, mgmt IP |
| VLAN table (Cisco VTP) | `1.3.6.1.4.1.9.9.46.1.3.1.1` | segment names: MGMT, PCI, VOICE, GUEST |
| Q-BRIDGE VLANs | `1.3.6.1.2.1.17.7.1.4.3` | 802.1Q VLANs on any vendor |
| ENTITY-MIB serial/model | `1.3.6.1.2.1.47.1.1.1.1.11` / `.13` | asset identity |

SNMPv3 replaces the community with a user and auth/priv keys (RFC 3414).
`noAuthNoPriv` still exists in the wild; `authPriv` is the hardened case.
A v3 user with `authNoPriv` is still readable identity.

**Never** touch `ccCopyTable` (Cisco config copy), `writeNet`, or any
`...Set` operation. A config copy that writes to a TFTP server you control is
exfiltration; a config copy that *restores* is an outage.

## LLDP/CDP: the topology for free

Neighbour advertisements are multicast, passive and unauthenticated. They leak:
neighbour hostname, platform string, management address, port ID, and sometimes
VLAN. Two consequences:

1. You can map the network **without scanning it**, which is the lowest-noise
   recon available on this class.
2. Every switch port that emits CDP/LLDP toward an access port is a finding:
   it tells an attacker what is plugged in.

CDP is Cisco-proprietary; LLDP is IEEE 802.1AB and enabled by default on most
enterprise gear. A `tcpdump` of `ether proto 0x88cc` (LLDP) or `0x2000` (CDP)
for 60 seconds is a legitimate, zero-packet-injection step.

## VLANs and segmentation

| observation | meaning | finding? |
|---|---|---|
| management UI reachable from a user workstation VLAN | no management plane separation | **yes**, high |
| all hosts in one /24, including printers, cameras, BMC, and users | flat network | **yes** |
| VLAN names from SNMP: `MGMT`, `PCI`, `VOICE`, `GUEST`, `IOT` | segmentation exists on paper | check enforcement |
| native VLAN = VLAN 1 on trunks | classic misconfiguration | yes |
| VTP in server mode with no password | VLAN database can be rewritten | yes, but **do not** |

Do not test VLAN hopping by crafting double-tagged frames. It is noisy,
occasionally disruptive, and the report can make the point from configuration
read alone.

## Management planes

| plane | port | auth | exposure |
|---|---|---|---|
| SSH | 22 | local/AAA | default accounts, weak ciphers |
| telnet | 23 | local/AAA | cleartext — finding on sight |
| HTTP/HTTPS admin | 80/443 | form/basic | default creds, web CVEs |
| SNMP | 161/udp | community / v3 | read = identity, write = admin |
| NETCONF/RESTCONF | 830 / 443 | SSH / token | Junos, IOS-XE |
| TACACS+ | 49 | shared secret | secret in config |
| RADIUS | 1812/1813 | shared secret | secret in config |
| syslog | 514/udp | none | logs leak topology |
| NTP | 123/udp | none | clock skew breaks Kerberos |

A management plane on the same segment as user traffic is the finding that
explains every downstream compromise. Report it early; it is usually the real
answer to "why did this matter".

## Config exposure without login

Some devices expose the running config more weakly than the login:

- `/backup`, `/config`, `/download`, `running-config` endpoints on the web UI;
- a TFTP server on the device with the config file readable;
- an SMB share on a management server holding nightly config backups;
- a `show running-config` reachable from a read-only account;
- an SNMP write community (above).

A readable config yields: local usernames, `enable secret` hash, SNMP
communities, RADIUS/TACACS shared secrets, syslog targets, trusted subnets,
crypto keys and VPN pre-shared keys. That is the whole device — and often the
next device.

## Vendor notes

| vendor | management | default shape | CVE family |
|---|---|---|---|
| Cisco IOS/IOS-XE | 22, 443, SNMP | `cisco`/`cisco` historically; enable secret separate | Smart Install CVE-2018-0171; IOS XE Web UI CVE-2023-20198 |
| Cisco NX-OS | 22, 443 | local users, AAA | — |
| Juniper Junos | 22, 830, 443 | root/blank on old builds | J-Web CVE-2023-36845 |
| FortiGate | 443, 22 | `admin` + blank on old builds | CVE-2018-13379, CVE-2022-40684 |
| Palo Alto PAN-OS | 443 | admin/PIN at first boot | CVE-2024-0012, CVE-2024-9474 |
| Aruba/HPE | 443, 22 | some ProCurve builds shipped no password | — |
| pfSense/OPNsense | 443 | `admin`/`pfsense`, `root`/`opnsense` | — |

Defaults change per build and per region. The vendor release notes for *that
firmware* are the source; memory is a prior, not evidence.

## What admin access is worth

The running config is the artefact that matters. In the attack phase you stop at
the credential and the finding; reading the config is post-exploitation
(`postex-network-gear`). A foothold on a switch is not the objective and
persistence is a stated non-goal.

## Rules

- **No SNMP writes.** Read-only walks only.
- **Never** `reload`, `write memory`, `erase startup-config`, `shutdown`, or
  change an ACL, route, VLAN or interface.
- One credential attempt per account: AAA lockout locks out real engineers.
- `vuln_scan` check-only against network gear. A crash is a site outage.
- No firmware flashing, no new users, no management-access changes.
- One device at a time; stop if it is clearly production infrastructure.
- No persistence, no anti-forensics. The evidence is the credential and the
  config, not a foothold.

## Do this next

1. Does 161/udp answer? → identity walk; else banners and cert.
2. Walk interfaces + LLDP/CDP → topology.
3. Walk VLAN table → segment names.
4. Look for a write community; record, do not write.
5. Version → check-only CVE pass.
6. Config readable without login? → record as critical.
7. Stop. Do not log in "to look around" if a credential isn't needed.

## Sources

- RFC 3418, SNMPv2-MIB — https://www.rfc-editor.org/rfc/rfc3418
- RFC 3414, SNMPv3 USM — https://www.rfc-editor.org/rfc/rfc3414
- RFC 4133, ENTITY-MIB — https://www.rfc-editor.org/rfc/rfc4133
- IEEE 802.1AB, LLDP — https://standards.ieee.org/ieee/802.1AB/7074/
- Cisco CDP documentation — https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cdp/configuration/15-mt/cdp-15-mt-book.html
- Cisco Smart Install CVE-2018-0171 — https://nvd.nist.gov/vuln/detail/CVE-2018-0171
- Cisco IOS XE Web UI CVE-2023-20198 — https://nvd.nist.gov/vuln/detail/CVE-2023-20198
- Juniper J-Web CVE-2023-36845 — https://nvd.nist.gov/vuln/detail/CVE-2023-36845
- MITRE ATT&CK T1552, Unsecured Credentials (config files) — https://attack.mitre.org/techniques/T1552/
- Local: `vault/runbooks/attack-network-gear/RUNBOOK.md` (rules that this note expands)
