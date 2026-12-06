---
type: reference
title: Switching management interfaces and ports
tags: [switching, management-plane, ports, snmp, netconf, oob]
---

# Switching management interfaces and ports

A switch does not serve anything to the LAN. It forwards, and the only
network-reachable surface is its management plane: SNMP, a CLI over SSH or
telnet, a web UI, and on newer platforms a structured API. That is why switch
work is port-shape work — identify which management protocols answer, then read
what they expose. Everything in this note is observation; nothing configures the
device.

## Protocol and port map

| protocol | port | what it means | typical platforms |
|---|---|---|---|
| SSH | 22/tcp | authenticated CLI; banner names vendor and sometimes version | IOS-XE, NX-OS, Junos, AOS-CX, EXOS, OS10, RouterOS, UniFi (after adoption) |
| Telnet | 23/tcp | cleartext CLI — a finding by itself, never a login path for us | legacy IOS, ProCurve, EXOS, RouterOS |
| HTTP | 80/tcp | web UI without TLS; older IOS, EXOS, Netgear, RouterOS `www` | as listed |
| HTTPS | 443/tcp | device manager, J-Web, AOS-CX REST, NX-API, Redfish (BMC) | all |
| SNMP | 161/udp, traps 162/udp | read (and rarely write) of identity, interfaces, VLANs, MAC table | all, if enabled |
| NETCONF | 830/tcp (over SSH) | second configuration channel; often missed by ACLs | IOS-XE, Junos, EXOS, OS10 |
| RESTCONF | 443/tcp | HTTP-structured config/state | IOS-XE, NX-OS, Junos |
| NX-API | 80/443 | Nexus JSON/XML CLI transport | NX-OS |
| Smart Install | 4786/tcp | legacy Catalyst zero-touch director protocol | older IOS/IOS-XE |
| Winbox / API | 8291, 8728, 8729 | RouterOS management and API (`/ip service` defaults) | MikroTik |
| inform / GUI | 8080, 8443 | UniFi device-to-controller inform, console GUI/API | Ubiquiti |
| CAPWAP | 5246, 5247/udp | Cisco AP control/data to a WLC (not a login surface) | AireOS, 9800 |
| IPMI / KVM | 623/udp, 5900-5901/tcp | BMC out-of-band; IPMI RAKP leaks password hashes | iDRAC, iLO, Supermicro |
| RADIUS / TACACS+ | 1812-1813/udp, 49/tcp | centralized auth path — an outage here locks everyone out | enterprise |

Ports 161, 623 and 5246 are UDP: a TCP-only `net_scan` will never see them.
That is a limit of the scanner, not evidence that SNMP is off.

## What each surface actually gives you

**SNMP** is the highest-value read surface. One working community returns the
model, firmware, interface list, VLAN names, LLDP/CDP neighbours, MAC table and
ARP table — the topology of the segment without touching a single host. See
`snmp-and-topology-discovery.md`.

**HTTPS** names the device twice: the certificate subject often carries the
model or serial (appliance default certificates), and the page title carries the
product family ("Cisco Catalyst 2960X", "ArubaOS-CX", "UniFi Network"). A REST
API under `/rest`, `/restconf`, `/ins` or `/redfish/v1/` is a strong hint at the
platform generation.

**SSH** yields a banner (`SSH-2.0-Cisco-1.25`, `SSH-2.0-JUNOS...`) and, through
`ssh-auth-methods`, the accepted authentication methods — password, public key,
keyboard-interactive — without a login attempt.

**NETCONF/RESTCONF/NX-API** are configuration channels. Reading state via
`get`/`get-config` needs credentials we rarely have; the finding is that the
channel is reachable from the segment we are on.

**Telnet** is cleartext admin. We record it as a finding and never authenticate
over it: the credential would cross the wire in the clear and the session is
logged by AAA.

## Out-of-band management

The OOB network is where the switches are managed: a small management switch, a
console server, BMCs. It is frequently flat, unmonitored, and reachable from
user VLANs through a firewall rule nobody remembers.

- A management switch with `public` SNMP hands over the credentials and topology
  of the management plane itself.
- BMC web UIs answer `GET /redfish/v1/` without authentication and return
  vendor, product and firmware. IPMI 2.0 RAKP (623/udp) discloses password
  hashes for offline cracking (CVE-2013-4786, CVSS 7.8) — read-only discovery,
  no cracking here.
- Console servers on 22/23/443 are the recovery path when a switch is
  misconfigured. Losing one during an engagement is an outage, not a finding.

## How to enumerate it safely with TERA

1. `net_scan(target, depth="services", ports="22,23,80,443,830,4786,8291,8728")`
   — TCP management ports with version detection.
2. `snmp_probe(target, depth="identity")` — the community sweep; then
   `interfaces`, `neighbours`, `vlan`.
3. `http_probe(url=...)` for title, server header and certificate;
   `web_surface` when the UI is JavaScript-rendered.
4. `run_command` for one read-only binary at a time (`nmap ... --script banner`,
   `curl -s -D -`, `snmpwalk -v2c -c public -t 3 -r 1 ...`). It has no shell:
   no pipes, no redirection, and only allowlisted binaries.
5. Anything longer (a walk over many subtrees, a banner sweep across a range)
   belongs in a `run_script` job, never in a loop of `run_command` calls.

## Findings worth recording

1. Telnet (23) or HTTP (80) administration enabled on a switch.
2. SNMP readable with `public`/`private` — full topology for anyone on the VLAN.
3. NETCONF (830) or NX-API reachable from a user segment.
4. Smart Install (4786) listening on Catalyst estate (CVE-2018-0171).
5. Management UI on a certificate whose subject names the model and serial.
6. A management VLAN reachable from the user VLAN, or an OOB switch sharing the
   user subnet.

## Non-negotiables

- No `write memory`, `copy run start`, `reload`, `erase startup-config`, VLAN
  edits, interface `shutdown`, or SNMP `set`. A bad write on a switch is a floor
  of users offline and recovery needs console access.
- Never test SNMP write access by writing. A community named `private` is a
  naming convention, not a permission. Read the configured access (if the config
  is exposed) or ask the operator.
- Lockout is a management outage. One to three attempts per account, then stop.

## Sources

- Cisco, *Guide to Harden Cisco IOS Devices* —
  https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html
- Cisco, *Action Required to Secure the Cisco IOS and IOS XE Smart Install
  Feature* (TCP 4786) —
  https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180409-smi
- Cisco, *Cisco 5500 Series Wireless Controller Configuration Guide* (default
  admin/admin; management ports) —
  https://www.cisco.com/en/US/docs/wireless/controller/7.4/configuration/guides/system_management/config_system_management_chapter_010.html
- UniFi, *Required Ports Reference* (8443 GUI/API, 8080 inform) —
  https://help.ui.com/hc/en-us/articles/218506997-Required-Ports-Reference
- MikroTik, *RouterOS IP/Services* (winbox 8291, api 8728/8729, ssh 22, telnet 23) —
  https://manual.mikrotik.com/docs/cli-reference/ip/service.md
- IETF RFC 6241 (NETCONF), RFC 8040 (RESTCONF) — https://www.rfc-editor.org/
- NVD, CVE-2013-4786 (IPMI 2.0 RAKP hash disclosure) —
  https://nvd.nist.gov/vuln/detail/CVE-2013-4786
