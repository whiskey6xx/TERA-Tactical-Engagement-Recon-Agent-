---
name: cisco-ios-catalyst
phase: attack
description: read a Cisco Catalyst or Nexus switch from SNMP to management surface without changing it
requires: [service:snmp]
tools: [snmp_probe, net_scan, http_probe, web_surface, cred_test, cve_lookup, exploit_search, run_command]
noise: low
blast_radius: high
---

# Attack — Cisco IOS / IOS-XE / NX-OS switching

A Catalyst or Nexus switch already knows every MAC, VLAN and neighbour on the
segment, and its management plane is reachable from the corporate LAN that it
serves. That combination is why it is the highest value-per-packet target on a
campus network and why a wrong write takes a floor offline. Everything here is
read-only: SNMP walks, HTTP GETs, banners, certificate subjects.

## What tells you it is Cisco switching

- `sysDescr` = `Cisco IOS Software, C2960X Software ..., Version 15.2(7)E7` or
  `Cisco IOS XE Software, Version 17.09.04a` or `Cisco NX-OS(tm) n9000 ...`.
- `sysObjectID` under `1.3.6.1.4.1.9` (Cisco's enterprise tree).
- CDP neighbours present (`CISCO-CDP-MIB`, `1.3.6.1.4.1.9.9.23`) — CDP is a
  Cisco-only protocol and is strong evidence.
- SSH banner `SSH-2.0-Cisco-1.25`; telnet 23 on older IOS; 4786 listening on
  Catalyst estates with Smart Install.
- HTTP title `Cisco` / `Device Manager`, certificate subject naming the model.

## Decision tree

```
161/udp answers?
├── no  -> net_scan depth=services on 22,23,80,443,830,4786
│          banner + http title still identify the platform
└── yes
    ├── sysDescr -> IOS / IOS-XE / NX-OS + exact version
    ├── sysName, sysLocation -> role and site
    ├── ifDescr/ifAlias/ifOperStatus -> ports and what they are for
    ├── dot1qVlanStaticName -> MGMT / VOICE / PCI / GUEST intent
    ├── dot1qPvid -> is every access port still VLAN 1?
    ├── CDP/LLDP -> uplinks, neighbours, APs, other switches
    ├── dot1dTpFdb* + ipNetToMedia -> who is on which port
    └── 23 open, or HTTP-only admin, or 4786 open -> exposure findings
```

## SNMP first, and only reads

```
snmp_probe(identity)      sysDescr, sysName, uptime, vendor
snmp_probe(interfaces)    port list and states
snmp_probe(neighbours)    LLDP remote table
snmp_probe(vlan)          VLAN names
```

Then, through `run_command` one binary at a time (no pipes, allowlisted):

```
snmpwalk -v2c -c public -t 3 -r 1 <target> 1.3.6.1.4.1.9.9.23.1.2.1
snmpwalk -v2c -c public -t 3 -r 1 <target> 1.3.6.1.2.1.17.4.3.1
snmpwalk -v2c -c public -t 3 -r 1 <target> 1.3.6.1.2.1.4.22.1
```

Every walk can wait on the management CPU. One walk per table, `-t 3 -r 1`, and
stop if the device goes quiet.

## Management surface

| observation | meaning | template |
|---|---|---|
| 23/tcp open | cleartext admin | `switch-mgmt-surface` |
| 80/tcp admin, no redirect | credentials in the clear | `switch-mgmt-surface` |
| 4786/tcp open | Smart Install exposed (CVE-2018-0171) | `switch-cisco-platform` |
| 830/tcp open | NETCONF, a second config channel | `switch-mgmt-surface` |
| 443 with model-named cert | appliance UI, firmware in title | `switch-mgmt-surface` |

Cisco's web UI (HTTP Server feature) is the surface behind CVE-2023-20198 /
CVE-2023-20273 on IOS-XE. Check whether it is enabled and reachable before
calling a device exposed: a vulnerable release with the HTTP server disabled is
not exposed on that vector.

## Credentials

- Cisco IOS/IOS-XE ships no local account in a default configuration; what
  matters is whether a weak or default one was configured later.
- `cred_test` once for `admin`, capped at three attempts: AAA accounting logs
  every failure and `login block-for` can lock the source address out of the
  whole site.
- Telnet is observed and reported; we do not authenticate over it.

## Config backup exposure

Catalyst estates often have a TFTP/SCP backup habit and a web UI with a
`/backup` or `/level/15/...` path. `switch-config-exposure` GETs the usual names
and runs a light content discovery. A readable running config discloses SNMP
communities, local usernames, enable secret hashes and the TACACS+ key — a
disclosure finding, not a login.

## Rules

- No `write memory`, `copy running-config startup-config`, `reload`, `erase
  startup-config`, `shutdown` on an interface, VLAN edits, or SNMP `set`.
- No `ip http server` changes, no AAA changes, no ACL edits.
- One to three credential attempts per account, then stop.
- Never test SNMP write by writing. Read `snmp-server community ... RO|RW` from
  an exposed config if you have one; otherwise report read access only.
- No exploit against production switching hardware without an approved window.

## Workflows

- `snmp-first` — identity, ports, VLANs, neighbours, MAC/ARP
- `mgmt-and-config` — management protocols, Smart Install, config exposure, CVEs

## Sources

- Cisco, *Multiple Vulnerabilities in Cisco IOS XE Software Web UI Feature* —
  https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-iosxe-webui-privesc-j22SaA4z.html
- Cisco, *Action Required to Secure the Cisco IOS and IOS XE Smart Install
  Feature* — https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180409-smi
- Cisco, *Guide to Harden Cisco IOS Devices* —
  https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html
- NVD, CVE-2018-0171, CVE-2023-20198, CVE-2024-20399 —
  https://nvd.nist.gov/vuln/detail/CVE-2018-0171
