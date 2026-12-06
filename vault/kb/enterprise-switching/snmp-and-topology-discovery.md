---
type: reference
title: SNMP communities and topology discovery on switches
tags: [switching, snmp, lldp, cdp, topology, vlan]
---

# SNMP communities and topology discovery on switches

A readable SNMP community turns a switch into a map of the network: every port,
every VLAN, every MAC, every neighbour, and the firmware version that decides
which CVEs apply. The whole discipline is read-only. A single `set` can
reconfigure a switch and drop a floor of users.

## The three versions, briefly

| version | security | what it means for us |
|---|---|---|
| v1 | community string in cleartext | legacy; same read exposure as v2c |
| v2c | community string in cleartext, no auth | the common case on switches; `public`/`private` still work on neglected kit |
| v3 | user + auth (MD5/SHA) + optional privacy (DES/AES) | not enumerable without a credential; a v3-only device is a *good* sign |

A v2c community is a shared password that is sent in the clear on every request.
It is also the standard first check because it is the one thing a switch usually
leaves on. Common candidates in the field — tried in this order by
`snmp_probe` — are `public`, `private`, `community`, `cisco`, `snmp`, `admin`,
`aruba`, `write`, `read`, `default`. These are documented conventions, not
guesses about a specific device: never assume one is present, and never present
a working one as "the default" without evidence from the device.

SNMPv3 (RFC 3414 USM) authenticates and optionally encrypts each message, so
there is no dictionary to try. Our tooling probes v2c only; record a v3-only
device as "SNMP v3, no community exposure" — which is the correct, non-finding
result.

## The OID map that does the work

| what | OID root | notes |
|---|---|---|
| system group | `1.3.6.1.2.1.1` | sysDescr.0, sysObjectID.0, sysUpTime.0, sysName.0, sysLocation.0 |
| interfaces | `1.3.6.1.2.1.2.2.1` | ifDescr, ifType, ifAdminStatus, ifOperStatus |
| ifName / ifAlias | `1.3.6.1.2.1.31.1.1.1.1` / `.18` | port labels: `Gi1/0/24`, `UPLINK-TO-CORE`, `AP-3F` |
| ENTITY-MIB identity | `1.3.6.1.2.1.47.1.1.1.1` | entPhysicalModelName (.13), serial (.11), software rev (.10) |
| LLDP neighbours | `1.0.8802.1.1.2.1.4.1.1` | lldpRemSysName (.9), port id (.7), port desc (.8), sys desc (.10) |
| Cisco CDP neighbours | `1.3.6.1.4.1.9.9.23.1.2.1` | cdpCacheDeviceId (.6), device port (.7), platform (.8) |
| bridge port → ifIndex | `1.3.6.1.2.1.17.1.4.1.2` | dot1dBasePortIfIndex; maps MAC-table port numbers to interfaces |
| MAC table | `1.3.6.1.2.1.17.4.3.1` | dot1dTpFdbAddress (.1), FdbPort (.2), FdbStatus (.3) |
| VLAN names / egress | `1.3.6.1.2.1.17.7.1.4.1.1` | dot1qVlanStaticName (.4), StaticEgressPorts (.2) |
| port PVID | `1.3.6.1.2.1.17.7.1.4.5.1.1` | untagged VLAN per port — the native VLAN question |
| ARP table | `1.3.6.1.2.1.4.22.1` | ipNetToMediaPhysAddress (.2), NetAddress (.3) |

`sysObjectID` is a vendor-assigned OID under `1.3.6.1.4.1` (enterprises). It
identifies the platform precisely in the vendor's own MIB tree, but the mapping
lives in vendor MIB files, so treat it as corroboration for the model you read
from `sysDescr` and the ENTITY-MIB, not as a name by itself.

## Reading the device and then the segment

1. **Identity.** `sysDescr.0` names vendor, model and firmware in one string,
   e.g. `Cisco IOS Software, C2960X Software ..., Version 15.2(7)E7` or
   `Juniper Networks, Inc. ex4300-48t ..., Junos 21.4R3-S5.4`. `sysName` is the
   configured hostname; it is often the only place the role (`core-sw-01`) is
   recorded. `sysLocation` is physical, which matters when a finding needs a
   site visit.
2. **Ports.** `ifDescr`/`ifName`/`ifAlias` plus `ifOperStatus` give the port map.
   Uplinks are the ports with many MACs behind them; access ports have one.
   Labels like `TRUNK`, `VOICE`, `AP-2F`, `PRINTER` are the network team's own
   vocabulary and make the report readable.
3. **VLANs.** `dot1qVlanStaticName` is a classification of the whole estate:
   `MGMT`, `PCI`, `VOICE`, `GUEST`, `IOT`, `PROD`. `dot1qPvid` says which VLAN
   each port is untagged in — that is where segmentation claims are tested.
4. **Neighbours.** LLDP is vendor-neutral (IEEE 802.1AB); CDP is Cisco-only and
   often richer on Cisco kit (platform and software version of the neighbour).
   Together they give the switch-to-switch graph and the switch-to-AP/host edges.
5. **Who is where.** `dot1dTpFdbAddress` + `dot1dTpFdbPort` gives MAC to bridge
   port; `dot1dBasePortIfIndex` converts bridge port to interface; the ARP table
   gives IP to MAC. That chain is an asset inventory of everything on the
   segment, including hosts no scan would find (sleeping laptops, printers,
   cameras).

## Doing it with TERA

`snmp_probe` wraps the four useful walks:

```
snmp_probe(target, depth="identity")     system group -> model, firmware, name
snmp_probe(target, depth="interfaces")   ports and states
snmp_probe(target, depth="neighbours")   LLDP remote table
snmp_probe(target, depth="vlan")         VLAN names
```

For the tables it does not cover (MAC, ARP, PVID, CDP, ENTITY-MIB), use
`run_command` with one `snmpwalk` per call — it is allowlisted, but it has no
shell, so no pipes and no redirection:

```
snmpwalk -v2c -c public -t 3 -r 1 10.0.0.5 1.3.6.1.2.1.17.4.3.1
snmpwalk -v2c -c public -t 3 -r 1 10.0.0.5 1.3.6.1.2.1.4.22.1
```

Long multi-subtree reads belong in a `run_script` job so the agent is not
blocked, and so the walk can be bounded with `timeout` and `head`.

## Pace, because the switch's CPU is shared

Switches run SNMP on the management CPU, which is small and shared with
protocol processing. A bulk walk of a large table on an old access switch can
push CPU high enough to drop routing-protocol hellos. Practical limits:

- one walk per subtree, `-t 3 -r 1`, not retries-for-minutes;
- no `snmpbulkwalk` of the whole tree, no repeated walks of the same table;
- if the device stops answering mid-walk, stop — do not retry harder.

## Verification without writing

- **Read-only is proven by the read.** A successful `get` proves read access.
- **Write access is never proven by a write.** The string `private` names a
  role, not a permission. If the running config is exposed (backup file, or a
  readable config), look for `snmp-server community <x> RO|RW`; otherwise
  report "community readable" and leave the write question open.
- **Uptime is a cheap integrity check.** `sysUpTime.0` before and after a pass:
  a device that rebooted during the work is a serious incident, not a scan
  artifact.

## Sources

- RFC 3414, *User-based Security Model for SNMPv3* — https://www.rfc-editor.org/rfc/rfc3414.html
- RFC 4188, *Definitions of Managed Objects for Bridges* — https://www.rfc-editor.org/rfc/rfc4188.html
- RFC 4363, *Q-BRIDGE-MIB* (VLAN and PVID objects) — https://www.rfc-editor.org/rfc/rfc4363.html
- IEEE 802.1AB (LLDP) and the LLDP-MIB (`1.0.8802.1.1.2`) —
  https://standards.ieee.org/standard/802_1AB-2016.html
- CISCO-CDP-MIB, `cdpCacheDevicePort` `1.3.6.1.4.1.9.9.23.1.2.1.7` —
  https://mibs.observium.org/object/CISCO-CDP-MIB/cdpCacheDevicePort
- Cisco, *Guide to Harden Cisco IOS Devices* (SNMPv3 recommendation, community
  hygiene) — https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html
- Net-SNMP command-line tool documentation (`snmpwalk`, `snmpget`) —
  http://www.net-snmp.org/docs/man/snmpwalk.html
