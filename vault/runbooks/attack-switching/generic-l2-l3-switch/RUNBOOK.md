---
name: generic-l2-l3-switch
phase: attack
description: vendor-neutral decision tree for a managed L2/L3 switch — SNMP first, then SSH/HTTP, then config-backup exposure
requires: [host:live]
tools: [snmp_probe, net_scan, http_probe, web_surface, content_discovery, cred_test, web_crack, vuln_scan, research_device, run_command, service_probe]
noise: low
blast_radius: high
---

# Attack — generic L2/L3 switch decision tree

You have an IP that behaves like a switch: 22 or 23 open, 161/udp answering,
a web UI with a management title, and a MAC table worth reading. The vendor is
secondary; the decision tree is the same for Cisco, Aruba, Juniper, Extreme,
Dell, MikroTik, Netgear, TP-Link, EnGenius and RUCKUS. Read first, authenticate
second, and never write.

## Step 0 — what kind of device is this?

```
Is 161/udp answering (or does the UI title say switch/controller)?
├── yes -> assume switching/management plane. Read-only SNMP path first.
└── no
    ├── 22/23/80/443 only -> banner + title; a switch that has SNMP off
    └── nothing at all     -> net_scan depth=ports; the device may be
                              isolated or the segment filters management
```

If it is actually a router, firewall or access point, the sibling runbooks
(`recon-network-gear`, `attack-network-gear`) are a better fit; the SNMP map is
identical, the management surface is not.

## Step 1 — SNMP first (read-only)

SNMP is the cheapest complete view and the least likely to be logged as an
intrusion. Try the common communities once:

```
snmp_probe(target, depth="identity")     sysDescr, sysName, uptime, vendor
snmp_probe(target, depth="interfaces")   ports, states, uplinks
snmp_probe(target, depth="neighbours")   LLDP remote table
snmp_probe(target, depth="vlan")         VLAN names
```

Then the tables the probe does not cover, one walk per `run_command` call:
MAC (`1.3.6.1.2.1.17.4.3.1`), ARP (`1.3.6.1.2.1.4.22.1`), PVID
(`1.3.6.1.2.1.17.7.1.4.5.1.1`), bridge port to ifIndex
(`1.3.6.1.2.1.17.1.4.1.2`), ENTITY-MIB software rev
(`1.3.6.1.2.1.47.1.1.1.1.10`). Stop when the identity, ports, VLANs and
neighbours are known — that is the map.

Success looks like: a model and firmware string, a port list with states, a VLAN
list, and at least one neighbour.

## Step 2 — management surface over SSH/HTTP

```
net_scan(depth="services", ports="22,23,80,443,830,4786,8291,8728")
http_probe("https://TARGET/")       title, server, certificate, self-signed
web_surface("https://TARGET/")      JS UI -> login endpoint
```

| observation | finding | action |
|---|---|---|
| 23/tcp telnet | cleartext admin | record; do not authenticate |
| 80/tcp admin without redirect | cleartext credentials | record |
| 443 with model/serial in cert | unprovisioned appliance | record, useful for default login |
| 830/tcp NETCONF | second config channel, ACL gap | record |
| 4786/tcp (Cisco) | Smart Install | record; CVE-2018-0171 |
| 8291/8728 (MikroTik) | Winbox/API exposed | record; CVE-2018-14847 for ≤6.42 |
| SSH `ssh-auth-methods` | password auth offered | note; increases credential risk |

## Step 3 — credentials, capped

Allowed: documented defaults, one to three attempts per account, no spray.

```
cred_test(target, service="ssh", username="admin", max_attempts=3)
web_crack("https://TARGET/", max_attempts=3)
```

Vendor account names to try in order if `admin` is not the platform default:
`super` (RUCKUS ICX), `root` (Junos), `manager`/`admin` (ProCurve-era),
`ubnt` (Ubiquiti factory). Telnet: never. If the attempt fails, report
"documented default not present" and move on — a lockout is a management outage.

## Step 4 — config backup exposure

Switch backups are the quiet path to everything: communities, local users,
hashes, TACACS+ keys, VLAN design.

```
content_discovery("https://TARGET/", wordlist="common")
GET /backup /config /running-config /startup-config /nvram /config.bak
```

Then look in the UI source for TFTP/SCP backup references. A readable config is
a disclosure finding; downloading it is the extent of the work. Do not restore,
upload or apply it.

## Step 5 — firmware to finding

Record the exact version from sysDescr/ENTITY-MIB, then `research_device` and
`cve_lookup`. Match the vendor advisory's affected and fixed releases; check the
CISA KEV catalog. State exposure separately from version (HTTP server off, J-Web
unreachable, 4786 ACL-blocked). No exploitation on production switching
hardware — a crashed switch has no console-free recovery.

## Boundaries

- No `write memory`, `reload`, `erase`, VLAN/interface changes, SNMP `set`,
  firmware update, or AAA/ACL edit.
- No VLAN-hopping, trunk-negotiation or spoofing activity: disruptive, outside
  read-only assessment, and refused by policy.
- No persistence, no new local accounts, no config restore.
- Lockout discipline: one to three attempts per account, then stop and report.

## Workflows

- `decision-tree` — the full SNMP-first path with stop conditions
- `ssh-http` — management protocols, banners, UI surface, capped defaults
- `config-backup` — exposed backups and what to extract from them

## Sources

- Cisco, *Guide to Harden Cisco IOS Devices* —
  https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html
- Extreme Networks, *SA-2026-233 (EXOS JSON-RPC)* —
  https://extreme-networks.my.site.com/ExtrArticleDetail?an=000140004
- MikroTik, *RouterOS IP/Services* —
  https://manual.mikrotik.com/docs/cli-reference/ip/service.md
- NVD, CVE-2018-0171 (Smart Install), CVE-2018-14847 (Winbox) —
  https://nvd.nist.gov/vuln/detail/CVE-2018-14847
- CISA, Known Exploited Vulnerabilities catalog —
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
