---
name: attack-switch
phase: attack
description: read a managed switch through SNMP and find its management surface
requires: [service:snmp]
tools: [snmp_probe, cred_test, http_probe, vuln_scan, run_command]
noise: low
blast_radius: high
---

# Attack — managed switch

A switch is a boring answer to an interesting question: it already knows every
MAC, every VLAN and every neighbour on the segment. You do not need to scan the
network if you can read the switch. This is the highest value-per-packet target
on a corporate LAN and the one where a single wrong write takes a floor offline.

## What tells you it is a switch

- 161/udp answers; `sysDescr` contains `Cisco IOS`, `Cisco NX-OS`, `Junos`,
  `ArubaOS`, `ProCurve`, `ExtremeXOS`, `Huawei VRP`, `MikroTik RouterOS`.
- 22/tcp SSH banner with a vendor string; 23/tcp telnet on older builds.
- LLDP/CDP neighbours visible from the next device's SNMP.
- Many MAC addresses on one port (uplink) — the shape of a switch.
- Web UI on 443 with a management certificate naming the model.

## Decision tree

```
Does 161/udp answer?
├── no  -> net_scan depth=ports. Then try the web UI / SSH banner.
└── yes
    ├── sysDescr -> vendor, model, firmware     (identity)
    ├── ifDescr + ifOperStatus                  (ports, uplinks)
    ├── dot1qVlanStaticName                     (VLAN names: MGMT, PCI, VOICE)
    ├── dot1dTpFdbAddress + dot1dTpFdbPort      (MAC table -> who is where)
    ├── ipNetToMediaPhysAddress                 (ARP -> IP to MAC)
    ├── public AND private both read?           -> read-only access to all of it
    ├── 23/tcp open, or HTTP admin without TLS  -> management exposure finding
    └── vendor defaults -> cred_test, ONE attempt per account
```

## Read-only SNMP, and nothing else

Communities to try are `public` (read) and `private` (often read too, and on
old kit write). Read the whole management view:

```
sysDescr.0           1.3.6.1.2.1.1.1.0     vendor, model, firmware
sysName.0            1.3.6.1.2.1.1.5.0     the device's real hostname
sysLocation.0        1.3.6.1.2.1.1.6.0     the room it is in
ifDescr / ifOperStatus  1.3.6.1.2.1.2.2    every port and its state
dot1qVlanStaticName  1.3.6.1.2.1.17.7.1.4.1.1   VLAN names and IDs
dot1dTpFdbAddress    1.3.6.1.2.1.17.4.3.1.1      MAC table
dot1dTpFdbPort       1.3.6.1.2.1.17.4.3.1.2      MAC -> bridge port
ipNetToMediaPhysAddress 1.3.6.1.2.1.4.22.1.2     ARP table
```

`snmp_probe depth=identity|interfaces|neighbours|vlan` wraps the first four.
The VLAN names alone are a classification of the whole network: `MGMT` means
there is a management path, `PCI` means scope matters, `VOICE` means phones,
`GUEST` means isolation is supposed to exist.

## The MAC table is an asset inventory

`dot1dTpFdbAddress` plus the OUI is a list of every device on the segment,
including ones no scan would find (sleeping laptops, printers, cameras). Map
MAC to bridge port and you have the physical port each device sits on. That is
a finding in itself: segmentation is not what the diagram says it is.

## Management surface

- **Telnet 23** — cleartext admin. A finding, not a door to knock on.
- **HTTP-only admin** — same.
- **SSH with vendor defaults** — `cred_test` once per account: `cisco`/`cisco`,
  `admin`/`admin`, `admin`/blank, `manager`/`manager`. AAA lockout locks out
  real engineers.
- **Config backup endpoints** — many switches expose `/backup`, TFTP upload of
  the running config, or a `copy running-config tftp:` path behind the UI.
  Reading a config is post-ex, not something to force.

## Walk commands that do the job

```
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1            identity
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.2.2          interfaces + states
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.17.7.1.4.1.1 VLAN names
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.17.4.3.1.1   MAC table
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.4.22.1.2     ARP table
```

`-v2c` only; `-v3` needs a credential you do not have yet. One walk each, then
stop. The `dot1d` table gives every MAC and the bridge port it sits on; combine
it with the ARP table to get IP to MAC to physical port.

## Findings worth recording

1. SNMP readable with `public` (and worse, `private`) — full topology to any
   host on the segment.
2. Telnet or HTTP admin enabled.
3. VLAN names that disclose purpose, or a flat VLAN where the design promised
   segmentation.
4. A MAC table that shows devices no one documented.
5. Firmware at an end-of-support build (`sysDescr` version -> `vuln_scan`).

## Rules

- **Read-only SNMP only.** Never `set` an OID. A bad write reconfigures a
  switch and drops every port.
- **Never** `reload`, `write memory`, `erase startup-config`, `shutdown` an
  interface, or change a VLAN — that is an outage and likely unrecoverable in
  a maintenance window you do not control.
- One attempt per account on SSH/telnet. Lockout is shared with the engineers.
- Do not run `vuln_scan` with exploitation templates against network gear:
  a crash means a broadcast storm's worth of users offline. Check-only.
- No persistence. No local accounts, no TACACS/RADIUS changes, no ACL edits.

## Workflows

- `snmp-enum` — identity through VLANs and MAC table
- `mgmt-surface` — SSH, telnet, web admin, defaults
