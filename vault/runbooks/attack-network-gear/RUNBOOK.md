---
name: attack-network-gear
phase: attack
description: get administrative access to a switch, firewall or AP
requires: []
tools: [cred_test, http_probe, web_crack, snmp_probe, vuln_scan, exploit_search, run_command]
noise: medium
blast_radius: high
---

# Attack — enterprise network gear

Firewalls, controllers and access points; switches have their own runbook
(`attack-switch`). The rule here is that the device runs the network, so the
blast radius is a building. Everything is read-only assessment: identity,
topology, exposure, firmware. If a step could drop a link, it is a no.

## What tells you it is network gear

| signal | meaning |
|---|---|
| 161/udp answers | SNMP; the identity lives here |
| `sysDescr` contains `Cisco IOS`, `Junos`, `FortiGate`, `ArubaOS`, `PAN-OS` | vendor and model |
| 22/tcp with `SSH-2.0-Cisco-1.25` or `SSH-2.0-JUNOS` | management SSH |
| 23/tcp open | telnet admin — a finding on its own |
| 443 with a management cert CN | appliance; the CN often names the model |
| 830/tcp | NETCONF over SSH (Junos) |
| `upnp_probe` gives a model + serial | SOHO-class device, use `attack-router` |

## Decision tree

```
Does 161/udp answer?
├── no  -> read banners: SSH version string, TLS cert CN, HTTP title
└── yes
    ├── identity: sysDescr, sysName, sysLocation, sysContact
    ├── interfaces + LLDP/CDP neighbours -> the topology, without scanning
    ├── VLAN table -> segment names (MGMT, PCI, VOICE, GUEST)
    ├── private community reads -> config access; record, never write
    └── vendor + firmware -> vuln_scan, check only
```

## SNMP: read everything, write nothing

`snmp_probe depth=identity` gives `sysDescr` (vendor, model, firmware),
`sysName` (the real hostname) and `sysLocation` (a physical location — an asset
inventory would pay for this). Then interfaces, neighbours and VLANs.

A **write** community that reads (`private`, `write`, or a custom string) means
the running config is readable and writable through SNMP. That is
administrative access without a password. Record it as a critical finding with
the community string as evidence. Do not set a single OID: an SNMP write can
reconfigure an interface or a VLAN and drop every port on the device.

`attack-switch` covers the switch-specific walks (MAC table, ARP, per-port
states). This page is the generic gear version: firewalls, WLCs, APs.

## SSH and telnet defaults

- `cred_test(target, service="ssh")` — one pass: `cisco`/`cisco`,
  `admin`/`admin`, `admin`/blank, `manager`/`manager`, `admin`/`password`.
- **Telnet 23 open is a finding** even if you do not log in: cleartext admin
  over the LAN.
- AAA lockout is shared with the engineers who manage the device. One attempt
  per account, then stop and record.

## Web management

`http_probe` 443, read the certificate CN and the HTML title, and note whether
the UI is reachable from the assessment host at all. A management UI on the
same VLAN as user workstations is a segmentation finding. Do not attempt to
change settings from the UI.

Config backup endpoints are worth a read, not a write: some appliances expose
`/backup`, `/config`, or a `download running-config` endpoint that is weaker
than the login. A readable config means local users, RADIUS secrets and SNMP
communities — record it as evidence.

## Vendor notes

- **Cisco IOS/IOS-XE** — SSH or SNMP read; the enable secret is in the config
  if you can read it (`show running-config` is post-ex). NX-OS lives on 22/443.
- **Juniper Junos** — 830 NETCONF, SSH; `show configuration` is the prize.
- **FortiGate** — 443 admin; old builds shipped `admin`/blank.
- **Aruba/HPE** — web UI and SSH; some ProCurve builds ship no password.
- **Palo Alto PAN-OS** — 443 management; version in the login page footer.
- **pfSense/OPNsense** — 443, version on the login page; default
  `admin`/`pfsense`.

## What admin access is worth (and why you stop)

The running config is the single most valuable artefact: local users, SNMP
communities, RADIUS/TACACS secrets, syslog targets, and other trusted hosts.
Reading it is `postex-network-gear`. In the attack phase you stop at the
credential and the finding.

## Rules

- **No SNMP writes.** Read-only walks only; a write OID can reconfigure the
  device.
- **Never** `reload`, `write memory`, `erase startup-config`, `shutdown`, or
  change an ACL, route, VLAN or interface.
- One credential attempt per account. AAA lockout locks out real engineers.
- `vuln_scan` check-only against network gear: a crash is a site outage.
- Do not flash firmware, do not change management access, do not create users.
- One device at a time, and stop if it is clearly production infrastructure.
- No persistence and no anti-forensics. The evidence is the credential and the
  config, not a foothold.

## Workflows

- `ssh-defaults` — management access, one attempt per account
- `snmp-write` — read a write community without writing to it
