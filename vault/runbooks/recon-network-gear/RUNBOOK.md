---
name: recon-network-gear
phase: recon
description: identify switches, firewalls and APs and map the topology
requires: []
tools: [snmp_probe, net_scan, http_probe, cred_test]
noise: low
blast_radius: low
---

# Recon - network gear

Switches, firewalls and APs rarely speak HTTP well but they almost always speak
SNMP, and SNMP is where the identity lives.

## Order

```
1. ports        -> net_scan depth=ports (161/udp, 22, 23, 443, 830)
2. SNMP identity -> snmp_probe depth=identity
3. interfaces    -> snmp_probe depth=interfaces
4. neighbours    -> snmp_probe depth=neighbours  (LLDP/CDP)
5. VLANs         -> snmp_probe depth=vlan
```

## What each step gives you

- **identity**: `sysDescr` carries the exact model and firmware version, which is
  what you need for CVE lookup. `sysName` is usually the device's real hostname,
  and `sysLocation` is often a physical location - both are the kind of detail
  an asset inventory would love to have.
- **interfaces**: every port and its state. A port that is `up` with no traffic
  is interesting; a port that is `down` is not.
- **neighbours**: the LLDP/CDP table names the *other* devices. This is how you
  walk the topology without scanning - each switch tells you what it is plugged
  into.
- **vlan**: VLAN names leak purpose (`MGMT`, `PCI`, `VOICE`, `GUEST`).

## Read-only community found?

That is a finding, not a foothold. Record it, then move to `attack-network-gear`.
Do not write to the device - a bad SNMP write can reconfigure a switch.
