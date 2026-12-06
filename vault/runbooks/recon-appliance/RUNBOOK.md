---
name: recon-appliance
phase: recon
description: routers, printers, NAS, cameras - the management plane nobody watches
requires: []
tools: [net_scan, snmp_probe, http_probe, web_scan, browse]
noise: low
blast_radius: none
---

# Recon — appliances and IoT

The management plane of a router, printer or NAS is a different attack surface
from a server: old firmware, default credentials, and protocols that were never
meant to face a network. It is also where the lowest effort wins live.

## Decision tree

```
Which services are open on this appliance?
├── 161/udp SNMP        -> snmp_probe (community string = config leak)
├── 9100 / 631 printer  -> printer flow (PJL, IPP)
├── 80/443              -> web_scan, then the vendor's default credentials
├── 23 telnet           -> cred_test service="telnet"
├── 21 ftp              -> cred_test service="ftp"
└── 22 ssh              -> cred_test service="ssh"
```

## Rules

- Appliance default credentials are the single highest-yield check. Do it before
  anything clever.
- SNMP read access is a finding on its own: it leaks model, firmware, sometimes
  the whole running config.
- Never change appliance settings. Read only. A router reset takes a home offline.
- Printers: port 9100 is PJL. Do not send print jobs; read status only.

## Workflows

- `snmp` — community strings and what they leak
- `printer` — PJL and IPP on ports 9100 / 631
