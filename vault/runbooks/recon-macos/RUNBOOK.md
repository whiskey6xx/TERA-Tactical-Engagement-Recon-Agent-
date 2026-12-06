---
name: recon-macos
phase: recon
description: recognise a Mac and find its open services without scanning it
requires: []
tools: [mdns_discover, net_scan, smb_enum, cred_test]
noise: low
blast_radius: low
---

# Recon - macOS

Macs announce themselves. Bonjour/mDNS tells you the model, the hostname and
every service it offers, often before you send a single packet to a port.

## Order

```
1. mDNS         -> mdns_discover (the Mac's own announcement)
2. ports        -> net_scan depth=ports
3. SMB (if any) -> smb_enum (macOS ships SMB too)
```

## What identifies a Mac

| record | meaning |
|---|---|
| `_ssh._tcp` | Remote Login is on, port 22 |
| `_rfb._tcp` | Screen Sharing, port 5900 |
| `_afpovertcp._tcp` | AFP, port 548 - Macs only, this is the giveaway |
| `_device-info._tcp` | TXT record with `model=MacBookPro18,3` - the exact hardware |
| `_airplay._tcp` | Apple media, common on Macs and Apple TVs |

`_afpovertcp` and `_device-info` together are conclusive: it is a Mac.

## Ports that matter

| port | service |
|---|---|
| 22 | SSH (Remote Login) |
| 5900 | Screen Sharing / ARD |
| 548 | AFP |
| 445 | SMB |
| 3283 | Apple Remote Desktop |

## Rules

- Read-only. Do not authenticate here.
- Record the model string; it maps to the macOS version range and its CVEs.
