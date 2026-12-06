---
name: printer-mfp
phase: attack
description: identify a printer or MFP across HP/Xerox/Canon/Ricoh/Brother/Kyocera, then read the EWS and try the documented default only
requires: [port:631]
tools: [net_scan, http_probe, web_scan, web_surface, content_discovery, snmp_probe, upnp_probe, vuln_scan, web_crack, web_login, cve_lookup, exploit_search]
noise: low
blast_radius: medium
---

# Attack — printer / MFP

A printer is a server with a paper tray: embedded Linux, an unpatched web
admin, SNMP, an IPP queue and a disk full of other people's documents. It is
outside the patch cycle, outside the asset inventory, and almost always on the
flat LAN. The goal is identity and configuration, not paper.

Companion notes: `kb/appliances/printer-mfp.md`,
`kb/appliances/appliance-credentials.md`.

## What tells you it is a printer

| signal | meaning |
|---|---|
| 631/tcp answers IPP | CUPS/IPP front end |
| 9100/tcp open | raw PJL/PostScript port |
| 515/tcp open | LPD |
| 161/udp `sysDescr` names HP, Xerox, Canon, Ricoh, Brother, Kyocera | SNMP identity |
| mDNS `_ipp._tcp`, `_printer._tcp`, `_pdl-datastream._tcp` | Bonjour advertising |
| 80/443 EWS with a job queue / supplies page | embedded admin |
| 1900/udp `urn:schemas-upnp-org:device:Printer` | UPnP identity |

## Decision tree

```
Is 631 or 9100 answering?
├── 9100 -> PJL INFO ID / STATUS / CONFIG only
├── 631  -> IPP Get-Printer-Attributes (no Get-Jobs)
├── 80/443 -> EWS: unauthenticated status page first
├── 161  -> SNMP identity: model, serial, page count, contact
└── all  -> one serial/default attempt, then stop
```

## Enumerate by protocol (read-only)

**PJL on 9100.** `printf '@PJL INFO ID\r\n@PJL INFO STATUS\r\n@PJL INFO
CONFIG\r\n\f' | nc -w4 TARGET 9100`. Returns model, firmware, tray and error
state. Never send `@PJL DEFAULT`, `@PJL RESET`, `@PJL FSQUERY` or
`@PJL ENTER LANGUAGE`.

**IPP on 631.** `ipptool -tv ipp://TARGET/ipp/print
get-printer-attributes.test` returns `printer-make-and-model`,
`printer-firmware-string`, supported formats and queue state. Do not run
`Get-Jobs` on a production printer unless the operator wants the privacy
finding; the job names are other people's data.

**SNMP on 161.** `snmp_probe(target, depth=identity)` returns `sysDescr`,
model, serial, page count, contact and location. On some HP devices the
address book is readable — that is the valuable SNMP read. Never `set` an OID.

**EWS on 80/443.** Read the unauthenticated status pages before touching the
login. They commonly print model, serial, firmware, network config, SMTP and
the scan-to-folder SMB path. That page is a finding even if the login never
falls. Vendor families: HP Embedded Web Server, Xerox CentreWare, Canon Remote
UI, Ricoh Web Image Monitor, Brother Web Based Management, Kyocera Command
Center.

## Default credentials

Read the vendor guide for the exact model; there is no safe universal pair.
Verified patterns: Xerox `1111` or the serial; Brother `initpass` or the `Pwd`
label; Ricoh `000000`; some Kyocera models `admin00`. HP/Canon/Konica defaults
are model-specific.

Order of attempts:

1. The serial, if SNMP/UPnP/the status page gave one — one explicit
   `web_login`.
2. Up to two vendor defaults through `web_crack(max_attempts=2)`.

Three attempts total. If the UI returns a lock message, stop; more posts extend
the lock and staff can see it.

## CVEs

- `vuln_scan(target, tags="printer,ipp,hp,xerox,canon,ricoh,brother,kyocera")`
  for version-matched candidates.
- `cve_lookup(product=MODEL)` once the model is known; `exploit_search(MODEL)`
  for the local mirror.
- The 2024 CUPS chain (CVE-2024-47176 and friends) matters when the appliance
  is a Linux print server, not when it is printer firmware.

## What an admin session is worth

1. Stored print jobs / job storage — held documents with names on them.
2. Address book / LDAP settings — a directory bind account.
3. Scan-to-folder / SMB configuration — a domain credential and share path.
4. Firmware and config — read as evidence; changing it is out of bounds.

## Success facts

`device:model`, `device:vendor`, `device:serial`, `web:ui`, `credential:web`,
`access:admin`, and a recorded job-name list. A blank-password EWS is
`access:admin`; record it and stop probing.

## Rules

- Never print a test page on a production printer.
- Never retrieve a stored document beyond confirming the job name is visible.
- Never purge, cancel or reorder the queue.
- Never flash firmware, restore a config, format the disk or reset NVRAM.
- Never change scan-to-email/SMB/LDAP settings.
- No persistence: no new users, no scheduled jobs, no SNMP write.
