---
name: attack-printer
phase: attack
description: open a printer's web admin and read what it stores, without printing
requires: [port:631]
tools: [http_probe, web_crack, content_discovery, snmp_probe, upnp_probe, run_command, validate_access]
noise: low
blast_radius: medium
---

# Attack — printer

A printer is a server with a paper tray: embedded Linux, an unpatched web
admin, SNMP, an IPP queue, and a hard disk full of other people's documents. It
is rarely in the patch cycle, rarely in the asset inventory, and almost always
on the flat LAN.

## What tells you it is a printer

| signal | meaning |
|---|---|
| 631/tcp IPP answers | CUPS/IPP front end |
| 9100/tcp open | raw PJL/PostScript port |
| 515/tcp open | LPD |
| 161/udp `sysDescr` with `HP`, `Xerox`, `Canon`, `Ricoh`, `Brother` | SNMP identity |
| mDNS `_ipp._tcp`, `_printer._tcp`, `_pdl-datastream._tcp` | Bonjour advertising |
| web UI on 80/443 with a printer logo and a job queue | embedded admin |
| 1900/udp `urn:schemas-upnp-org:device:Printer` | UPnP |

## Decision tree

```
Is 631 or 9100 answering?
├── 631 -> IPP: read attributes and the job queue first
├── 9100 -> PJL: @PJL INFO ID / STATUS / CONFIG only
├── 80/443 -> web admin: snapshot the pages, then defaults
├── 161 -> SNMP: model, serial, contact, sometimes address book
└── all     -> web_crack defaults (max 3), then validate_access
```

## IPP on 631 — read the queue, do not submit

Read-only operations are the whole value:

```
Get-Printer-Attributes     model, firmware, serial, supported formats
Get-Jobs                   queued jobs: names, owners, document titles
Get-Printer-Description    location, admin contact, DNS-SD name
```

`ipptool` (part of CUPS) speaks it directly:
`ipptool -tv ipp://TARGET/ipp/print get-attributes.test`.
Do **not** call `Submit-Job`, `Cancel-Job` or `Purge-Jobs` on a production
printer: submitting prints paper, cancelling destroys someone's document, and
purging wipes the queue.

## PJL on 9100 — INFO only

A raw connection to 9100 accepts PJL. The read-only commands are:

```
@PJL INFO ID          model, firmware
@PJL INFO STATUS      error and paper state
@PJL INFO CONFIG      trays, memory, disks
@PJL FSDIRLIST NAME="0:/" ENTRY=1  list stored files, only if filesystem access is enabled
```

Never send `@PJL ENTER LANGUAGE`, `@PJL FSQUERY`, `@PJL DEFAULT`, or any
`@PJL RESET`/NVRAM command. Those change state or erase configuration.

## Web admin and default credentials

HP Embedded Web Server, Xerox CentreWare, Konica Minolta PageScope, Ricoh
Web Image Monitor, Canon Remote UI, Brother Web Based Management. The
vendors' own setup guides document the defaults; common ones are `admin` with a
blank password, `admin`/`admin`, `admin`/`1111` (Xerox), `admin`/`12345678`
(Konica Minolta). Try **three**, then stop — printer logins lock and the
lockout is visible to staff.

What an admin session is worth, in order:

1. **Stored print jobs / job storage** — held documents with names on them.
2. **Address book / LDAP settings** — a directory bind account and password.
3. **Scan-to-folder / SMB configuration** — a domain credential and a share path.
4. **Firmware and config** — read as evidence; changing it is the no.

## SNMP tells you the rest

`public` on 161 gives `sysDescr`, model, serial, firmware, page count, contact
and location. Some HP printers expose address-book objects; that is the
juiciest SNMP read on a printer. Do not `set` any OID.

## Success facts

`device:model`, `device:serial`, `credential:web`, `access:admin`, and a
printed-down job list. A readable web admin with a blank password is
`access:admin` — record it and stop probing.

## Read the config page before trying credentials

Unauthenticated vendor status pages (`/hp/device/DeviceInformation`,
`/status`, `/general/status.html`, `/web/guest/...`, `/cgi-bin/dynamic/...`)
often print:

- model, serial, firmware, page count;
- network config, including the Wi-Fi PSK on some models;
- SMTP server and the address-book/LDAP bind account;
- the scan-to-folder SMB path and its username.

Read them before touching the login. That page is a finding even if the
credentials never fall.

## Rules

- **Never print a test page on a production printer** unless the operator
  approves it in writing. It burns paper and toner and announces you.
- **Never retrieve or download a stored document** beyond confirming the job
  name is visible — the content is other people's data. Retrieval needs
  operator approval.
- Never purge, cancel or reorder the queue.
- Never flash firmware, restore a config, format the disk, or reset NVRAM.
- Never change scan-to-email/SMB/LDAP settings.
- No persistence: no new users, no scheduled jobs, no SNMP write.

## Workflows

- `identify` — IPP/PJL/SNMP fingerprint and queue read
- `admin` — web surface and capped default credentials
