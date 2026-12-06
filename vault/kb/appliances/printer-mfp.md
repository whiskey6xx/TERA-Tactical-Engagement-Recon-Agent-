---
type: kb
title: "Appliance KB — printers and MFPs"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, printer, mfp, ipp, pjl]
---

# Printers and MFPs

A printer is a small Linux server with a paper tray: a web admin, an IPP
stack, a raw port, SNMP, and often a disk full of other people's documents. It
is usually outside the patch cycle and outside the asset inventory, which is
why it is worth identifying carefully rather than treating it as a web box that
happens to have port 631.

## Summary

- Read 631/IPP attributes, 9100/PJL `INFO`, 161/SNMP and the EWS status page;
  never submit, cancel or purge a job.
- Fingerprint model and firmware from PJL `INFO ID`, IPP
  `printer-make-and-model`, SNMP `sysDescr`, and the EWS `/hp/device/...`,
  `/properties/...`, `/web/guest/...` pages.
- There is no universal default password. Xerox documents `1111` or the device
  serial; Brother `initpass` or the `Pwd` label; Ricoh `000000`; some Kyocera
  models `admin00`. Check the vendor guide for the model, not a generic list.
- Cap credential attempts at three. Printer EWS accounts lock and the lock is
  visible to staff.

## Ports and management interfaces

| port | service | what it gives |
|---|---|---|
| 631/tcp | IPP | attributes, queues, supported formats, serial |
| 9100/tcp | raw / PJL | `@PJL INFO ID`, `STATUS`, `CONFIG` unauthenticated |
| 515/tcp | LPD | legacy queue; banner and queue name |
| 161/udp | SNMP | model, serial, page count, contact, address book on some HP |
| 80/443/tcp | embedded web server | status pages, admin login, config, address book |
| 1900/udp | UPnP | device description, model, serial |
| 5353/udp | mDNS | `_ipp._tcp`, `_printer._tcp`, `_pdl-datastream._tcp` |

IPP is defined by [RFC 8010](https://www.rfc-editor.org/rfc/rfc8010.html) and
[RFC 8011](https://www.rfc-editor.org/rfc/rfc8011.html). PJL is HP's job
language; the read-only commands are `INFO ID`, `INFO STATUS` and `INFO
CONFIG`. Do not send `@PJL DEFAULT`, `@PJL RESET`, `@PJL FSQUERY` or
`@PJL ENTER LANGUAGE` — those change or erase configuration.

## Version fingerprinting

1. **PJL** — `printf '@PJL INFO ID\r\n' | nc -w4 TARGET 9100` returns the model
   and firmware string on most devices.
2. **IPP** — `ipptool -tv ipp://TARGET/ipp/print get-printer-attributes.test`
   returns `printer-make-and-model`, `printer-info`, `printer-firmware-string`,
   `printer-device-id` and the queue state.
3. **SNMP** — `sysDescr`, `sysName`, `sysObjectID`, and `hrDeviceDescr` name
   the family; HP's address-book objects are sensitive if readable.
4. **EWS** — the title and a handful of unauthenticated pages typically print
   model, serial, firmware and network config. The page is a finding even if
   the login never falls.

## Default credential policy

Vendors have moved away from one shared password, and a modern device may
force a password at first boot. The documented patterns that remain useful:

| vendor | documented default | source |
|---|---|---|
| Xerox | `1111`, or the device serial | [Xerox EC7836/EC7856 guide](https://download.support.xerox.com/pub/docs/EC7836_EC7856/userdocs/any-os/en_GB/ec7836_ec7856_sag_en-us.pdf) |
| Brother | `initpass`, or the `Pwd` value on the label | [Brother FAQ 00002496](https://origin.supportbrothercom.brother.co.jp/g/b/sp/faqend.aspx?c=za&lang=en&prod=mfc8510dn_eu_as_cn&faqid=faq00002496_002) |
| Ricoh | `000000` | [Ricoh Answer 172734](https://ricoh-sa-en.custhelp.com/app/answers/detail/a_id/172734) |
| Kyocera | `admin00` on some models | [Kyocera Command Center guide](https://www.kyoceradocumentsolutions.us/content/download-center-americas/us/documents/user-guides/CommandCenterENOGR6_5_2012_7_pdf.download.pdf) |

HP, Canon and Konica Minolta defaults are model- and firmware-specific; read
the setup guide for the exact model instead of assuming `admin/admin`. Where a
serial is visible from SNMP, UPnP or the status page, try that once before a
generic default, because serial-as-password is a documented pattern on several
MFP families.

## Well-documented CVEs

| CVE | product | why it matters |
|---|---|---|
| [CVE-2024-47176](https://nvd.nist.gov/vuln/detail/CVE-2024-47176) | CUPS `cups-browsed` | part of the 2024 CUPS chain (with CVE-2024-47076, CVE-2024-47175, CVE-2024-47177): a malicious IPP advertisement can lead to code execution on the print server. Relevant when the appliance is a Linux print server, not the printer firmware itself. |
| [CVE-2024-47175](https://nvd.nist.gov/vuln/detail/CVE-2024-47175) | libppd | PPD injection used in the same chain. |

Printer-firmware CVEs are model-specific. Feed the exact model and firmware
into `cve_lookup` rather than relying on a class-level list; a candidate is not
a finding until `vuln_scan` or a read-only check confirms it.

## Safe checks

- Read the job *queue* but do not submit, cancel or purge. Job names are a
  privacy finding; the document content is not yours to retrieve.
- PJL `INFO` only. No NVRAM, no firmware, no default settings.
- EWS: GET only. Do not change scan-to-SMB/LDAP, do not add a user, do not
  restore a config.
- Do not print a test page on a production device.

## Lockout

Treat three failures as the ceiling. If the UI returns a lock message, stop and
record it; more posts extend the lock. Prefer the serial or label password over
a wordlist, and use `web_login` for one explicit pair rather than a loop.
