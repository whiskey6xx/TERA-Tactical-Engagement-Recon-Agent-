---
type: kb
title: Host identification ladder — unknown host to vendor, model, firmware
tags: [identification, fingerprinting, recon, confidence, facts]
created: 2026-12-06T00:36:55-0500
---

# Host identification ladder

Identification is a **budget**, not a goal. Every rung costs a probe, adds noise,
and can be repeated cheaply only because the answer is cached as facts. The
question is never "what else can I learn" — it is "what is the cheapest signal
that changes the plan".

A hypothesis a 9B cannot test is noise. So the ladder stops the moment the plan
changes: a vendor opens vendor research, a model narrows the CVE set, a firmware
version decides whether a CVE is even applicable.

## The ladder

Run top to bottom. Stop as soon as the row's "unlocks" is satisfied.

| # | signal | how | what it gives | unlock | noise |
|---|---|---|---|---|---|
| 1 | presence | TCP connect or ICMP (`net_scan depth=discover`) | `host:live` | worth probing at all | none |
| 2 | ports | `net_scan depth=services` | open TCP + UDP services | which surface exists | low |
| 3 | service banners | nmap `-sV` | service, version, CPE, sometimes OS | whether default creds are plausible | low |
| 4 | HTTP | `http_probe`, `web_scan` | `Server`, `X-Powered-By`, title, cookies, favicon | vendor family, UI generation | low |
| 5 | TLS | same probe, cert fields | CN/O/OU, SAN, issuer, self-signed | appliance model, often the literal product name | none |
| 6 | SSH | banner: `SSH-2.0-<software>` | `OpenSSH_8.2p1 Ubuntu-4ubuntu0.5`, `SSH-2.0-Cisco-1.25`, `SSH-2.0-JUNOS` | OS family, vendor, firmware train | none |
| 7 | SNMP | `snmp_probe depth=identity` | `sysDescr`, `sysName`, `sysLocation`, `sysContact` | vendor + model + firmware in one read | low |
| 8 | UPnP | `upnp_probe` | device description XML | consumer model + **serial** + firmware | low |
| 9 | mDNS | `mdns_discover` | service types, TXT records (`model=`, `ty=`) | class (printer, NAS, AirPlay, camera) | none |
| 10 | SMB | `smb_enum` | NetBIOS name, dialect, signing, shares | Windows vs Samba vs appliance | low |
| 11 | MAC/OUI | ARP table, nmap output | manufacturer | weak prior only | none |

`-sV` is not magic: it reads banners and fires probes from `nmap-service-probes`
at version intensity 7 by default (0–9). A `Service Info` line with a CPE is
**evidence**; a guessed `-sV` "likely" is a **prior**.

## Where the identity actually lives

| fact | best source | why it matters |
|---|---|---|
| `device:vendor=` | SNMP `sysObjectID` enterprise OID, TLS issuer/CN, SSH software string, HTML footer | picks the research query |
| `device:model=` | SNMP `sysDescr`, UPnP `<modelName>/<modelNumber>`, TLS CN, login page footer | picks the default-credential table |
| `device:firmware=` | SNMP `sysDescr` tail, UPnP `<firmwareVersion>`, web "About" page, SSH string | decides CVE applicability |
| `device:serial=` | device label, UPnP `<serialNumber>`, ENTITY-MIB `entPhysicalSerialNum` (1.3.6.1.2.1.47.1.1.1.1.11) | serial-derived passwords, asset identity |

Vendor OIDs worth memorising: Cisco `1.3.6.1.4.1.9`, Juniper `2636`, Fortinet
`12356`, Palo Alto `25461`, Aruba `14823`, HP `11`, Dell `674`, Net-SNMP `8072`.
`sysObjectID` maps to a *product line*, not a version — do not read a model from
it.

## Confidence: three words, used strictly

The vault stores asset confidence as `observed` or `confirmed`
(`terranova/tree.py`), and a fact becomes `confirmed` only when a plan's success
condition proves it. Use the same discipline when writing notes:

| level | test | example | may be used for |
|---|---|---|---|
| **confirmed** | two independent signal families agree, or the value is a verbatim string read from the device | SNMP `sysDescr` says `FortiGate-60F v7.0.12` **and** TLS CN is `FG60F` | firing a CVE, choosing a default credential |
| **observed** | one source, unverified | `Server: nginx`, title `Authentication` | choosing the next probe |
| **inferred** | reasoning from shape, not string | "looks like SonicWall from the login page layout" | a hypothesis, never an exploit |
| **contradicted** | a test failed to reproduce | nmap said 7.4, web footer says 7.2.9 | record both; prefer the authenticated page |

Rule: a **version** is only `confirmed` when read from a version-reporting
source (SNMP, UPnP, About page, SSH string) — never from a `Server` header,
which is frequently rewritten by a reverse proxy, a WAF, or a CDN.

## The four traps

1. **The generic title.** `Authentication`, `Login`, `Welcome`, `Web
   Management` are shared by thousands of products. The campaign engine learned
   this the hard way: a title of `Authentication` alone does not identify a
   vendor, which is why `campaign.py` re-runs `http_probe` when no
   `device:vendor=` exists yet. Do not spend a research call on a generic title.
2. **The lying banner.** `Server: Apache` on an appliance is an embedded build;
   `OpenSSH` is often the box's Linux distro, not the appliance. Vendor is
   usually in the *cert* or *page*, not the SSH string.
3. **The CDN/WAF.** If `Server` and cookie names disagree (e.g. `cloudflare` +
   `PHPSESSID`), you are looking at the edge, not the device. Identify the edge,
   then look for a direct management port.
4. **The patched look, the unpatched build.** A build string can be backported;
   vendors ship "7.0.12" with a security patch level appended
   (`7.0.12.M`). NVD ranges often miss this. Prefer the vendor advisory's
   fixed-in version.

## What to record, and when to stop

Record as facts, not prose — the dossier is rendered from facts:

```
device:vendor=<v>      device:model=<m>      device:firmware=<v>
device:serial=<s>      web:title=<t>         tls:selfsigned
service:<name>         port:<n>              snmp:community=<c>
```

Stop identifying when **all** of these hold:

- vendor and model are `confirmed` or strongly `observed` from two families;
- either a firmware version is known, or the class is known well enough that
  version does not change the first door (printer, camera, NAS);
- further probes would not change the *next* action.

If the next action is the same with or without the missing fact, the fact is
not worth a probe. Park it in the dossier as "unknown, not blocking".

## Do this next

1. `net_scan depth=services` once per host; never re-scan.
2. If 161/udp answers → `snmp_probe depth=identity` **before** any web work.
   It is the cheapest full identity in existence.
3. If 80/443 answers → `http_probe` and read cert + title + cookies together;
   run `upnp_probe` when the title is generic.
4. If 22 answers → read the banner string verbatim into a fact.
5. If 445 answers → `smb_enum`; NetBIOS name and dialect are identity.
6. Only then write `device:*` facts and let `research.dossier` pick the subject.
7. If two families disagree, record **both** and downgrade to `observed`; the
   disagreement is itself a finding (proxy, NAT, or fake banner).

## Uncertainty is a valid result

`unknown` is a correct classification (`terranova/profile.py`) and the planner
will not run a class-specific template against it. That is a signal to gather,
not to guess. A guessed class wastes the attempt budget on the wrong door and,
worse, teaches the campaign a false negative.

## Sources

- Nmap service/version detection — https://nmap.org/book/vscan.html
- Nmap service probes and version intensity — https://nmap.org/book/vscan-version-detection.html
- RFC 3418, SNMPv2-MIB (`sysDescr`, `sysObjectID`, `sysName`) — https://www.rfc-editor.org/rfc/rfc3418
- RFC 4133, ENTITY-MIB (serial, model, firmware objects) — https://www.rfc-editor.org/rfc/rfc4133
- RFC 4253 §4.2, SSH identification string — https://www.rfc-editor.org/rfc/rfc4253#section-4.2
- UPnP Device Architecture 2.0 (device description fields) — https://openconnectivity.org/developer/specifications/upnp-resources/upnp/
- RFC 6762 (mDNS) and RFC 6763 (DNS-SD) — https://www.rfc-editor.org/rfc/rfc6763
- IEEE OUI registry — https://standards-oui.ieee.org/
- Local: `terranova/percept.py` (fact vocabulary), `terranova/tree.py` (`observed`/`confirmed`), `terranova/campaign.py::_hypotheses` (the `Authentication` re-probe rule)
