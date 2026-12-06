---
type: kb
title: Appliance classes — printers, cameras, NAS, BMC, hypervisors, load balancers
tags: [printers, cameras, nas, bmc, hypervisor, load-balancer, defaults]
created: 2026-12-06T00:36:55-0500
---

# Appliance classes

"Default install" is a property of a class, not of a product. Each class ships
with a predictable set of services, a predictable management story, a
predictable default, and one action that must never be taken. Learn the class
and most of the work is already done.

The universal first pass is the same: identify → read the class table → one
credential attempt → one check-only CVE test → stop. What changes is the prize
and the blast radius.

## Class table

| class | telling services | default install | identity | first door | never |
|---|---|---|---|---|---|
| **printer** | 631/IPP, 9100/raw, 515/LPD, 161/SNMP, 80/443 EWS | Web admin with a device PIN or blank password; SNMP `public`; no auth on 9100 | `sysDescr`, IPP attributes, page title | EWS login, SNMP identity | print a job that isn't a test page; change paper/tray |
| **camera** | 554/RTSP, 80/443, 8000/8899 (ONVIF), 3702/udp WS-Discovery | `admin`/`12345` or set at first boot; anonymous RTSP streams common | ONVIF `GetDeviceInformation` | ONVIF/RTSP read, EWS login | pan/tilt/firmware actions; delete recordings |
| **NAS** | 445/139, 5000-5001 (Synology DSM), 8080 (QNAP), 22, 111/2049 NFS, 3260 iSCSI | `admin`/blank on older builds; guest shares; first-boot forces a password on current releases | login page, SMB negotiate | SMB share list, DSM/QTS login | delete, encrypt, snapshot or restore anything |
| **BMC** | 623/udp IPMI, 80/443 (iDRAC/iLO/Supermicro), 5900 KVM | `root`/`calvin` (iDRAC), `ADMIN`/`ADMIN` (Supermicro IPMI), PIN on tag (iLO) | web UI banner, IPMI `Get Device ID` | read power state, read FRU/serial | **power off/reset**, virtual media mount, firmware |
| **hypervisor** | ESXi 443/902, vCenter 443/5480, Proxmox 8006 | `root` with a password set at install; vCenter SSO | login page, API `/sdk`, `/rest` | host client login, API version | power off a VM, snapshot revert, datastore delete |
| **load balancer** | 443/22, management UI, iControl REST | admin with a set password; older F5 `admin`/`admin` | cert CN, UI footer, `/mgmt/shared/echo` | config read (pools, members, certs) | take a pool member offline, change a VIP |

## 1. Printers

A printer is a general-purpose computer with paper. It runs an embedded OS, an
HTTP server, SNMP, and often an LDAP client for the address book.

What is worth taking:

- **address book / LDAP bind credentials** — printers authenticate to AD to
  look up users; those credentials are often a service account;
- **scan-to-email / scan-to-SMB settings** — SMTP creds, share creds;
- **stored print jobs** — documents;
- **firmware version** — printers are rarely patched.

The classic protocol surfaces: **PJL** (HP, port 9100) can change settings and
read the file system on some models; **PostScript** can be abused for file
access; **IPP** (`631`) exposes a job and attribute API. The CUPS chain
(CVE-2024-47176 in `cups-browsed`, with CVE-2024-47076/47175/47177) showed that
even the print *client* stack is remotely reachable — relevant when the target
is a Linux print server rather than the printer.

Proof of access: the device's own status page (serial, firmware, counters)
rendered without a login, or an authenticated settings page. A printed test page
is proof too, but it is a physical side effect — ask before.

## 2. Cameras

Cameras are the most commonly exposed device class on the internet and the least
patched. The default install is:

- `admin` with a weak or device-set password, or no auth on the RTSP stream;
- ONVIF on 80/8899 with `GetDeviceInformation` answering unauthenticated on
  many builds (model, firmware, serial — full identity);
- WS-Discovery on 3702/udp announcing the device.

Tells: `Server: webs` or `Hikvision-Webs`, `/ISAPI/`, `/onvif/device_service`,
`/doc/page/login.asp`. Hikvision CVE-2021-36260 is a pre-auth command injection
in the web server; Dahua CVE-2021-33044/CVE-2021-33045 are authentication
bypasses. Both are KEV-listed shapes: exploited in the wild for botnets.

Proof of access: a snapshot JPEG or an RTSP stream read **without**
credentials, or the authenticated config page. Do not touch PTZ, recordings, or
firmware — a camera that stops recording is a physical-security incident.

## 3. NAS

The NAS is where the data is, which makes it the highest-impact and
highest-risk class. Ransomware crews target exactly these (QNAP Deadbolt, WD
My Book Live mass wipe via CVE-2018-18472). "Read a file listing" is the ceiling;
anything that writes is out.

Default install:

- Synology DSM 5000/5001, QNAP QTS 8080/443, TrueNAS 80/443;
- SMB with guest access often enabled, NFS exports world-readable;
- `admin`/blank historically, forced password on current builds;
- SSH disabled by default on DSM but frequently enabled by admins.

The win is **unauthenticated or guest-readable shares** and **export lists**,
not admin. NFS `showmount -e` and an SMB share enumeration are read-only and
tell you whether the data is exposed. A world-readable backup share is a
critical finding with no exploitation at all.

Proof: a directory listing and one file's first bytes. Not a download of
personal data — the listing is enough for the report.

## 4. BMC / IPMI

The baseboard management controller is a computer inside the computer with
access to power, console, virtual media *and* the host's memory bus. It is
usually on the management VLAN and usually forgotten.

Default install:

- IPMI 2.0 on 623/udp with **cipher zero** enabled (CVE-2013-4786) → password
  hash disclosure, crackable offline;
- web UI on 443 with `root`/`calvin` (Dell iDRAC), `ADMIN`/`ADMIN` (Supermicro),
  a factory PIN on the tag (HPE iLO);
- older iLO 4 with CVE-2017-12542 (auth bypass, CVSS 9.8).

The critical line: **a BMC can power off the server.** Reading power state, FRU,
serial and event log is assessment. Power actions, virtual media, and firmware
are destructive and out of scope.

Proof: the BMC web UI showing host power state and serial, or IPMI
`Get Device ID` output. Record the serial — that is asset identity.

## 5. Hypervisors

ESXi and vCenter concentrate every VM's data and every host's credentials.

Default install:

- ESXi 443 (host client) + 902; root password set at install; SSH off;
- vCenter 443 + 5480 (VAMI); SSO;
- Proxmox 8006 with PAM realm.

CVE shapes: CVE-2021-21974 (OpenSLP, used by ESXiArgs ransomware), vCenter
CVE-2021-21985/21972, CVE-2023-34048 (DCERPC). The pattern is that vCenter's
management services are internet-reachable more often than anyone believes.

Proof of access: the VM inventory or host summary page. Never power off, never
revert a snapshot, never delete a datastore — each is an outage with data loss
potential.

## 6. Load balancers

A load balancer holds the **map of the application tier**: pool members, health
checks, TLS keys, sometimes session tables. F5 BIG-IP has two of the most
exploited appliance CVEs of the decade: CVE-2020-5902 (TM UI RCE) and
CVE-2022-1388 (iControl REST auth bypass).

Default install: management UI on 443 (often the same port as the VIP — a
finding), REST at `/mgmt/shared/`, `admin` with a set password.

Proof: `/mgmt/shared/echo` or the pool/member list. Do not disable a member,
change a VIP, or touch a certificate — that is the production traffic path.

## 7. Cross-class rules

| rule | why |
|---|---|
| identify class → read one table → one attempt | the class table is the plan |
| SNMP identity first on any appliance | cheapest full identity |
| one credential attempt per account | lockout is shared with staff |
| check-only CVE pass | appliance crashes are outages |
| read the config/data listing, never the data | report needs proof, not content |
| no firmware, no users, no power, no delete | irreversible class of action |
| the finding is often "exposed with no auth" | no exploitation needed |

## 8. Do this next

1. Classify from the class table's "telling services".
2. Pull identity from the class's own source (IPP attributes, ONVIF, FRU,
   hypervisor API) — it is more reliable than an HTTP title.
3. Test the one unauthenticated exposure first (guest share, anonymous RTSP,
   cipher-zero IPMI, unauthenticated API).
4. One credential attempt with the class default.
5. One check-only CVE test for the exact firmware.
6. Record; stop. The class's "never" column is absolute.

## Sources

- RFC 8010/8011, IPP — https://www.rfc-editor.org/rfc/rfc8010
- CUPS CVE-2024-47176 chain — https://nvd.nist.gov/vuln/detail/CVE-2024-47176
- ONVIF Core specification — https://www.onvif.org/profiles/specifications/
- Hikvision CVE-2021-36260 — https://nvd.nist.gov/vuln/detail/CVE-2021-36260
- Dahua CVE-2021-33044 — https://nvd.nist.gov/vuln/detail/CVE-2021-33044
- QNAP CVE-2019-7192 — https://nvd.nist.gov/vuln/detail/CVE-2019-7192
- WD My Book Live CVE-2018-18472 — https://nvd.nist.gov/vuln/detail/CVE-2018-18472
- IPMI cipher zero CVE-2013-4786 — https://nvd.nist.gov/vuln/detail/CVE-2013-4786
- HPE iLO 4 CVE-2017-12542 — https://nvd.nist.gov/vuln/detail/CVE-2017-12542
- ESXi OpenSLP CVE-2021-21974 — https://nvd.nist.gov/vuln/detail/CVE-2021-21974
- vCenter CVE-2023-34048 — https://nvd.nist.gov/vuln/detail/CVE-2023-34048
- F5 CVE-2020-5902 — https://nvd.nist.gov/vuln/detail/CVE-2020-5902
- F5 CVE-2022-1388 — https://nvd.nist.gov/vuln/detail/CVE-2022-1388
- Local: `vault/runbooks/attack-printer`, `attack-camera`, `attack-nas` (class runbooks)
