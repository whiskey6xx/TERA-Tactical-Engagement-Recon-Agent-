---
type: kb
title: "Appliance KB — NAS, SAN and storage appliances"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, nas, san, synology, qnap, truenas, iscsi]
---

# NAS, SAN and storage appliances

A NAS is a file server with a management UI, SMB/NFS exports, snapshots and
usually a Docker/VM app store. A SAN adds iSCSI or Fibre Channel block
exports. The management surface is the interesting one: it holds the local
administrator, the join-to-AD credential, the backup targets and every share
ACL. The data plane (SMB/NFS/iSCSI) is read-only to enumerate, but a share
listing is already a finding.

## Summary

- Management: Synology DSM 5000/5001, QNAP QTS 8080/443, TrueNAS 80/443,
  Western Digital 80/443.
- Data: SMB 445, NFS 2049, iSCSI 3260, AFP 548, rsync 873, SSH 22, SNMP 161.
- Fingerprint from the DSM/QuTS API version query, the SMB server OS string,
  the web title, and the NFS export table.
- Current DSM/QTS/TrueNAS enforce an installer-set admin password; there is no
  universal current default. Old firmware is the exception, not the rule.
- Never write a share, delete a snapshot, log in to an iSCSI target, or change
  a volume/RAID.

## Ports and management interfaces

| port | service | what it gives |
|---|---|---|
| 5000/5001 | Synology DSM | web UI; 5001 is HTTPS |
| 8080/443 | QNAP QTS | web UI |
| 80/443 | TrueNAS, WD My Cloud | web UI |
| 445/139 | SMB | share list, OS string, signing state |
| 2049 | NFS | export table via `showmount -e` |
| 3260 | iSCSI | target portal and target names |
| 22 | SSH | shell, if enabled |
| 548 | AFP | legacy Mac shares |
| 873 | rsync | module list on some firmware |
| 161/udp | SNMP | model, serial, sometimes share names |

iSCSI is defined by [RFC 7143](https://www.rfc-editor.org/rfc/rfc7143.html).
SMB2/3 is documented in
[MS-SMB2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/).

## Version fingerprinting

1. **DSM API** — `GET https://TARGET:5001/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth`
   answers without authentication and returns the API path and version. A 200
   with JSON is a Synology; a 404 on 5001 with a DSM-style login page is still
   a Synology.
2. **QTS** — `/cgi-bin/authLogin.cgi` and the `QNAP` title identify the
   platform. The QTS version is often printed on the login page or in
   `/cgi-bin/html/login.html`.
3. **SMB** — `smbclient -L //TARGET/ -N -m SMB3` returns the server OS string
   (for example a TrueNAS/FreeBSD or Windows Server string) and the share list.
   `smb_enum` also reports signing and guest access.
4. **NFS** — `showmount -e TARGET` lists exports and their client ACLs. An
   export with `no_root_squash` or a wide `*` client is the finding.
5. **iSCSI** — `iscsiadm -m discovery -t sendtargets -p TARGET` (or the
   `iscsi-info` NSE script) lists target names. Discovery only; never log in
   and never mount a LUN.

## Default credential policy

Current firmware expects the installer to set an administrator password and
often enforces password strength and 2FA. Do not assume a default:

- **Synology DSM** — setup requires a strong admin password; DSM 7 adds 2FA and
  auto-block. Older DSM releases are the ones worth checking against the
  model's setup guide, not a generic pair.
- **QNAP QTS** — setup requires an admin password. QTS also has access
  protection that blocks a source address after repeated failures.
- **TrueNAS** — the root password is set during install; there is no shipped
  default. The web UI uses root or an admin account.
- **Western Digital My Cloud** — the first-run wizard creates the admin
  account; check whether the device is still in wizard state.

A device still in setup mode is a finding: it means anyone on the LAN can claim
the administrator account. Record that instead of trying to log in.

## Well-documented CVEs

| CVE | product | why it matters |
|---|---|---|
| [CVE-2021-28799](https://nvd.nist.gov/vuln/detail/CVE-2021-28799) | QNAP QTS | hardcoded credentials in the HBS/backup component; used by Qlocker and later ransomware. |
| [CVE-2022-27596](https://nvd.nist.gov/vuln/detail/CVE-2022-27596) | QNAP QTS/QuTS hero | SQL injection leading to remote code execution; QNAP advisory [QSA-23-01](https://www.qnap.com/en/security-advisory/qsa-23-01). |
| [CVE-2024-50630](https://nvd.nist.gov/vuln/detail/CVE-2024-50630) | Synology Drive Server | authentication bypass that can yield administrator credentials by omitting auth parameters. |
| [CVE-2024-4464](https://nvd.nist.gov/vuln/detail/CVE-2024-4464) | Synology Media Server | authorization bypass in the streaming service. |

These are package and firmware CVEs, so the DSM/QTS version matters as much as
the model. Feed the version from the API/login page into `cve_lookup`.

## Safe checks

- SMB: list shares and read the OS string. No writes, no `put`, no `del`.
- NFS: `showmount -e` only. Do not mount, and never mount read-write.
- iSCSI: discovery only. Do not log in, do not mount, do not format.
- Web: GET only. Do not create a share, change an ACL, delete a snapshot, or
  start a RAID rebuild.
- Docker/VM app stores on a NAS are a second attack surface; enumerate the
  management port, do not start or stop containers.

## Lockout

DSM Auto Block and QTS access protection block the source IP after repeated
authentication failures, and the block is visible in the UI. Treat three
attempts as the ceiling for the whole class and stop at the first lock message.
An SMB null-session check is a separate, single validation and does not belong
in the same budget as a web login.
