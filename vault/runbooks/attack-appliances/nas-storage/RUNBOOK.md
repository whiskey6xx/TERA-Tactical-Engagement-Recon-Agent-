---
name: nas-storage
phase: attack
description: identify Synology/QNAP/TrueNAS/WD and SAN storage, enumerate SMB/NFS/iSCSI exports read-only, and check setup state before any credential
requires: [port:445]
tools: [net_scan, smb_enum, service_probe, http_probe, web_surface, content_discovery, vuln_scan, web_crack, web_login, validate_access, cve_lookup]
noise: low
blast_radius: medium
---

# Attack — NAS / SAN storage

A NAS is a file server with a management UI, SMB/NFS exports, snapshots and an
app store. A SAN adds iSCSI or Fibre Channel block exports. The management
surface holds the local administrator, the AD join credential, backup targets
and every share ACL. The data plane is read-only to enumerate, but a share
listing is already a finding.

Companion note: `kb/appliances/nas-san.md`.

## What tells you it is a NAS

| signal | meaning |
|---|---|
| 5000/5001 open, DSM login page | Synology DSM |
| 8080/443 open, QNAP title | QNAP QTS |
| 80/443 open, TrueNAS title | TrueNAS |
| 445 open, SMB server string | SMB file server |
| 2049 open, NFS export table | NFS server |
| 3260 open | iSCSI target portal |
| 873 open, rsync module list | rsync daemon |
| 2375/2376 open | Docker API on a NAS |

## Decision tree

```
Is 445 or 2049 open?
├── SMB: list shares, OS string, signing, guest access
├── NFS: showmount -e; no_root_squash / wide client is the finding
├── iSCSI 3260: SendTargets discovery only
├── web 5000/5001/8080: platform + activation state
├── SSH 22: enabled on many NAS; credential path, not a file path
└── success -> share:smb / share:nfs / service:nfs / device:model
```

## Safe enumeration

**SMB.** `smb_enum(target, mode=quick)` and
`smbclient -L //TARGET/ -N -m SMB3` list shares and the server OS string. A
null session that lists shares is a finding. Do not write, delete or mount a
share read-write.

**NFS.** `service_probe(target, port=2049)` runs `showmount -e` and returns the
export table. An export with `no_root_squash`, or a `*` client, is the finding.
Do not mount the export, and never mount it read-write.

**iSCSI.** Discovery only: `iscsiadm -m discovery -t sendtargets -p TARGET` or
the `iscsi-info` NSE script. Do not log in to a target, do not mount a LUN, do
not format anything.

**Web.** The DSM API version query
`/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth`
answers without authentication and names the platform. The QTS login page and
the TrueNAS title do the same. Read the login page for the version string.

## Defaults and setup state

Current DSM, QTS and TrueNAS require the installer to set a strong admin
password; there is no universal current default. A device that still offers
"create admin" or a first-run wizard is unclaimed: anyone on the LAN can take
it. Record that as a deployment finding.

Older firmware is the exception. Check the model's setup guide rather than a
generic pair, and prefer a serial or label password if the vendor documents
one.

Credential budget: one explicit `web_login` (serial/default) plus at most two
`web_crack` attempts. DSM Auto Block and QTS access protection block the source
IP after repeated failures. A separate `validate_access` guest/blank SMB check
is one explicit validation, not part of the web budget.

## CVEs

- QNAP CVE-2021-28799 — hardcoded credentials, used by Qlocker/DeadBolt.
- QNAP CVE-2022-27596 — SQL injection leading to RCE (QSA-23-01).
- Synology Drive Server CVE-2024-50630 — auth bypass that can yield admin
  credentials; Synology Media Server CVE-2024-4464 — authorization bypass.
- `vuln_scan(target, tags="synology,qnap,truenas,freenas,smb,nfs,iscsi,san")`
  and `cve_lookup` with the DSM/QTS version.

## What a management session is worth

1. Local admin and the AD join credential.
2. Every share ACL and the backup target configuration.
3. Snapshot/versioning configuration; do not delete or restore.
4. App store (Docker/VMs) credentials and environment variables.

## Success facts

`device:model`, `device:vendor`, `share:smb`, `share:nfs`, `service:nfs`,
`web:ui`, `credential:web`, `access:admin`.

## Rules

- No share writes, no file deletion, no `put`/`del`.
- No NFS or iSCSI mount; no LUN format.
- No snapshot delete, no restore, no RAID/volume change.
- No firmware update, no factory reset.
- Do not start or stop containers/VMs on the NAS.
