---
name: attack-nas
phase: attack
description: walk a NAS share-first, then try its admin panel, read-only
requires: [service:smb]
tools: [smb_enum, service_probe, http_probe, web_crack, content_discovery, run_command, validate_access]
noise: low
blast_radius: low
---

# Attack — NAS and file server

A NAS is a file server that nobody patched: it holds the backups, the family
photos and the company's only copy of the accounts database. The shares are
usually the way in, and they are usually misconfigured in the same three ways.
Everything here is read-only, because a NAS is the worst possible place to
prove a point by deleting something.

## What tells you it is a NAS

| signal | meaning |
|---|---|
| 445/139 SMB, `dialect: SMB3`, `signing: False` | Samba or a NAS SMB stack |
| 2049 NFS + 111 rpcbind | exports |
| 548 AFP | old Mac-era NAS |
| 80/443 + 5000/5001 | Synology DSM web admin |
| 8080/443 + 8081 | QNAP QTS web admin (branded title) |
| 80/443 with `TrueNAS` title | TrueNAS/FreeNAS |
| mDNS `_smb._tcp`, `_afpovertcp._tcp`, `_adisk._tcp` | it advertises itself |
| 873 rsync banner | an rsync module is exposed |
| 3260 iSCSI | a block target, not a share |

## Decision tree

```
Is 445 open?
├── yes -> smb_enum: signing, dialect, guest, share list
│     ├── empty share list without a credential -> guest access (finding)
│     ├── readable share -> list top level only. That is the finding.
│     └── signing off -> note it, do not relay
├── 2049 open -> NFS: rpcinfo -p, showmount -e
│     ├── export to * or 0.0.0.0/0 -> anyone can mount it
│     ├── no_root_squash -> root on your box is root on the export
│     └── listing only. Never mount read-write.
├── 873 open -> rsync: list modules, then list a module read-only
└── web admin -> web_crack defaults (max 3), then read the UI
```

## SMB first: the three classic misconfigurations

1. **Guest / null sessions.** `smbclient -N -L //TARGET` with no credential.
   A share list that answers without auth is `share:smb`, and read access to a
   share is the finding. Record the share name and one directory level.
2. **Signing disabled.** `smb:signing_off`. It means a relay is *possible*; it
   is reported, not exercised. Relaying needs a coercion primitive and is
   disruptive.
3. **Weak or reused admin credentials.** One credential attempt per account.
   Do not spray a NAS — its lockout is per-account and the admins share it.

## NFS: exports are the quiet door

```
rpcinfo -p TARGET              # what RPC services exist
showmount -e TARGET            # the export list and who it is exported to
```

- `export to 0.0.0.0/0` or `*` — the export is world-mountable. A finding.
- `no_root_squash` — your local root maps to root on the export. `share:nfs_root_squash`.
- Mount **read-only** at most (`mount -o ro,nolock`), list the top level, and
  unmount. Do not write, create, chmod or delete anything on an export. A
  mistaken write to `/` on an export is a data-loss incident.

## Admin panel and backups

Default panels: Synology DSM (`admin`, blank until set), QNAP QTS
(`admin`/`admin`), TrueNAS (`admin` with the password from setup), TerraMaster
(`admin`/`admin`). Three attempts, then stop.

What an admin session is really worth:

- **Backup repositories** — Hyper Backup, Time Machine sparsebundles under
  `_adisk._tcp`, Veeam agents, `@Recycle`, `.snapshot` folders. Backups hold
  credentials for everything they protect and are usually unencrypted.
- **Shared folders and permissions** — a permission map showing what is
  readable by `guest` or `everyone`.
- **Cloud sync (Cloud Station/Cloud Sync/Hybrid Backup Sync)** — a second
  credential pair, often for an external provider.
- **Scheduled tasks** — they often run as root; read the list, change nothing.

## Success facts

`share:smb`, `share:nfs`, `share:nfs_root_squash`, `credential:web`,
`access:admin`, and a documented path to a share. A readable share from an
unauthenticated session is a finding even without a password.

## Rules

- **Read-only listing only.** `ls` the top level of a share and stop. Do not
  download, copy, move, chmod, or create anything.
- **Never delete, encrypt, rename or "test" a write.** A NAS is where the
  backups live; a write test is a data-loss incident.
- Never change shares, permissions, users or scheduled tasks.
- Never flash firmware or reset the box to factory.
- Do not mount NFS read-write. Do not mount SMB with credentials you did not
  verify.
- No persistence: no new users, no SSH keys, no sync jobs.
- Credential attempts capped at three per account.

## Workflows

- `shares` — SMB/NFS enumeration, guest access, read-only listing
- `admin-panel` — identify the panel, capped defaults, read what it stores
