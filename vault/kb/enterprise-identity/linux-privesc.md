---
type: kb
title: Linux privilege escalation — the read-only enumeration order
tags: [linux, privesc, sudo, suid, capabilities, nfs, ssh]
created: 2026-12-06T00:55:00-0500
---

# Linux privilege escalation

Most Linux escalation is not a kernel bug. It is a **delegation the
administrator forgot**: a sudo rule, a SUID helper, a writable cron script, a
docker socket, an NFS export. The work is enumeration, and enumeration is
read-only until the operator decides otherwise.

TERA's `privesc_scan(platform="linux")` runs one read-only pass over the same
order below. This note explains what each result means and which ones are
actually root.

## 1. Identity first

```
id
sudo -n -l
```

`uid=0` means already root; nothing else matters. Group membership is the next
cheapest signal: `docker`, `lxd`, `disk`, `shadow`, `adm`, `sudo`, `wheel`.
Several of these are root-equivalent by design, not by exploit.

Record the account and the host. A local privilege finding on a shared jump host
is often more valuable than one on a single-purpose app server.

## 2. Sudo

`sudo -l` lists what the account may run, and whether a password is required.
The dangerous shapes:

| shape | why |
|---|---|
| `(ALL) NOPASSWD: ALL` | root without a password |
| `NOPASSWD` on an interpreter (`python`, `perl`, `ruby`, `bash`, `vi`, `less`, `find`, `awk`) | the interpreter can run a shell or read/write arbitrary files |
| sudo on a script the user can write | edit the script, run it as root |
| `sudoedit` with `EDITOR` control | write files as root |
| `SETENV` / `env_keep` on `LD_PRELOAD`, `PYTHONPATH`, `PERL5LIB` | load attacker code into a root process |
| wildcard arguments | argument injection into a root command |

GTFOBins is the reference for which binaries have a shell/file-read/file-write
escape. The presence of a binary in `sudo -l` is not itself a finding; the
allowed arguments and the user's write access decide it.

## 3. SUID, SGID and capabilities

```
find / -xdev -perm -4000 -type f 2>/dev/null
find / -xdev -perm -2000 -type f 2>/dev/null
getcap -r / 2>/dev/null
```

A SUID binary runs with its owner's privileges (usually root). A capability
such as `cap_setuid+ep`, `cap_setgid+ep`, `cap_dac_read_search+ep` or
`cap_sys_admin+ep` can be equivalent to root for the right binary.

Two cautions:

- **Custom SUID binaries are more interesting than distro ones.** A packaged
  `passwd` or `sudo` is expected; an unknown binary in `/opt` or `/usr/local`
  is a lead.
- **Do not run a SUID binary you do not understand.** Some have side effects on
  the filesystem or services. Read its strings, its package owner, and its
  arguments first.

## 4. Scheduled work and writable paths

```
crontab -l
ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly
systemctl list-timers --all
```

Look for a root-owned script that a lower-privileged user can write, or a
directory in the script's `PATH` that is writable. The same logic applies to
systemd unit files, logrotate configs, and application deploy hooks.

`/tmp`, `/var/tmp` and `/dev/shm` are world-writable by design. That is normal.
A world-writable **root-executed** file is not.

## 5. Groups that are root-equivalent

| group | effect |
|---|---|
| `docker` | access to the Docker socket = start a container with the host filesystem mounted |
| `lxd` / `lxc` | create a privileged container and escape to the host |
| `disk` | raw block-device access = read/write the filesystem |
| `shadow` | read password hashes |
| `adm` | read many system logs (credentials often leak there) |

The docker socket is also reachable when the user is not in the group but the
socket is world-writable or mounted into a container. Check `ls -l
/var/run/docker.sock` as well as `id`.

## 6. SSH material

```
find /home -maxdepth 3 \( -name authorized_keys -o -name id_rsa -o -name id_ed25519 \) 2>/dev/null
```

- A readable `id_*` private key is a credential for **other** hosts, not this
  one. Record the key's comment and any `known_hosts` targets.
- A writable `authorized_keys` is persistence-shaped. Do not add a key; record
  the exposure.
- Agent forwarding (`SSH_AUTH_SOCK`) on a jump host can let a local user use the
  operator's keys. That is a capability, and it must be handled carefully.
- `~/.ssh/config` often names internal hosts, users and jump boxes. It is
  reconnaissance, not access.

SSH daemon policy is a separate finding: `PermitRootLogin yes`,
`PasswordAuthentication yes` on an exposed host, or an empty `AllowUsers`.

## 7. NFS and network filesystems

On the client, `mount` shows NFS exports. On the server, the export options are
the finding:

- `no_root_squash` — a local root on the client is root on the export.
- Export to `*` or a broad subnet — anyone who can reach 2049 can mount it.
- `rw` on a directory containing cron jobs, authorized keys, or application
  config is a write primitive.

Do not mount an export "to check" without authorisation; a mount is a
read/write action depending on the export. `showmount -e` is the read-only
first step.

## 8. Kernel and packages

```
uname -a
cat /etc/os-release
```

A kernel version is a **candidate**, not a vulnerability. The same version may
be patched by the distribution while the upstream number looks old. Check the
distro's patch level and the actual config before claiming a CVE. Kernel
exploits frequently panic the host; they are a last resort with a rollback plan,
not an enumeration step.

Package versions are more actionable than the kernel for locally installed
services, but only when the vulnerable component is actually reachable and
configured.

## 9. What proves what

| claim | proof | not proof |
|---|---|---|
| local root | `id` as root, or a root shell you can demonstrate | a SUID binary exists |
| sudo to root | `sudo -l` shows an unrestricted rule, and the command runs | `sudo` is installed |
| docker escape | the socket is accessible and a container can be listed | the `docker` binary exists |
| NFS root | the export is `no_root_squash` and a client root file appears as root | port 2049 is open |
| credential reuse | the key/password authenticates elsewhere | a key file is readable |

## 10. Tooling

| job | tool | notes |
|---|---|---|
| one-pass enumeration | `privesc_scan(target, platform="linux")` | read-only; uses the vault SSH credential |
| sudo/SUID detail | `remote_exec` with `sudo -n -l`, `find`, `getcap` | read-only commands run without approval |
| SSH policy | `remote_exec` with `grep` on `/etc/ssh/sshd_config` | read-only |
| curated escapes | GTFOBins | reference, not an exploit runner |
| broader enumeration | LinPEAS | optional; upload is a separate, visible action |

## Sources

- HackTricks, Linux privilege escalation checklist —
  https://hacktricks.wiki/en/linux-hardening/main-system-information/linux-privilege-escalation-checklist.html
- GTFOBins — https://gtfobins.github.io/
- PEASS-ng (LinPEAS) — https://github.com/peass-ng/PEASS-ng
- MITRE ATT&CK T1548, Abuse Elevation Control Mechanism —
  https://attack.mitre.org/techniques/T1548/
- MITRE ATT&CK T1546.004, Unix Shell Configuration Modification —
  https://attack.mitre.org/techniques/T1546/004/
- Arch Wiki, NFS —
  https://wiki.archlinux.org/title/NFS
