---
name: attack-macos
phase: attack
description: get SSH or Screen Sharing access to a Mac
requires: []
tools: [cred_test, web_crack, http_probe, exploit_search, privesc_scan, run_command, validate_access]
noise: low
blast_radius: medium
---

# Attack — macOS

A Mac is a personal machine with one account, a keychain, and services the
owner never turned off. The attack is short and quiet: find the account name,
then SSH or Screen Sharing with the user's own password. No lockout policy to
fight, no spraying, and a GUI session that unlocks more than a shell does.

## What the host tells you

| signal | meaning |
|---|---|
| 22/tcp, `OpenSSH_9.x` banner | SSH, Remote Login is on |
| 5900/tcp, mDNS `_rfb._tcp` | Screen Sharing or ARD is on |
| 3283/tcp | Apple Remote Desktop control channel |
| 548/tcp, `_afpovertcp._tcp` | AFP file sharing |
| 445/tcp, `_smb._tcp` | SMB file sharing |
| 5000/7000, `_airplay._tcp`, `_raop._tcp` | AirPlay receivers |
| mDNS `_device-info._tcp` `model=MacBookPro18,3` | the Mac, by model |
| mDNS `_companion-link._tcp` | Handoff/Continuity, a personal Mac |

Bonjour is the identity: `avahi-browse -art` or `dns-sd -B _services._dns-sd._udp`
then query each service. The `model=` TXT record proves `device:macos` and gives
the hardware generation, which decides which CVEs apply.

## Finding the account name

The short name is predictable: `firstname`, `flastname`, `firstlast`, or the
full name lowercased. Hints, in order of reliability:

- **Bonjour computer name** — `MacBook-Pro`, `Johns-MacBook-Air`, `studio-mac`.
- **SSH banner and the login prompt** — macOS prints the hostname in the shell
  prompt after login, and the banner often names it.
- **SMB share name** — a home share is often `<shortname>`.
- **Screen Sharing login window** — some configurations list users.
- **AFP/SMB guest access** — `Public` folders, and mount names that carry the
  account.

A personal Mac is usually one user. The hostname tells you whether it is a
personal laptop or a shared studio machine, and that changes the blast radius
of a GUI session.

## Decision tree

```
What is advertising?
├── _rfb._tcp on 5900 -> Screen Sharing: the same account password, a GUI
│     └── connecting can lock or disconnect the local user -> approval
├── 22/tcp -> SSH: one credential from the short-name list, then validate
├── _afpovertcp._tcp on 548 -> AFP: guest/public shares first
├── _smb._tcp on 445 -> SMB: guest shares, then the same account
└── device:macos + OS build -> exploit_search for that build, check only
```

## Screen Sharing

RFB on 5900 is the strongest foothold on a Mac: the session has a GUI, so it
can unlock the keychain and reach what a shell cannot. ARD on 3283 is the
management channel and uses the same account.

- Authentication is the account password; VNC-only auth is the weakest mode.
- **Connecting is disruptive**: it can lock the console user out or show a
  prompt. Ask the operator before opening a GUI session.
- One attempt per account. There is no lockout, but you may be seen.

## SSH

`cred_test(target, service="ssh")` with the short-name list and one password —
usually the same account password the user set. On success,
`validate_access(vector="ssh", ...)` makes it a verified credential.

From the shell: `~/.ssh` keys and `known_hosts` are credentials for other
hosts; `privesc_scan(target, platform="macos")` covers sudo rules, launch
agents and world-writable paths. Read-only.

## AFP and SMB sharing

AFP 548 is deprecated but alive on older Macs. Guest access to a `Public`
folder is read-only listing; a share that answers without a password is a
finding. SMB on a Mac is the same account, so a credential that worked on SSH
or Screen Sharing is the one to try — once.

## FileVault and data at rest

You cannot verify FileVault remotely before authentication. Do not guess. With
a credential, `fdesetup status` is read-only, and "FileVault is Off" is a real
finding: the disk is readable to anyone with physical access. Never dump the
keychain — list that it exists and stop.

## Rules

- One credential attempt per account. Personal Macs rarely lock out, but the
  login prompt is visible to the user.
- A GUI session is disruptive. Get approval before Screen Sharing.
- Do not dump the keychain, do not read personal files, do not touch Mail or
  Photos. Scope is access, not data.
- No persistence: no launch agents/daemons, no login items, no new users, no
  SSH key additions, no MDM profile changes.
- Do not disable SIP, FileVault, or Gatekeeper; do not change OS updates.
- Note the macOS build for CVE matching; do not run exploit templates that
  could kernel-panic a personal machine without approval.

## Workflows

- `bonjour-identify` — model, services, account hints
- `macos-ssh` — credential to verified SSH access
