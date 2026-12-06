---
name: attack-windows
phase: attack
description: get a foothold on Windows without password spraying
requires: []
tools: [cred_test, smb_enum, vuln_scan, exploit_search, win_exec, privesc_scan, run_command, validate_access]
noise: medium
blast_radius: high
---

# Attack — Windows

Windows is not one attack surface; it is five sharing a host: SMB, RDP, WinRM,
Kerberos and the discovery/announcement layer. Read all five before touching a
credential. Spraying is last and needs approval, because a lockout on a domain
account is an incident the client will see.

## What the host tells you unauthenticated

| port | service | what it gives |
|---|---|---|
| 445 | SMB | shares, signing state, dialect, users, guest |
| 139 | NetBIOS | legacy SMB, hostname |
| 135 | RPC | endpoint mapper, enumeration |
| 3389 | RDP | NLA vs no NLA, cert, NTLM info (domain, host, build) |
| 5985/5986 | WinRM | remote exec with a credential |
| 3702/udp | WS-Discovery | hostname and device type, no auth |
| 88 | Kerberos | domain controller |
| 389/636 | LDAP | directory, anonymous bind |

Then the facts: `service:smb`, `service:rdp`, `service:winrm`,
`smb:signing_off`, `share:smb`, `device:vendor`.

## Decision tree

```
smb_enum first.
├── guest or null session lists shares -> share:smb, record the readable ones
├── signing: False -> relay is POSSIBLE. Note it. Do not relay.
├── users enumerated -> a wordlist. Not a licence to spray.
├── a credential in the vault -> validate_access, then win_exec whoami /priv
├── no credential, known build -> vuln_scan (MS17-010 and friends), check=true
└── still nothing, operator approves -> one spray pass: one password, many users
```

## SMB: what to read

`smb_enum(target)` gives signing, dialect, shares, users and guest state.

- **signing: False** — the host does not require SMB signing. A relay is
  possible; it needs a coercion primitive and is disruptive. Record
  `smb:signing_off` and move on unless the operator asked for the relay.
- **Guest / null sessions** — `smbclient -N -L //TARGET` and `rpcclient -U '' -N
  TARGET` are read-only enumeration. A share list without a password is a
  finding; a readable share is a bigger one, with a path.
- **Dialect** — `SMB1` means an old build. `SMB3` with signing means the basics
  are right.
- **Share names** — `ADMIN$` or `C$` appearing without a credential is an
  access-control bug. Record it; do not mount it.

Never brute force SMB, and never run a second pass on the same account.

## RDP and WinRM

- **RDP** — `nmap -p3389 --script rdp-ntlm-info TARGET` is check-only and
  returns domain, hostname and OS build over the negotiation. NLA vs non-NLA
  comes from the same handshake: non-NLA exposes a pre-auth login surface and
  is a finding. Do not attempt RDP logins until you hold a credential.
- **WinRM** — 5985 is HTTP inside the LAN, 5986 is TLS. With a credential,
  `win_exec(target, "whoami /priv", protocol="winrm")` is the proof of access.

## WS-Discovery and the announcement layer

3702/udp answers without authentication and identifies the host as a
workstation or a device, sometimes with a model string. Free identification,
quiet, and not an attack path by itself.

## Prove access before escalating

An accepted SMB credential is not proof of privilege. Prove it:

```
win_exec(target, "whoami /priv", protocol="winrm")
win_exec(target, "whoami /groups", protocol="winrm")
validate_access(...)   -> credential:any
```

`whoami /priv` with `SeImpersonatePrivilege` is the potato family;
`whoami /groups` with Domain Admin membership is a different finding. Then
`privesc_scan(target, platform="windows")`: AlwaysInstallElevated, unquoted
service paths, `cmdkey /list` saved credentials, and the privilege list.
Confirm by reading, not by exploiting.

## Credentials: presence, not spray

- Reuse a verified credential from the vault on the next in-scope host.
  `validate_access` costs one attempt and is the cheapest win in the run.
- `smb_enum` users are a wordlist for a later pass, not a target list now.
- Spraying follows `attack-cred-spray`: **one password across many accounts,
  never many passwords against one**. It needs explicit operator approval and
  it is loud in the SIEM.
- Kerberos: if the host is a DC, `attack-ad-recon` is the runbook — AS-REP
  roasting and kerberoasting material, not SMB guessing.

## Rules

- No `secretsdump`, no LSASS, no SAM/NTDS dump, no DCSync. Policy refuses them
  and they are not needed to prove access.
- No spraying without approval. A lockout on a domain account is a visible
  outage and a real incident for the client.
- One credential attempt per account per run; assume a five-attempt lockout.
- No persistence: no scheduled tasks, no services, no registry run keys, no
  new accounts.
- No destructive commands, no AV/EDR tampering, no log clearing.
- Record every failure. "We tried and it did not work" is coverage, not a gap.
- Domain-joined hosts: credentials are worth more than files. Collect the map,
  not the data.
- Record everything with `vault_write` before analysing it.

## Workflows

- `smb-surface` — read everything, touch nothing
- `prove-access` — credential to verified administrative execution
- `privesc-windows` — read-only escalation checks
