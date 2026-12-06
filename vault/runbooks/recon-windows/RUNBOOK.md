---
name: recon-windows
phase: recon
description: map a Windows host before touching credentials
requires: []
tools: [net_scan, smb_enum, http_probe, cred_test]
noise: low
blast_radius: low
---

# Recon - Windows

Windows tells you almost everything before authentication. Collect it first;
every later step depends on knowing whether this host is domain-joined, what
build it is, and whether it will talk to you anonymously.

## Order

```
1. ports        -> net_scan depth=ports
2. SMB detail   -> smb_enum
3. winrm/rdp    -> ssmb_enum output + port state
4. OS build     -> the SMB banner and sysinfo (once you have a credential)
```

## What to read out of `smb_enum`

- **signing: False** - the host does not require SMB signing. That is a relay
  opportunity, and a finding on its own.
- **shares** - `IPC$` plus anything readable is worth listing.
- **users** - enumerated users are a wordlist for later, nothing more.
- **guest / null session** - if anonymous works, you have a foothold without a
  password.

## Ports that matter

| port | service | why |
|---|---|---|
| 445 | SMB | shares, signing, exec |
| 135 | RPC | enumeration, lateral |
| 3389 | RDP | interactive access |
| 5985/5986 | WinRM | remote exec with a credential |
| 88 | Kerberos | domain controller |
| 389/636 | LDAP | directory enumeration |

## Rules

- This phase is read-only. No credential attempts yet.
- Record signing state as a finding, not a note - it is a real weakness.
