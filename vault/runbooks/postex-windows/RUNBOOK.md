---
name: postex-windows
phase: post-ex
description: use Windows access, not just prove it
requires: [credential]
tools: [win_exec, smb_enum, privesc_scan]
noise: medium
blast_radius: high
---

# Post-exploitation — Windows

An SMB credential that validates is not an administered host. `win_exec` is how
you find out which one you have.

## Decision tree

```
Do you have a credential that works on SMB or WinRM?
├── no  -> validate_access first; do not guess
└── yes
    ├── win_exec("whoami /priv")     -> token privileges
    ├── "Pwn3d!" in the output       -> you are local admin
    ├── win_exec("whoami /groups")   -> domain admin?
    └── Administrator? -> record it, then enumerate shares and sessions
```

## Rules

- `whoami /priv` is the first command, always. SeImpersonate is a path to SYSTEM.
- "Pwn3d!" means administrative execution: that is admin on that host.
- No persistence, no new accounts, no service creation that survives you.
- Writing to the target needs approval, and so does every `win_exec` call.

## Workflows

- `access` — establish what the credential grants
- `enumerate` — privileges, groups, shares, sessions
