---
name: attack-smb
phase: attack
description: enumerate SMB and test one credential, nothing louder
requires: []
tools: [smb_enum, cred_test]
noise: medium
blast_radius: low
---

# Attack — SMB

SMB usually means Windows, which means the estate behind it.

## Decision tree

```
Port 445 open?
├── no  -> stop, this runbook does not apply
└── yes
    ├── null session readable -> record shares, look for readable ones
    ├── have a credential      -> validate_access(smb) and enumerate as that user
    └── nothing               -> record dead_end, move on
```

## Rules

- `smb_enum` first. Signing, shares and users decide everything else.
- A readable share with sensitive files is a finding: record the path.
- Never brute force SMB. Account lockout on a domain is an outage.

## Workflows

- `enum` — signing, shares, users
- `auth` — test one credential you already have
