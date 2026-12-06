---
name: postex-privilege
phase: post-ex
description: prove what access actually buys you, and no more
requires: [access]
tools: [validate_access, ad_enum, smb_enum, hash_crack]
noise: low
blast_radius: medium
---

# Post-exploitation — prove the access

You already have a way in. This phase answers: how far does it reach?

## Decision tree

```
What did you get?
├── local user on a host -> can you read anything sensitive?
├── domain user          -> ad_enum (bloodhound) for paths
├── admin on a host      -> what does it reach? not: what can you break?
└── hash, no password    -> hash_crack against the small list
```

## Rules

- Prove reach with read-only actions. Do not modify the target.
- No persistence, no new accounts, no disabling of logging.
- The finding is "admin on X reaches Y", with the evidence that shows it.

## Workflows

- `reach` — what this access can read or reach
- `escalate` — turn a shell-level credential into root
- `ad-path` — turn a domain user into a path
