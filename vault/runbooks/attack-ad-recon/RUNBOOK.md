---
name: attack-ad-recon
phase: attack
description: roast Kerberos tickets - AS-REP and Kerberoast need no password
requires: [domain]
tools: [ad_enum, hash_crack, smb_enum]
noise: low
blast_radius: low
---

# Attack — Kerberos roasting

Two attacks that cost nothing and often crack. Neither needs a password, only a
reachable domain controller.

## Decision tree

```
Do you know the domain name and DC?
├── no  -> smb_enum for the domain, or read it from an NTLM challenge
└── yes
    ├── AS-REP: users without pre-auth -> hash, offline crack (mode 18200)
    ├── Kerberoast: any domain user    -> TGS for SPN accounts, crack (mode 13100)
    └── neither cracks -> record dead_end, move on
```

## Rules

- Roasting is quiet: a handful of requests, no lockout risk.
- Cracking is offline. Use `hash_crack`; it now picks the mode from the hash
  prefix ($krb5asrep$ -> 18200, $krb5tgs$ -> 13100).
- A cracked service account is a credential: verify it with `validate_access`.
- Never spray passwords at Kerberos. That is the opposite of quiet.

## Workflows

- `asrep` — users without pre-authentication
- `kerberoast` — service accounts with SPNs
