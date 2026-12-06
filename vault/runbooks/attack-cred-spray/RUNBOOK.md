---
name: attack-cred-spray
phase: attack
description: one password across many accounts - the opposite of brute force
requires: [usernames]
tools: [cred_test]
noise: high
blast_radius: medium
---

# Attack — password spraying

The rule that matters: **one password across many accounts**, never many
passwords against one account. Lockout counters are per account.

## Decision tree

```
Do you have a list of valid usernames?
├── no  -> enumerate users first (smb_enum, kerbrute). Do not guess usernames.
└── yes
    ├── pick ONE likely password (season, vendor default, <Company>2024!)
    ├── try it once across the list with a delay
    └── wait before a second attempt - lockout windows are 30 minutes
```

## Rules

- One password per pass. That is the whole technique.
- Respect the account lockout policy if you know it. If you do not, assume 5.
- Spraying is loud in the SIEM. Only when quiet paths are exhausted.
- `cred_test` is per-service and capped; a real spray is a scripted pass. Ask the
  operator before running one.

## Workflows

- `spray` — a single careful pass
