---
name: attack-cred-reuse
phase: attack
description: a verified credential is the cheapest way into the next host
requires: [credential]
tools: [validate_access, cred_test, smb_enum]
noise: low
blast_radius: low
---

# Attack — credential reuse

Once a credential is verified anywhere, testing it on the next in-scope host is
cheaper and quieter than any exploit. This is the highest-value step in the plan.

## Decision tree

```
Is there a verified credential in the vault?
├── no  -> stop, go earn one
└── yes
    ├── untested in-scope host with a matching service -> validate_access
    ├── worked   -> record verified credential + host
    └── failed   -> record the failure, do not retry elsewhere blindly
```

## Rules

- Reuse is one attempt per host, not a spray. Lockout is shared per account.
- Track where a credential is known-good; that is the lateral map.
- Report every host the same credential opens. That is the finding.

## Workflows

- `reuse` — test one credential on one host
