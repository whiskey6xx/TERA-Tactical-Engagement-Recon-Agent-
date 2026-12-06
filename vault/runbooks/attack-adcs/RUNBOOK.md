---
name: attack-adcs
phase: attack
description: certificate services (ESC1-ESC15) can hand you domain admin
requires: [credential]
tools: [ad_enum, validate_access]
noise: low
blast_radius: high
---

# Attack — AD CS (ESC1-ESC15)

Certificate Services is frequently the shortest path from a domain user to
Domain Admin. `certipy find` tells you whether it is here; you do not guess.

## Decision tree

```
Is there an AD CS CA in the domain?
├── unknown -> ad_enum(mode="adcs")
└── found
    ├── a template allows enrollee-supplied subject (ESC1) -> request cert, auth as target
    ├── web enrollment without channel binding (ESC8)      -> relay, high blast radius
    └── nothing exploitable -> record it. AD CS present but hardened is a finding.
```

## Rules

- `certipy find` first, always. It is read-only and quiet.
- ESC1/ESC2/ESC3 certificate issuance is loud in the CA logs and can persist
  access. Treat any request as **blast_radius high** and say so explicitly.
- ESC8 is a relay attack: it needs a coercion plus a relay, and it can lock out
  or destabilise a DC. Do not attempt it without a second operator confirmation.

## Workflows

- `find` — enumerate templates and CA configuration
