---
name: recon-network
phase: recon
description: find live hosts and their services without being loud
requires: []
tools: [net_scan]
noise: low
blast_radius: none
---

# Recon — network

You are mapping, not attacking. The goal is a service list per host, quiet
enough that nobody notices.

## Decision tree

```
Do you know the engagement scope?
├── no  -> stop, the operator must set /scope
└── yes
    ├── no hosts known yet
    │     -> workflows/discovery.md
    ├── hosts known, services unknown
    │     -> workflows/enumerate.md
    └── services known for every host
          -> this phase is done, move on
```

## Rules

- Stay inside the focus. `net_scan` on a CIDR wider than your focus is refused.
- Discovery first, ports second, versions third. Never skip ahead.
- A host with no open ports is a fact, not a failure. Record it and move on.
- Do not re-scan a host that already has services recorded.

## Workflows

- `discovery` — find live hosts in the focused range
- `enumerate` — port scan one host that discovery found
