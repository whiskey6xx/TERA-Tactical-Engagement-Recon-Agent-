---
name: attack-vuln-scan
phase: attack
description: find a known vulnerability before guessing
requires: []
tools: [vuln_scan, exploit_search, sqlmap_scan]
noise: medium
blast_radius: low
---

# Attack — vulnerability scanning

Nuclei finds what is already documented. That is cheaper than guessing.

## Decision tree

```
Do you know the tech stack?
├── no  -> go back to recon-web
└── yes
    ├── vuln_scan for known CVEs and exposures
    ├── hit -> exploit_search on the product+version for a candidate
    └── parameter in a URL -> sqlmap_scan on that one parameter
```

## Rules

- Scope the scan: default tags only, not all 14k templates.
- "No findings" is not "safe". Say so and move on.
- A candidate exploit from searchsploit is a hypothesis, not an access.

## Workflows

- `scan` — nuclei pass
- `candidates` — turn a finding into an exploit candidate
