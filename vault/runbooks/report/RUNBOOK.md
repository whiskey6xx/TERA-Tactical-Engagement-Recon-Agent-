---
name: report
phase: report
description: write findings with evidence, and say what was not tested
requires: []
tools: [vault_write, vault_read, vault_search]
noise: low
blast_radius: none
---

# Report

The run is over. What is true, and what proves it?

## Decision tree

```
Does every finding have evidence?
├── no  -> downgrade it or drop it. An unproven claim is not a finding.
└── yes
    ├── write the summary
    ├── list what was NOT tested (coverage gaps)
    └── finish
```

## Structure

1. **Access achieved** — host, method, credential, reach.
2. **Findings** — severity, evidence (URL, file, credential).
3. **Not tested** — hosts and services that were out of time or scope.
4. **Remediation** — one line per finding.

## Rules

- Never claim access you cannot demonstrate. The proof gate will reject it.
- Coverage gaps are part of the report, not an omission.
- Write to `kb/findings.md`, not to the journal.

## Workflows

- `write` — structure and evidence rules
