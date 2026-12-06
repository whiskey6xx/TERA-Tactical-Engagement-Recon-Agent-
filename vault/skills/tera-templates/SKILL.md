---
type: skill
name: tera-templates
title: Writing generic automation templates
description: the template contract: placeholders, metadata, script body, no target data
tags: [skill, internal]
---

# Generic automation templates

Templates live in `vault/templates/*.yaml` and are shared across every session.
A template is reusable only if it is generic.

```yaml
id: printer-identify            # stable, no target in the id
name: Printer identify
stage: identify                 # identify | access | escalate
applies_to: [printer, embedded] # device classes this fits
requires: [host:live]           # facts that must already hold
signature: [port:631, service:ipp]  # the facts that make it the right fit
noise: low
blast: low
runbook: attack-printer         # scenario reference
steps:                          # quick fact-finding tool steps
  - name: service scan
    tool: net_scan
    args: {target: "{target}", depth: services}
script: |-                      # optional bash automation, rendered per session
  nmap -sT -Pn -p515,631,9100 -sV {target}
```

Placeholders: `{target}`, `{url}`, `{net}`. Numeric placeholders from facts
(`{model}`, `{serial}`) also work.

Rules:
- no IPs, hostnames, session ids or engagement facts in the file;
- a new template goes in `vault/templates/` and must work for any future session;
- if you need a change only for this target, put it in the session script, not
  the template; if the change is generally useful, update the generic template.
