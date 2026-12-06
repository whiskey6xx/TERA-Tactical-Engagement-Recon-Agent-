---
name: recon-web
phase: recon
description: fingerprint a web target and map its surface
requires: []
tools: [http_probe, web_surface, web_scan, content_discovery]
noise: low
blast_radius: none
---

# Recon — web

One web service, understood properly. Cheaper than guessing.

## Decision tree

```
Is the port speaking HTTP?
├── unknown -> http_probe
└── yes
    ├── need the tech stack     -> web_scan
    ├── need hidden paths       -> content_discovery
    └── need forms and params   -> web_surface / browse
```

## Rules

- `web_scan` is quiet; `content_discovery` is louder. Fingerprint before you fuzz.
- A 403 is information: the path exists. Record it.
- Do not fuzz with the `admin` wordlist first. `common` is enough to orient.

## Workflows

- `fingerprint` — tech stack and headers
- `surface` — paths, forms and params
