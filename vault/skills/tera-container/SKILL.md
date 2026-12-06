---
type: skill
name: tera-container
title: The Kali workbench
description: container lifecycle, tool availability, host steps
tags: [skill, internal]
---

# The Kali workbench

Scanners run in the `tera-kali` distrobox container, not on the host. It is
frozen (`podman pause`) when the interface closes and thawed on open; orphan
scanner processes are killed before a freeze. `TERANOVA_FREEZE_CONTAINER=0`
disables that.

Check availability before promising a tool: nmap, nuclei, nikto, ffuf,
feroxbuster, sqlmap, hydra, curl, wget, smbclient, rpcclient, snmpwalk, whatweb,
nxc, nc, dig, host, openssl, python3.

Host-only steps (`host: true` in a template, or radio/NetworkManager work) run
with `bash -lc` on the host because the container has no CAP_NET_RAW/NET_ADMIN.
