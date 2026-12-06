---
type: skill
name: tera-approvals
title: Approval gate and blast radius
description: what needs /confirm, auto mode, what is never done
tags: [skill, internal]
---

# Approvals and blast radius

High-blast actions are refused by default and ask the operator first
(`/confirm` for the newest request, `/confirm TOKEN`, `/confirm all`). The gate
waits 5 minutes; `/auto on` disables asking for the session (logged).

High blast: `cred_test`, `sqlmap_scan`, `ad_enum`, `web_crack`, `run_script`,
and template steps marked `blast: high` or destructive.

Never, even with approval: persistence, anti-forensics, supply-chain or
internet-scale spraying, BGP/DNS hijacking. Record evidence and stop at proof of
access; do not install anything or delete data.
