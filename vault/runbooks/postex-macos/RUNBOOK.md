---
name: postex-macos
phase: post-ex
description: escalate and collect on a Mac you already hold
requires: [credential]
tools: [privesc_scan, remote_exec, upload_file, vault_write, validate_access]
noise: low
blast_radius: medium
---

# Post-ex - macOS

A Mac account is usually worth more than a Linux account because the keychain
and the user's SSH keys travel with it.

## What is worth having

1. **SSH private keys** in `~/.ssh` - they unlock other hosts, quietly.
2. **sudo rules** - `sudo -n -l` shows NOPASSWD entries without a prompt.
3. **LaunchAgents/Daemons** - anything world-writable runs as the user or root.
4. **The model and OS version** - it decides which CVEs apply.

## What to do

```
1. privesc_scan(target, platform="macos")   - read-only, seven checks
2. remote_exec for anything specific you saw
3. vault_write the output before analysing it
4. every key or credential found is a finding
```

## Rules

- Read-only. Do not install anything, do not modify launch agents.
- Do not read the user's personal files. Scope is access, not data.
- The keychain is listed, never dumped.
