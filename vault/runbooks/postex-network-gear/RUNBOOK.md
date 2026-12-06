---
name: postex-network-gear
phase: post-ex
description: turn admin access on network gear into coverage and credentials
requires: [credential]
tools: [remote_exec, snmp_probe, vault_write, validate_access, cred_test]
noise: low
blast_radius: medium
---

# Post-ex - network gear

You have admin on a switch or firewall. What is it actually worth?

## Value, in order

1. **The running config** - it holds local users, SNMP communities, RADIUS
   secrets, and often cleartext or weakly-hashed credentials that work
   elsewhere. This is the single most valuable artefact.
2. **The topology** - neighbours, routes, and ACLs tell you where everything is.
3. **The trust relationships** - RADIUS/TACACS servers, syslog targets, SNMP
   managers. Each is a new, trusted host.
4. **Coverage** - your traffic is now visible from the device's vantage point.

## What to do

```
1. remote_exec to read the config      -> save it in the vault as evidence
2. grep the config for: username, password, secret, community, key, radius
3. every credential found becomes a cred_test target on other hosts
4. record findings, not just files
```

## Rules

- Read-only. `show running-config` is fine; `configure terminal` is not.
- Do not change ACLs, routes or VLANs - that is an outage.
- Credentials found in a config are findings, and belong in the report.
