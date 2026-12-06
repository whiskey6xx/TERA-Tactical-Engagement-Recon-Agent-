---
name: attack-identity-linux-server
phase: attack
description: Linux server flow from exposed data services to one SSH credential and read-only local privilege enumeration
requires: [host:live]
tools: [service_probe, cred_test, validate_access, privesc_scan, remote_exec]
noise: medium
blast_radius: medium
---

# Linux server

A Linux server is a stack of services sharing one kernel. The cheapest entry is
usually the service that answers without authentication, not SSH. Work data
services first, then one credential, then local privilege — all read-only.

## Decision tree

```
service_probe answered?
├── Docker API / NFS no_root_squash -> root-equivalent; record, do not write
├── Redis / Mongo / ES / LDAP unauth -> data exposure; minimal read-only proof
├── SSH open
│   ├── you hold a credential -> validate_access(vector="ssh"), then privesc
│   └── no credential        -> at most a 2-attempt cred_test; stop on failure
└── web panel -> http_probe the API roots; do not brute the login
```

## Steps

1. **Stack.** `net_scan(depth="services")` for 22, 80, 443, 2049, 3306, 5432,
   6379, 9200, 11211, 27017. `service_probe(target)` for the unauth data
   services; probe specific ports only when the first pass is ambiguous.
2. **Read-only exposure proof.** Redis `INFO server`, Mongo `isMaster`, ES `/`,
   NFS `showmount -e`. Record the answer. Do not write, create an index,
   mount, or start a container.
3. **SSH surface.** Banner and auth methods:
   `nmap -p22 -sV --script ssh-auth-methods,banner`. `PermitRootLogin yes` or
   `PasswordAuthentication yes` on an exposed host is a finding.
4. **Bounded credential check.** `ssh-bounded-cred-check` makes at most two
   attempts for one account. If you already hold a secret, skip it:
   `validate_access(host=..., principal=..., secret=..., vector="ssh")`.
5. **Local privilege.** `privesc_scan(target, platform="linux")` runs `id`,
   `sudo -n -l`, SUID, capabilities, groups, cron and the docker socket.
   Follow with read-only `remote_exec`: `sudo -n -l`, `grep` on
   `/etc/ssh/sshd_config`, `find` for keys.
6. **Only then escalate.** A found primitive is not an exploit. Choose the
   least disruptive proof (for example, `sudo -l` output) and stop before any
   write, cron change, key insertion or kernel exploit.

## Success signals

- A named data-service exposure with the read-only response that proves it.
- A validated SSH credential, with `id` output showing the account.
- Passwordless sudo, an unexpected SUID/capability, or membership of
  `docker`/`lxd` with the exact command output.
- SSH daemon policy that weakens the host (root login, password auth).

## Boundaries

- No password spraying; `cred_test` is capped and only for ssh/ftp/telnet.
- No writes to Redis/Mongo/ES/NFS. A test write destroys evidence and can break
  the app.
- No kernel exploit, no container escape, no persistence (keys, cron, users,
  services).
- `privesc_scan` is read-only; `remote_exec` read-only prefixes are safe, any
  other command needs approval.

## References

- Linux privilege escalation —
  `vault/kb/enterprise-identity/linux-privesc.md`
- Data services and CI —
  `vault/kb/enterprise-identity/data-services-and-ci.md`
- HackTricks Linux privesc checklist —
  https://hacktricks.wiki/en/linux-hardening/main-system-information/linux-privilege-escalation-checklist.html
- GTFOBins — https://gtfobins.github.io/
