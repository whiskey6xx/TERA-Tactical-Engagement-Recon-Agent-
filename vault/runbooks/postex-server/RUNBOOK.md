---
name: postex-server
phase: post-ex
description: turn a shell on a server into credentials and coverage
requires: [credential]
tools: [privesc_scan, remote_exec, upload_file, vault_write, validate_access]
noise: low
blast_radius: medium
---

# Post-ex - servers

Once you are on a server, the value is in what it trusts and what it knows, not
in the box itself.

## What to collect, in order

0. **Trust artefacts first** - this is the pivot that actually recurs, from the
   Morris worm's `rhosts` to NotPetya's harvested credentials:
   `~/.ssh/authorized_keys`, `~/.ssh/known_hosts`, `~/.rhosts`,
   `/etc/hosts.equiv`, `~/.netrc`, `~/.git-credentials`, `cmdkey /list`.
   Each entry is a host this box is already trusted by, which is a better map
   than any port scan.
1. **Application config** - `/.env`, `config.php`, `application.yml`,
   `docker-compose.yml`. These hold database passwords in clear.
2. **SSH keys and known_hosts** - keys unlock the next host; known_hosts is a
   map of what this server talks to.
3. **Docker socket** - `/var/run/docker.sock` writable means root, always.
4. **Cron and systemd timers** - anything root-run and writable is escalation.
5. **Database access** - config gives you credentials; the database gives you
   every record behind the application.

## The Docker socket rule

If `/var/run/docker.sock` is writable by your user, privilege escalation is
trivial and already proven by the socket permissions:

```
privesc_scan(target)        # flags the socket in the groups section
```

Record it. Do not build a container unless the operator asks.

## Rules

- Read configs, do not modify them.
- Do not exfiltrate customer data. Record that the data is reachable, then stop.
- Every credential found goes into the vault as a finding, not a note.
