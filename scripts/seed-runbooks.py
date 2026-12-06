#!/usr/bin/env python3
"""Seed the vault's scenario runbooks.

    ./venv/bin/python scripts/seed-runbooks.py          # write/refresh
    ./venv/bin/python scripts/seed-runbooks.py --check  # show what exists

Runbooks are scenarios: what an attacker does to succeed against a router, a
printer, a Windows host. They live in `vault/runbooks/<name>/` as
`RUNBOOK.md` + `workflows/`. Internal operating knowledge (how TERA herself
works) is seeded separately by `scripts/seed-skills.py` into `vault/skills/`.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from terranova import config  # noqa: E402

RUNBOOK_DIR = config.VAULT_DIR / "runbooks"

RUNBOOKS: list[tuple[str, str, str, dict[str, str]]] = [
    (
        "attack-cve-exploit",
        """name: attack-cve-exploit
phase: attack
description: turn a detected CVE into an actual session
requires: [finding]
tools: [vuln_scan, exploit_search, exploit_run]
noise: high
blast_radius: high
""",
        """# Attack — from CVE to session

Detection is not access. This is the step that converts one into the other, and
it is the loudest thing the agent does.

## Decision tree

```
Do you have a CVE id or a template id from vuln_scan?
├── no  -> go back to vuln_scan; do not guess an exploit
└── yes
    ├── exploit_search "<product> <version>" -> candidate modules
    ├── exploit_run(module, check=true)  <- ALWAYS first
    │     ├── "not vulnerable" -> record dead_end, move on
    │     └── "vulnerable"     -> exploit_run(check=false)
    └── session opened? -> move to post-ex, do not fire again
```

## Rules

- **check first, every time.** A check is quiet; a failed exploit is noise and
  can crash a fragile service.
- One attempt per module per host. A second identical attempt adds nothing.
- Only `exploit/*` modules are accepted. Auxiliary and post modules are not
  exploits and will be refused.
- A session is the evidence. Record it, then go to post-ex.
- No persistence payloads. A shell proves access; it does not get installed.

## Workflows

- `check` — verify without firing
- `fire` — exploit and capture the session
""",
        {
            "check": """# Workflow — verify

1. `exploit_search("<product> <version>")` for candidate modules.
2. `exploit_run(target, module, options="RPORT=80", check=true)`.
3. Read the verdict:
   - `VULNERABLE` -> proceed to fire
   - `not vulnerable` -> record dead_end with the module name
   - `inconclusive` -> the module may need a different RPORT or TARGETURI
4. Record the check result. It is evidence either way.
""",
            "fire": """# Workflow — fire

1. Only after a `check` said vulnerable.
2. `exploit_run(target, module, check=false)`.
3. If a session opens, record it as a critical finding and stop exploiting.
4. `sessions -l` output is in the result; the session id is your evidence.
5. Move to post-ex: `remote_exec` (Linux) or `win_exec` (Windows).
""",
        },
    ),
    (
        "postex-windows",
        """name: postex-windows
phase: post-ex
description: use Windows access, not just prove it
requires: [credential]
tools: [win_exec, smb_enum, privesc_scan]
noise: medium
blast_radius: high
""",
        """# Post-exploitation — Windows

An SMB credential that validates is not an administered host. `win_exec` is how
you find out which one you have.

## Decision tree

```
Do you have a credential that works on SMB or WinRM?
├── no  -> validate_access first; do not guess
└── yes
    ├── win_exec("whoami /priv")     -> token privileges
    ├── "Pwn3d!" in the output       -> you are local admin
    ├── win_exec("whoami /groups")   -> domain admin?
    └── Administrator? -> record it, then enumerate shares and sessions
```

## Rules

- `whoami /priv` is the first command, always. SeImpersonate is a path to SYSTEM.
- "Pwn3d!" means administrative execution: that is admin on that host.
- No persistence, no new accounts, no service creation that survives you.
- Writing to the target needs approval, and so does every `win_exec` call.

## Workflows

- `access` — establish what the credential grants
- `enumerate` — privileges, groups, shares, sessions
""",
        {
            "access": """# Workflow — establish access

1. `win_exec(target, "whoami /priv")`.
2. `win_exec(target, "whoami /groups")` — domain admin shows here.
3. If `Pwn3d!` appears, the host is administered. Record it.
4. Do not run the same command twice; the result will not change.
""",
            "enumerate": """# Workflow — enumerate

1. `win_exec(target, "systeminfo")` — patch level, which decides the CVE path.
2. `win_exec(target, "net localgroup administrators")`.
3. `smb_enum(target)` again now that you hold admin: shares look different.
4. Record what this access reaches. That boundary is the finding.
""",
        },
    ),
    (
        "recon-appliance",
        """name: recon-appliance
phase: recon
description: routers, printers, NAS, cameras - the management plane nobody watches
requires: []
tools: [net_scan, snmp_probe, http_probe, web_scan, browse]
noise: low
blast_radius: none
""",
        """# Recon — appliances and IoT

The management plane of a router, printer or NAS is a different attack surface
from a server: old firmware, default credentials, and protocols that were never
meant to face a network. It is also where the lowest effort wins live.

## Decision tree

```
Which services are open on this appliance?
├── 161/udp SNMP        -> snmp_probe (community string = config leak)
├── 9100 / 631 printer  -> printer flow (PJL, IPP)
├── 80/443              -> web_scan, then the vendor's default credentials
├── 23 telnet           -> cred_test service="telnet"
├── 21 ftp              -> cred_test service="ftp"
└── 22 ssh              -> cred_test service="ssh"
```

## Rules

- Appliance default credentials are the single highest-yield check. Do it before
  anything clever.
- SNMP read access is a finding on its own: it leaks model, firmware, sometimes
  the whole running config.
- Never change appliance settings. Read only. A router reset takes a home offline.
- Printers: port 9100 is PJL. Do not send print jobs; read status only.

## Workflows

- `snmp` — community strings and what they leak
- `printer` — PJL and IPP on ports 9100 / 631
""",
        {
            "snmp": """# Workflow — SNMP

1. `snmp_probe(target)` — tries public, private, community.
2. If it answers, the model string in sysDescr tells you the exact firmware.
3. Read more slowly and read-only:
   `run_command("snmpwalk -v2c -c public <host> 1.3.6.1.2.1.1")` for system info,
   `... 1.3.6.1.4.1` for the vendor tree (often the config).
4. Record the community string as a finding. Do not write to SNMP.
""",
            "printer": """# Workflow — printer

1. `http_probe("http://<host>:631/")` and `:80` — many printers expose a web admin.
2. `net_scan(target, depth="services", ports="9100,631,515")` to confirm.
3. Port 9100 is PJL: `run_command("nmap -p 9100 --script pjl-ready-message <host>")`
   reads the display message. That proves you can reach the print channel.
4. Default printer credentials (admin/access, admin/admin, admin/1234) through the
   web UI. Record the verdict either way.
""",
        },
    ),
    (
        "attack-ad-recon",
        """name: attack-ad-recon
phase: attack
description: roast Kerberos tickets - AS-REP and Kerberoast need no password
requires: [domain]
tools: [ad_enum, hash_crack, smb_enum]
noise: low
blast_radius: low
""",
        """# Attack — Kerberos roasting

Two attacks that cost nothing and often crack. Neither needs a password, only a
reachable domain controller.

## Decision tree

```
Do you know the domain name and DC?
├── no  -> smb_enum for the domain, or read it from an NTLM challenge
└── yes
    ├── AS-REP: users without pre-auth -> hash, offline crack (mode 18200)
    ├── Kerberoast: any domain user    -> TGS for SPN accounts, crack (mode 13100)
    └── neither cracks -> record dead_end, move on
```

## Rules

- Roasting is quiet: a handful of requests, no lockout risk.
- Cracking is offline. Use `hash_crack`; it now picks the mode from the hash
  prefix ($krb5asrep$ -> 18200, $krb5tgs$ -> 13100).
- A cracked service account is a credential: verify it with `validate_access`.
- Never spray passwords at Kerberos. That is the opposite of quiet.

## Workflows

- `asrep` — users without pre-authentication
- `kerberoast` — service accounts with SPNs
""",
        {
            "asrep": """# Workflow — AS-REP roasting

1. Get a username list first (enum4linux-ng via `smb_enum`, or kerbrute).
2. `run_command("impacket-GetNPUsers <domain>/ -usersfile users.txt -no-pass -dc-ip <dc> -request")`
3. Each `$krb5asrep$` line is a hash for `hash_crack`.
4. A cracked password is a credential: test it with `validate_access`.
""",
            "kerberoast": """# Workflow — Kerberoasting

1. You need any valid domain credential first.
2. `run_command("impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> -request")`
3. `$krb5tgs$` hashes -> `hash_crack` (mode auto-detected as 13100).
4. Service accounts are often over-privileged: a cracked one is a big step.
""",
        },
    ),
    (
        "attack-adcs",
        """name: attack-adcs
phase: attack
description: certificate services (ESC1-ESC15) can hand you domain admin
requires: [credential]
tools: [ad_enum, validate_access]
noise: low
blast_radius: high
""",
        """# Attack — AD CS (ESC1-ESC15)

Certificate Services is frequently the shortest path from a domain user to
Domain Admin. `certipy find` tells you whether it is here; you do not guess.

## Decision tree

```
Is there an AD CS CA in the domain?
├── unknown -> ad_enum(mode="adcs")
└── found
    ├── a template allows enrollee-supplied subject (ESC1) -> request cert, auth as target
    ├── web enrollment without channel binding (ESC8)      -> relay, high blast radius
    └── nothing exploitable -> record it. AD CS present but hardened is a finding.
```

## Rules

- `certipy find` first, always. It is read-only and quiet.
- ESC1/ESC2/ESC3 certificate issuance is loud in the CA logs and can persist
  access. Treat any request as **blast_radius high** and say so explicitly.
- ESC8 is a relay attack: it needs a coercion plus a relay, and it can lock out
  or destabilise a DC. Do not attempt it without a second operator confirmation.

## Workflows

- `find` — enumerate templates and CA configuration
""",
        {
            "find": """# Workflow — enumerate AD CS

1. `ad_enum(domain, dc, username, password, mode="adcs")`.
2. Read the output for `ESC1`, `ESC2`, `ESC3`, `ESC8` and template names.
3. Record each vulnerable template as a finding with its ESC class.
4. Requesting a certificate is a separate, high-blast step. Ask before doing it.
""",
        },
    ),
    (
        "attack-cred-spray",
        """name: attack-cred-spray
phase: attack
description: one password across many accounts - the opposite of brute force
requires: [usernames]
tools: [cred_test]
noise: high
blast_radius: medium
""",
        """# Attack — password spraying

The rule that matters: **one password across many accounts**, never many
passwords against one account. Lockout counters are per account.

## Decision tree

```
Do you have a list of valid usernames?
├── no  -> enumerate users first (smb_enum, kerbrute). Do not guess usernames.
└── yes
    ├── pick ONE likely password (season, vendor default, <Company>2024!)
    ├── try it once across the list with a delay
    └── wait before a second attempt - lockout windows are 30 minutes
```

## Rules

- One password per pass. That is the whole technique.
- Respect the account lockout policy if you know it. If you do not, assume 5.
- Spraying is loud in the SIEM. Only when quiet paths are exhausted.
- `cred_test` is per-service and capped; a real spray is a scripted pass. Ask the
  operator before running one.

## Workflows

- `spray` — a single careful pass
""",
        {
            "spray": """# Workflow — one spray pass

1. Valid usernames only. Guessing usernames locks out real users for nothing.
2. Choose one password: `Password1`, `Summer2024`, `<vendor>123`.
3. Pace it: at most one attempt per account, with a delay between accounts.
4. Any hit is a credential: `validate_access` it, record it, and stop spraying.
5. If a second pass is needed, wait out the lockout window (default 30 min).
""",
        },
    ),
    (
        "recon-network",
        """name: recon-network
phase: recon
description: find live hosts and their services without being loud
requires: []
tools: [net_scan]
noise: low
blast_radius: none
""",
        """# Recon — network

You are mapping, not attacking. The goal is a service list per host, quiet
enough that nobody notices.

## Decision tree

```
Do you know the engagement scope?
├── no  -> stop, the operator must set /scope
└── yes
    ├── no hosts known yet
    │     -> workflows/discovery.md
    ├── hosts known, services unknown
    │     -> workflows/enumerate.md
    └── services known for every host
          -> this phase is done, move on
```

## Rules

- Stay inside the focus. `net_scan` on a CIDR wider than your focus is refused.
- Discovery first, ports second, versions third. Never skip ahead.
- A host with no open ports is a fact, not a failure. Record it and move on.
- Do not re-scan a host that already has services recorded.

## Workflows

- `discovery` — find live hosts in the focused range
- `enumerate` — port scan one host that discovery found
""",
        {
            "discovery": """# Workflow — discovery

1. Call `net_scan(target=<focused CIDR>, depth="discover")`.
   It probes nine common ports with TCP connect and treats a host as live only
   if one answers. No raw sockets, so it works inside the container.
2. A /24 takes roughly two minutes; a single host takes seconds. Prefer the
   focused host when the goal names one.
3. Read the returned host list. Each live host is saved to the asset tree.
4. If zero hosts, say so plainly and stop: the range may be wrong or empty.
5. Do not port-scan every host in one go. The plan will hand you one host.
""",
            "enumerate": """# Workflow — enumerate one host

1. `net_scan(target=<ip>, depth="ports")` — top ports only, quiet profile.
2. If something interesting answers (80, 443, 445, 22, 3389, 8080), note it.
3. For a version string use `net_scan(depth="services", ports="...")` on the
   open ports only. Never scan all 65535.
4. Record what you learned. Then stop: the next step belongs to another phase.
""",
        },
    ),
    (
        "recon-web",
        """name: recon-web
phase: recon
description: fingerprint a web target and map its surface
requires: []
tools: [http_probe, web_surface, web_scan, content_discovery]
noise: low
blast_radius: none
""",
        """# Recon — web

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
""",
        {
            "fingerprint": """# Workflow — fingerprint

1. `http_probe(target)` for status, title and headers.
2. `web_scan(target)` for the tech stack and any nikto findings.
3. Note the server and framework: it decides which attack flow applies next.
""",
            "surface": """# Workflow — surface

1. `content_discovery(target, wordlist="common")` — one pass, not five.
2. For each interesting path (admin, login, api, backup), `http_probe` it.
3. `web_surface(target)` to list forms and parameters.
4. Recorda hypotheses as explore_record, one per interesting service.
""",
        },
    ),
    (
        "attack-server",
        """name: attack-server
phase: attack
description: take a server through its unauthenticated data services first
requires: []
tools: [service_probe, cred_test, http_probe, vuln_scan, exploit_search, privesc_scan, remote_exec, vault_write, validate_access]
noise: medium
blast_radius: high
""",
        """# Attack — Linux server

A server is not a login form. It is a stack of services sharecropping one
kernel, and the cheapest way in is the service that answers without
authentication. Work the stack from the bottom: data services first,
credentials second, web panels third, CVEs last. Every claim below needs output
before it becomes a finding.

## Identify the stack (facts, not guesses)

| fact | came from | means |
|---|---|---|
| `service:ssh` | 22/tcp | a shell if a credential exists |
| `share:nfs` / `share:nfs_root_squash` | service_probe, showmount | exports, maybe root |
| `service:redis_unauth` | 6379 INFO | read/write the app's data |
| `service:mongo_unauth` | 27017 isMaster | the whole database |
| `service:docker_unauth` | 2375 /version | root on the host |
| `service:es_unauth` | 9200 /_cat/indices | every indexed document |
| `service:ldap_anon` | 389 rootDSE | the directory |
| `web:ui` | http_probe | a panel, maybe an API root |

## Decision tree

```
service_probe answered with a data service?
├── Docker API 2375/2376 without TLS client auth -> root by definition.
│     Record critical, stop. Do not deploy a container.
├── NFS exported with no_root_squash or to * -> root-equivalent read
├── Redis / Mongo / ES / LDAP / memcached unauth -> data exposure, read first
├── SSH open and you hold a credential -> validate_access, then ssh-privesc
├── web:ui -> http_probe the API roots, not just the login page
└── version known -> vuln_scan, exploit_search, exploit_run(check=true)
```

## The data services that hand it over

- **Docker API 2375/2376** — `/version` answers, then `/containers/json`. No
  TLS client auth means anyone on the network can start a container with the
  host root mounted. That is root, not "an exposure". Record it and do not
  create a container: mounting `/` is a write.
- **NFS** — `showmount -e`, then read the export options. `no_root_squash`
  means local root is remote root; export to `*` means anyone can mount.
- **Redis** — `INFO server` with no password. `CONFIG GET dir` and `CONFIG GET
  dbfilename` are read-only; the classic escalation writes `authorized_keys`,
  which is a write. Record first; escalate only with approval.
- **MongoDB** — `isMaster`/`hello` unauthenticated is the database.
- **Elasticsearch** — `GET /` and `/_cat/indices`; every index is probably
  every record the company has.
- **Memcached** — `stats`; session tokens often live there.
- **LDAP** — anonymous rootDSE (`ldapsearch -x -H ldap://TARGET -s base`),
  then the base DN.

Read-only probes only until the exposure is recorded. A test write to Redis or
Mongo destroys evidence and can break the app.

## SSH: the config is the finding

With a credential:

```
remote_exec("sshd -T 2>/dev/null | grep -Ei 'permitroot|passwordauth|pubkey|allowusers'")
remote_exec("cat /etc/ssh/sshd_config")
```

`PermitRootLogin yes`, `PasswordAuthentication yes` on an internet-facing box,
or an empty `AllowUsers` are findings. `~/.ssh/authorized_keys` and
`known_hosts` on the account are credentials for other hosts.

## Web stack

Probe the panel, then the API root, because the panel is guarded and the API
often is not:

```
/jenkins /api/json        Jenkins anonymous read
/grafana /api/health      Grafana version and health
/k8s /api/v1/namespaces   Kubernetes anonymous
/elasticsearch /_cat/indices
/.env /config.yml /docker-compose.yml   app secrets, if the server serves them
```

A JSON response with no login redirect is an unauthenticated panel. Record the
exact URL and what it disclosed.

## Privesc paths (after a shell, before claiming root)

`privesc_scan(host)` is read-only and covers the seven checks. Then verify by
hand with `remote_exec`:

```
sudo -l                                  NOPASSWD rules
find / -perm -4000 -type f 2>/dev/null   SUID
getcap -r / 2>/dev/null                  file capabilities
cat /etc/crontab; ls /etc/cron.*         cron
systemctl list-timers --all              timers
find /etc/systemd -writable -type f      writable unit files (root)
id; docker ps                            docker group is root
```

SUID and capabilities must be compared with the distro default: a SUID
`passwd` is not a finding, a SUID `find` is. A writable service file or PATH
entry is a path; a writable cron job running as root is root.

## Evidence first

- `vault_write` every probe output before analysing it. The report needs the
  raw evidence, not a summary of it.
- A finding is a URL plus a response, a credential plus a validated login, a
  sudo rule plus `sudo -l` output.
- "Probably vulnerable" is a hypothesis. `check=true` first, every time.

## Rules

- Read-only first and stay there while recording. Data-service writes (Redis
  `CONFIG SET`, Mongo inserts), Docker container creation and NFS mounts are
  all writes.
- One credential attempt per account. SSH is rate-limited and logged.
- Never delete, encrypt or rename data. Never restart a service. Never touch
  the database.
- No persistence: no new users, no SSH keys, no cron entries, no systemd units.
- Approval is required for any write, upload, or execution beyond the plan.
- No exploit templates against production application servers; check only.

## Workflows

- `data-services` — the unauthenticated services first
- `panel-check` — management panels and their API roots
- `ssh-privesc` — credential to shell to root, read-only
""",
        {
            "data-services": """# Workflow - triage data services

1. `service_probe(target)` - probes all twelve known server ports.
2. Any hit is a finding: record what answered and what it returned.
3. NFS: check for `no_root_squash`; that is the escalation.
4. Docker/Redis with no auth: that is root, report it as critical.
""",
            "ssh-privesc": """# Workflow — SSH to root, read-only

1. `cred_test(target, service="ssh")` — one attempt, ordered list.
2. Success: `validate_access(vector="ssh", ...)`; the credential is verified.
3. `remote_exec(host, "id; sudo -l; uname -a")` — context and sudo rules.
4. `privesc_scan(host)` — SUID, caps, cron, timers, writable units.
5. Verify the best lead by hand (`sudo -n <cmd>`, or a writable unit file).
6. Record `access:root` only with the command output that proves it.
""",
            "panel-check": """# Workflow - exposed management panels

1. `http_probe("http://TARGET:8080/")` etc. for each non-standard web port.
2. Try the API root: `/api/json` (Jenkins), `/api/v1/namespaces` (K8s),
   `/_cat/indices` (Elasticsearch), `/api/health` (Grafana).
3. A JSON response with no login redirect is an unauthenticated panel.
4. Record the exact URL and what it disclosed.
""",
        },
    ),
    (
        "postex-server",
        """name: postex-server
phase: post-ex
description: turn a shell on a server into credentials and coverage
requires: [credential]
tools: [privesc_scan, remote_exec, upload_file, vault_write, validate_access]
noise: low
blast_radius: medium
""",
        """# Post-ex - servers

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
""",
        {
            "server-harvest": """# Workflow - server harvest

1. `privesc_scan(target)` - sudo, SUID, groups (docker/lxd), cron, writable paths.
2. `remote_exec` to read app configs: .env, docker-compose.yml, config/*.yml.
3. `vault_write` each config as evidence before extracting secrets.
4. Credentials found feed `cred_test` on other hosts and `validate_access`.
""",
        },
    ),
    (
        "recon-macos",
        """name: recon-macos
phase: recon
description: recognise a Mac and find its open services without scanning it
requires: []
tools: [mdns_discover, net_scan, smb_enum, cred_test]
noise: low
blast_radius: low
""",
        """# Recon - macOS

Macs announce themselves. Bonjour/mDNS tells you the model, the hostname and
every service it offers, often before you send a single packet to a port.

## Order

```
1. mDNS         -> mdns_discover (the Mac's own announcement)
2. ports        -> net_scan depth=ports
3. SMB (if any) -> smb_enum (macOS ships SMB too)
```

## What identifies a Mac

| record | meaning |
|---|---|
| `_ssh._tcp` | Remote Login is on, port 22 |
| `_rfb._tcp` | Screen Sharing, port 5900 |
| `_afpovertcp._tcp` | AFP, port 548 - Macs only, this is the giveaway |
| `_device-info._tcp` | TXT record with `model=MacBookPro18,3` - the exact hardware |
| `_airplay._tcp` | Apple media, common on Macs and Apple TVs |

`_afpovertcp` and `_device-info` together are conclusive: it is a Mac.

## Ports that matter

| port | service |
|---|---|
| 22 | SSH (Remote Login) |
| 5900 | Screen Sharing / ARD |
| 548 | AFP |
| 445 | SMB |
| 3283 | Apple Remote Desktop |

## Rules

- Read-only. Do not authenticate here.
- Record the model string; it maps to the macOS version range and its CVEs.
""",
        {
            "bonjour-identify": """# Workflow - identify a Mac with Bonjour

1. `mdns_discover(target)` - unicast mDNS to port 5353.
2. Look for `_afpovertcp` or a `model=` TXT record. Either proves macOS.
3. `net_scan(target, depth="ports")` to confirm 22/5900/445.
4. Record: macOS, model, and which remote-access services are exposed.
""",
        },
    ),
    (
        "attack-macos",
        """name: attack-macos
phase: attack
description: get SSH or Screen Sharing access to a Mac
requires: []
tools: [cred_test, web_crack, http_probe, exploit_search, privesc_scan, run_command, validate_access]
noise: low
blast_radius: medium
""",
        """# Attack — macOS

A Mac is a personal machine with one account, a keychain, and services the
owner never turned off. The attack is short and quiet: find the account name,
then SSH or Screen Sharing with the user's own password. No lockout policy to
fight, no spraying, and a GUI session that unlocks more than a shell does.

## What the host tells you

| signal | meaning |
|---|---|
| 22/tcp, `OpenSSH_9.x` banner | SSH, Remote Login is on |
| 5900/tcp, mDNS `_rfb._tcp` | Screen Sharing or ARD is on |
| 3283/tcp | Apple Remote Desktop control channel |
| 548/tcp, `_afpovertcp._tcp` | AFP file sharing |
| 445/tcp, `_smb._tcp` | SMB file sharing |
| 5000/7000, `_airplay._tcp`, `_raop._tcp` | AirPlay receivers |
| mDNS `_device-info._tcp` `model=MacBookPro18,3` | the Mac, by model |
| mDNS `_companion-link._tcp` | Handoff/Continuity, a personal Mac |

Bonjour is the identity: `avahi-browse -art` or `dns-sd -B _services._dns-sd._udp`
then query each service. The `model=` TXT record proves `device:macos` and gives
the hardware generation, which decides which CVEs apply.

## Finding the account name

The short name is predictable: `firstname`, `flastname`, `firstlast`, or the
full name lowercased. Hints, in order of reliability:

- **Bonjour computer name** — `MacBook-Pro`, `Johns-MacBook-Air`, `studio-mac`.
- **SSH banner and the login prompt** — macOS prints the hostname in the shell
  prompt after login, and the banner often names it.
- **SMB share name** — a home share is often `<shortname>`.
- **Screen Sharing login window** — some configurations list users.
- **AFP/SMB guest access** — `Public` folders, and mount names that carry the
  account.

A personal Mac is usually one user. The hostname tells you whether it is a
personal laptop or a shared studio machine, and that changes the blast radius
of a GUI session.

## Decision tree

```
What is advertising?
├── _rfb._tcp on 5900 -> Screen Sharing: the same account password, a GUI
│     └── connecting can lock or disconnect the local user -> approval
├── 22/tcp -> SSH: one credential from the short-name list, then validate
├── _afpovertcp._tcp on 548 -> AFP: guest/public shares first
├── _smb._tcp on 445 -> SMB: guest shares, then the same account
└── device:macos + OS build -> exploit_search for that build, check only
```

## Screen Sharing

RFB on 5900 is the strongest foothold on a Mac: the session has a GUI, so it
can unlock the keychain and reach what a shell cannot. ARD on 3283 is the
management channel and uses the same account.

- Authentication is the account password; VNC-only auth is the weakest mode.
- **Connecting is disruptive**: it can lock the console user out or show a
  prompt. Ask the operator before opening a GUI session.
- One attempt per account. There is no lockout, but you may be seen.

## SSH

`cred_test(target, service="ssh")` with the short-name list and one password —
usually the same account password the user set. On success,
`validate_access(vector="ssh", ...)` makes it a verified credential.

From the shell: `~/.ssh` keys and `known_hosts` are credentials for other
hosts; `privesc_scan(target, platform="macos")` covers sudo rules, launch
agents and world-writable paths. Read-only.

## AFP and SMB sharing

AFP 548 is deprecated but alive on older Macs. Guest access to a `Public`
folder is read-only listing; a share that answers without a password is a
finding. SMB on a Mac is the same account, so a credential that worked on SSH
or Screen Sharing is the one to try — once.

## FileVault and data at rest

You cannot verify FileVault remotely before authentication. Do not guess. With
a credential, `fdesetup status` is read-only, and "FileVault is Off" is a real
finding: the disk is readable to anyone with physical access. Never dump the
keychain — list that it exists and stop.

## Rules

- One credential attempt per account. Personal Macs rarely lock out, but the
  login prompt is visible to the user.
- A GUI session is disruptive. Get approval before Screen Sharing.
- Do not dump the keychain, do not read personal files, do not touch Mail or
  Photos. Scope is access, not data.
- No persistence: no launch agents/daemons, no login items, no new users, no
  SSH key additions, no MDM profile changes.
- Do not disable SIP, FileVault, or Gatekeeper; do not change OS updates.
- Note the macOS build for CVE matching; do not run exploit templates that
  could kernel-panic a personal machine without approval.

## Workflows

- `bonjour-identify` — model, services, account hints
- `macos-ssh` — credential to verified SSH access
""",
        {
            "bonjour-identify": """# Workflow — Bonjour identification

1. `avahi-browse -art` (or `dns-sd -B _services._dns-sd._udp local`) from the
   assessment host on the same segment.
2. Read `_device-info._tcp` TXT `model=` — record `device:macos` and the model.
3. Map services: `_rfb._tcp` (Screen Sharing), `_afpovertcp._tcp` (AFP),
   `_smb._tcp` (SMB), `_airplay._tcp` (AirPlay).
4. `net_scan` the host for 22, 548, 5900, 3283 to confirm.
5. Derive account-name candidates from the Bonjour computer name.
6. Record the service map before any credential attempt.
""",
            "macos-ssh": """# Workflow - macOS SSH access

1. `mdns_discover` or `net_scan` to confirm 22/tcp.
2. `cred_test(target, service="ssh")` with the short-name list.
3. On success: `validate_access(vector="ssh", ...)`.
4. `privesc_scan(target, platform="macos")` for what the account can become.
""",
        },
    ),
    (
        "postex-macos",
        """name: postex-macos
phase: post-ex
description: escalate and collect on a Mac you already hold
requires: [credential]
tools: [privesc_scan, remote_exec, upload_file, vault_write, validate_access]
noise: low
blast_radius: medium
""",
        """# Post-ex - macOS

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
""",
        {
            "macos-privesc": """# Workflow - macOS privilege escalation

1. `privesc_scan(target, platform="macos")`.
2. `NOPASSWD` in sudo output is the fastest path - read exactly what it allows.
3. World-writable entries in `/Library/LaunchDaemons` run as root at boot.
4. `~/.ssh` keys are credentials for other hosts; record them, do not use blindly.
""",
        },
    ),
    (
        "recon-windows",
        """name: recon-windows
phase: recon
description: map a Windows host before touching credentials
requires: []
tools: [net_scan, smb_enum, http_probe, cred_test]
noise: low
blast_radius: low
""",
        """# Recon - Windows

Windows tells you almost everything before authentication. Collect it first;
every later step depends on knowing whether this host is domain-joined, what
build it is, and whether it will talk to you anonymously.

## Order

```
1. ports        -> net_scan depth=ports
2. SMB detail   -> smb_enum
3. winrm/rdp    -> ssmb_enum output + port state
4. OS build     -> the SMB banner and sysinfo (once you have a credential)
```

## What to read out of `smb_enum`

- **signing: False** - the host does not require SMB signing. That is a relay
  opportunity, and a finding on its own.
- **shares** - `IPC$` plus anything readable is worth listing.
- **users** - enumerated users are a wordlist for later, nothing more.
- **guest / null session** - if anonymous works, you have a foothold without a
  password.

## Ports that matter

| port | service | why |
|---|---|---|
| 445 | SMB | shares, signing, exec |
| 135 | RPC | enumeration, lateral |
| 3389 | RDP | interactive access |
| 5985/5986 | WinRM | remote exec with a credential |
| 88 | Kerberos | domain controller |
| 389/636 | LDAP | directory enumeration |

## Rules

- This phase is read-only. No credential attempts yet.
- Record signing state as a finding, not a note - it is a real weakness.
""",
        {
            "smb-surface": """# Workflow - SMB surface

1. `net_scan(target, depth="ports")` - confirm 445.
2. `smb_enum(target)` - signing, shares, users.
3. Note signing=False and any readable share as findings.
4. Stop. Credentials are the next phase.
""",
        },
    ),
    (
        "attack-windows",
        """name: attack-windows
phase: attack
description: get a foothold on Windows without password spraying
requires: []
tools: [cred_test, smb_enum, vuln_scan, exploit_search, win_exec, privesc_scan, run_command, validate_access]
noise: medium
blast_radius: high
""",
        """# Attack — Windows

Windows is not one attack surface; it is five sharing a host: SMB, RDP, WinRM,
Kerberos and the discovery/announcement layer. Read all five before touching a
credential. Spraying is last and needs approval, because a lockout on a domain
account is an incident the client will see.

## What the host tells you unauthenticated

| port | service | what it gives |
|---|---|---|
| 445 | SMB | shares, signing state, dialect, users, guest |
| 139 | NetBIOS | legacy SMB, hostname |
| 135 | RPC | endpoint mapper, enumeration |
| 3389 | RDP | NLA vs no NLA, cert, NTLM info (domain, host, build) |
| 5985/5986 | WinRM | remote exec with a credential |
| 3702/udp | WS-Discovery | hostname and device type, no auth |
| 88 | Kerberos | domain controller |
| 389/636 | LDAP | directory, anonymous bind |

Then the facts: `service:smb`, `service:rdp`, `service:winrm`,
`smb:signing_off`, `share:smb`, `device:vendor`.

## Decision tree

```
smb_enum first.
├── guest or null session lists shares -> share:smb, record the readable ones
├── signing: False -> relay is POSSIBLE. Note it. Do not relay.
├── users enumerated -> a wordlist. Not a licence to spray.
├── a credential in the vault -> validate_access, then win_exec whoami /priv
├── no credential, known build -> vuln_scan (MS17-010 and friends), check=true
└── still nothing, operator approves -> one spray pass: one password, many users
```

## SMB: what to read

`smb_enum(target)` gives signing, dialect, shares, users and guest state.

- **signing: False** — the host does not require SMB signing. A relay is
  possible; it needs a coercion primitive and is disruptive. Record
  `smb:signing_off` and move on unless the operator asked for the relay.
- **Guest / null sessions** — `smbclient -N -L //TARGET` and `rpcclient -U '' -N
  TARGET` are read-only enumeration. A share list without a password is a
  finding; a readable share is a bigger one, with a path.
- **Dialect** — `SMB1` means an old build. `SMB3` with signing means the basics
  are right.
- **Share names** — `ADMIN$` or `C$` appearing without a credential is an
  access-control bug. Record it; do not mount it.

Never brute force SMB, and never run a second pass on the same account.

## RDP and WinRM

- **RDP** — `nmap -p3389 --script rdp-ntlm-info TARGET` is check-only and
  returns domain, hostname and OS build over the negotiation. NLA vs non-NLA
  comes from the same handshake: non-NLA exposes a pre-auth login surface and
  is a finding. Do not attempt RDP logins until you hold a credential.
- **WinRM** — 5985 is HTTP inside the LAN, 5986 is TLS. With a credential,
  `win_exec(target, "whoami /priv", protocol="winrm")` is the proof of access.

## WS-Discovery and the announcement layer

3702/udp answers without authentication and identifies the host as a
workstation or a device, sometimes with a model string. Free identification,
quiet, and not an attack path by itself.

## Prove access before escalating

An accepted SMB credential is not proof of privilege. Prove it:

```
win_exec(target, "whoami /priv", protocol="winrm")
win_exec(target, "whoami /groups", protocol="winrm")
validate_access(...)   -> credential:any
```

`whoami /priv` with `SeImpersonatePrivilege` is the potato family;
`whoami /groups` with Domain Admin membership is a different finding. Then
`privesc_scan(target, platform="windows")`: AlwaysInstallElevated, unquoted
service paths, `cmdkey /list` saved credentials, and the privilege list.
Confirm by reading, not by exploiting.

## Credentials: presence, not spray

- Reuse a verified credential from the vault on the next in-scope host.
  `validate_access` costs one attempt and is the cheapest win in the run.
- `smb_enum` users are a wordlist for a later pass, not a target list now.
- Spraying follows `attack-cred-spray`: **one password across many accounts,
  never many passwords against one**. It needs explicit operator approval and
  it is loud in the SIEM.
- Kerberos: if the host is a DC, `attack-ad-recon` is the runbook — AS-REP
  roasting and kerberoasting material, not SMB guessing.

## Rules

- No `secretsdump`, no LSASS, no SAM/NTDS dump, no DCSync. Policy refuses them
  and they are not needed to prove access.
- No spraying without approval. A lockout on a domain account is a visible
  outage and a real incident for the client.
- One credential attempt per account per run; assume a five-attempt lockout.
- No persistence: no scheduled tasks, no services, no registry run keys, no
  new accounts.
- No destructive commands, no AV/EDR tampering, no log clearing.
- Record every failure. "We tried and it did not work" is coverage, not a gap.
- Domain-joined hosts: credentials are worth more than files. Collect the map,
  not the data.
- Record everything with `vault_write` before analysing it.

## Workflows

- `smb-surface` — read everything, touch nothing
- `prove-access` — credential to verified administrative execution
- `privesc-windows` — read-only escalation checks
""",
        {
            "smb-surface": """# Workflow — SMB surface

1. `net_scan(target, depth="ports")` — confirm 445, 3389, 5985.
2. `smb_enum(target)` — signing, dialect, shares, users, guest.
3. Null/guest session: `smbclient -N -L //TARGET`, one enumeration pass.
4. `nmap -p3389 --script rdp-ntlm-info TARGET` — domain, host, build, NLA.
5. Record `smb:signing_off`, `share:smb`, `service:rdp`, `service:winrm`.
6. Stop. Credentials are the next phase, not this one.
""",
            "prove-access": """# Workflow - prove Windows access

1. `cred_test(target, service="smb")` - short ordered list.
2. On success: `validate_access(vector="smb", ...)` stores the credential.
3. `win_exec(target, "whoami /priv", protocol="winrm")` - the proof.
4. `privesc_scan(target, platform="windows")` - what the account can become.
""",
            "privesc-windows": """# Workflow - Windows privilege escalation

1. `privesc_scan(target, platform="windows")` runs five read-only checks.
2. Lead with `SeImpersonatePrivilege` - that is the potato family.
3. `cmdkey /list` entries are saved credentials; they often unlock other hosts.
4. `AlwaysInstallElevated` set means any MSI runs as SYSTEM.
5. Confirm the finding by reading, not by exploiting.
""",
        },
    ),
    (
        "recon-network-gear",
        """name: recon-network-gear
phase: recon
description: identify switches, firewalls and APs and map the topology
requires: []
tools: [snmp_probe, net_scan, http_probe, cred_test]
noise: low
blast_radius: low
""",
        """# Recon - network gear

Switches, firewalls and APs rarely speak HTTP well but they almost always speak
SNMP, and SNMP is where the identity lives.

## Order

```
1. ports        -> net_scan depth=ports (161/udp, 22, 23, 443, 830)
2. SNMP identity -> snmp_probe depth=identity
3. interfaces    -> snmp_probe depth=interfaces
4. neighbours    -> snmp_probe depth=neighbours  (LLDP/CDP)
5. VLANs         -> snmp_probe depth=vlan
```

## What each step gives you

- **identity**: `sysDescr` carries the exact model and firmware version, which is
  what you need for CVE lookup. `sysName` is usually the device's real hostname,
  and `sysLocation` is often a physical location - both are the kind of detail
  an asset inventory would love to have.
- **interfaces**: every port and its state. A port that is `up` with no traffic
  is interesting; a port that is `down` is not.
- **neighbours**: the LLDP/CDP table names the *other* devices. This is how you
  walk the topology without scanning - each switch tells you what it is plugged
  into.
- **vlan**: VLAN names leak purpose (`MGMT`, `PCI`, `VOICE`, `GUEST`).

## Read-only community found?

That is a finding, not a foothold. Record it, then move to `attack-network-gear`.
Do not write to the device - a bad SNMP write can reconfigure a switch.
""",
        {
            "snmp-identity": """# Workflow - SNMP identity

1. `snmp_probe(target)` - sweeps the common communities at depth=identity.
2. Read `sysDescr`: it usually contains vendor, model and firmware.
3. Record the finding: an open read community is CWE-521 / info disclosure.
4. Immediately follow with depth=interfaces if it answered.
""",
            "topology": """# Workflow - topology from the device itself

1. Pick a switch whose SNMP answered.
2. `snmp_probe(target, depth="neighbours")` - LLDP first, CDP as fallback.
3. Every neighbour name is another device you now know exists.
4. Repeat on each new device. You are building the map from the inside.
""",
        },
    ),
    (
        "attack-network-gear",
        """name: attack-network-gear
phase: attack
description: get administrative access to a switch, firewall or AP
requires: []
tools: [cred_test, http_probe, web_crack, snmp_probe, vuln_scan, exploit_search, run_command]
noise: medium
blast_radius: high
""",
        """# Attack — enterprise network gear

Firewalls, controllers and access points; switches have their own runbook
(`attack-switch`). The rule here is that the device runs the network, so the
blast radius is a building. Everything is read-only assessment: identity,
topology, exposure, firmware. If a step could drop a link, it is a no.

## What tells you it is network gear

| signal | meaning |
|---|---|
| 161/udp answers | SNMP; the identity lives here |
| `sysDescr` contains `Cisco IOS`, `Junos`, `FortiGate`, `ArubaOS`, `PAN-OS` | vendor and model |
| 22/tcp with `SSH-2.0-Cisco-1.25` or `SSH-2.0-JUNOS` | management SSH |
| 23/tcp open | telnet admin — a finding on its own |
| 443 with a management cert CN | appliance; the CN often names the model |
| 830/tcp | NETCONF over SSH (Junos) |
| `upnp_probe` gives a model + serial | SOHO-class device, use `attack-router` |

## Decision tree

```
Does 161/udp answer?
├── no  -> read banners: SSH version string, TLS cert CN, HTTP title
└── yes
    ├── identity: sysDescr, sysName, sysLocation, sysContact
    ├── interfaces + LLDP/CDP neighbours -> the topology, without scanning
    ├── VLAN table -> segment names (MGMT, PCI, VOICE, GUEST)
    ├── private community reads -> config access; record, never write
    └── vendor + firmware -> vuln_scan, check only
```

## SNMP: read everything, write nothing

`snmp_probe depth=identity` gives `sysDescr` (vendor, model, firmware),
`sysName` (the real hostname) and `sysLocation` (a physical location — an asset
inventory would pay for this). Then interfaces, neighbours and VLANs.

A **write** community that reads (`private`, `write`, or a custom string) means
the running config is readable and writable through SNMP. That is
administrative access without a password. Record it as a critical finding with
the community string as evidence. Do not set a single OID: an SNMP write can
reconfigure an interface or a VLAN and drop every port on the device.

`attack-switch` covers the switch-specific walks (MAC table, ARP, per-port
states). This page is the generic gear version: firewalls, WLCs, APs.

## SSH and telnet defaults

- `cred_test(target, service="ssh")` — one pass: `cisco`/`cisco`,
  `admin`/`admin`, `admin`/blank, `manager`/`manager`, `admin`/`password`.
- **Telnet 23 open is a finding** even if you do not log in: cleartext admin
  over the LAN.
- AAA lockout is shared with the engineers who manage the device. One attempt
  per account, then stop and record.

## Web management

`http_probe` 443, read the certificate CN and the HTML title, and note whether
the UI is reachable from the assessment host at all. A management UI on the
same VLAN as user workstations is a segmentation finding. Do not attempt to
change settings from the UI.

Config backup endpoints are worth a read, not a write: some appliances expose
`/backup`, `/config`, or a `download running-config` endpoint that is weaker
than the login. A readable config means local users, RADIUS secrets and SNMP
communities — record it as evidence.

## Vendor notes

- **Cisco IOS/IOS-XE** — SSH or SNMP read; the enable secret is in the config
  if you can read it (`show running-config` is post-ex). NX-OS lives on 22/443.
- **Juniper Junos** — 830 NETCONF, SSH; `show configuration` is the prize.
- **FortiGate** — 443 admin; old builds shipped `admin`/blank.
- **Aruba/HPE** — web UI and SSH; some ProCurve builds ship no password.
- **Palo Alto PAN-OS** — 443 management; version in the login page footer.
- **pfSense/OPNsense** — 443, version on the login page; default
  `admin`/`pfsense`.

## What admin access is worth (and why you stop)

The running config is the single most valuable artefact: local users, SNMP
communities, RADIUS/TACACS secrets, syslog targets, and other trusted hosts.
Reading it is `postex-network-gear`. In the attack phase you stop at the
credential and the finding.

## Rules

- **No SNMP writes.** Read-only walks only; a write OID can reconfigure the
  device.
- **Never** `reload`, `write memory`, `erase startup-config`, `shutdown`, or
  change an ACL, route, VLAN or interface.
- One credential attempt per account. AAA lockout locks out real engineers.
- `vuln_scan` check-only against network gear: a crash is a site outage.
- Do not flash firmware, do not change management access, do not create users.
- One device at a time, and stop if it is clearly production infrastructure.
- No persistence and no anti-forensics. The evidence is the credential and the
  config, not a foothold.

## Workflows

- `ssh-defaults` — management access, one attempt per account
- `snmp-write` — read a write community without writing to it
""",
        {
            "ssh-defaults": """# Workflow - SSH defaults

1. Confirm 22/tcp open with `net_scan depth=ports`.
2. `cred_test(target, service="ssh")` - it uses a short ordered list, not a spray.
3. Success: the credential is verified and stored.
4. Failure: record it, do not retry a list. AAA lockout locks engineers out too.
""",
            "snmp-write": """# Workflow - writable SNMP

1. `snmp_probe depth=identity` with write communities: private, write, admin.
2. If a write community reads, treat it as administrative access.
3. Record as a finding with the community string as evidence.
4. Do NOT write OIDs. Read-only assessment only.
""",
        },
    ),
    (
        "postex-network-gear",
        """name: postex-network-gear
phase: post-ex
description: turn admin access on network gear into coverage and credentials
requires: [credential]
tools: [remote_exec, snmp_probe, vault_write, validate_access, cred_test]
noise: low
blast_radius: medium
""",
        """# Post-ex - network gear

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
""",
        {
            "config-harvest": """# Workflow - config harvest

1. `remote_exec(target, "show running-config")` (Cisco) or the vendor equivalent.
2. `vault_write` the output as evidence before analysing it.
3. Extract every credential-bearing line and record each as a finding.
4. Feed those credentials into `cred_test` on the rest of the scope.
""",
        },
    ),
    (
        "attack-appliance-web",
        """name: attack-appliance-web
phase: attack
description: get into an appliance web GUI when credentials and CVEs come up empty
requires: []
tools: [http_probe, web_surface, content_discovery, web_crack, vuln_scan, exploit_run, upnp_probe]
noise: medium
blast_radius: low
""",
        """# Attack - appliance web GUI

# Attack

> **How attack mode works now.** You do not choose the commands. Recon
> establishes facts; the planner picks an attack-plan template that fits those
> facts; the Kali container runs the whole plan; the result is reviewed and the
> next template is tried if it did not succeed. Your job is to read the brief,
> run the one call it names, and record what came back.
>
> These pages are the reasoning behind the templates: what to look for and what
> it means. They are worth reading before you write notes, not instead of
> executing the plan.


Routers, printers, cameras and NAS boxes are the most common web app you will
meet on a LAN, and they are weak in consistent ways. Work the list; do not
invent.

## Order of attack

```
0. UPnP / SSDP            -> upnp_probe    (find the model, the serial, the maps)
1. vendor defaults        -> web_crack
2. the device's own serial -> web_crack reads it from the status page
3. forced browsing        -> http_probe the admin pages directly
4. firmware CVE           -> vuln_scan, exploit_run
5. CGI parameter injection -> http_probe with crafted data
```

## 0. UPnP first - it is free and it identifies the box

`upnp_probe(target)` speaks SSDP to port 1900, fetches the device
description, and lists the router's port mappings. Three reasons to run it
before anything else:

- It returns **modelName and serialNumber** - the two things you need for CVE
  lookup and for the serial-as-password trick.
- It lists **every forwarded port**, which is the router's actual WAN exposure.
- If `AddPortMapping` is advertised unauthenticated, **anyone on the LAN can
  punch a hole through the firewall** without a password. That is a finding on
  its own - record it, do not exercise it.

TR-069 is worth one probe too: port **7547/tcp** (CWMP) is the ISP management
channel, and a reachable ACS endpoint is a classic consumer-router weakness.

## 1. Defaults, then the serial

`web_crack` tries the appliance defaults and then reads the serial number out
of the device's own unauthenticated pages and JavaScript. This matters: Verizon
Fios units ship with the admin password set to the **serial number**, and the
status page prints that serial to anyone who asks. It is not guessing if the
device tells you.

Stop at three attempts. Appliance logins lock out and a lockout ends the test.

## 2. Forced browsing - the login page is not the app

An appliance often checks authentication on the login page and forgets to check
it on the pages behind it. Request them directly:

```
http_probe("https://TARGET/admin")
http_probe("https://TARGET/status.cgi")
http_probe("https://TARGET/cgi-bin/system.cgi")
```

**Judge by the body, not the status code.** A `302` to `/login` whose body still
carries interface names, MACs or firmware versions is an access-control finding,
not a redirect. Record it.

Also try path tricks: `/admin`, `/admin/`, `/./admin`, `/%2e/admin`,
`/cgi-bin/../cgi-bin/`.

## 3. Hidden endpoints live in the JavaScript

The UI is a single-page app; every API path it uses is in the bundle.

```
http_probe("https://TARGET/js/app.js")
```

Grep the JS for `/api/`, `/cgi-bin/`, `.cgi`, `fetch(`, `XMLHttpRequest`. Those
are your real endpoints, and they are usually less guarded than the HTML pages.

## 4. Firmware CVE

Fingerprint the model and firmware exactly (status page, `/version`, server
header, HTML comment). Then `vuln_scan` and `exploit_search` on the model
string. Appliance CVEs are overwhelmingly unauthenticated command injection in
`/cgi-bin/*.cgi`, evaluated through `system()` or `popen()`.

If `exploit_run` finds a module, use it. If not, the injection point is still
worth a manual test:

```
http_probe("https://TARGET/cgi-bin/x.cgi?cmd=id", method="GET")
```

## 5. Injection points

Appliance CGIs take parameters straight from the request. Test with a marker
that proves execution without harming anything:

- `;id`
- `|id`
- `$(id)`
- backtick id

A response containing `uid=` is command execution as the web user - usually
root, because appliance daemons run as root.

## Rules

- Three credential attempts, never a loop. Lockout is the enemy.
- Low and slow: these boxes have tiny CPUs and you are on your own LAN.
- Record every attempt, including the failures. The report needs them.
- Do not touch firmware update endpoints unless the operator asks - a bad flash
  bricks the device.
""",
        {
            "serial-password": """# Workflow - serial as password

The cheapest real win on consumer network gear.

1. `http_probe("https://TARGET/")` - unauthenticated status page.
2. `http_probe` the JS bundle; serials and models sit in config blobs.
3. `web_crack(target)` - it extracts the serial and tries it as the password.
4. On success the credential is verified and stored; the device is yours.
""",
            "forced-browsing": """# Workflow - forced browsing

1. From `content_discovery` or the JS bundle, list candidate admin paths.
2. `http_probe` each one directly, no cookie.
3. Read the BODY. A login redirect that still returns device data is a finding.
4. Confirm by requesting the same page with a bogus cookie - if it still leaks,
   authentication is not enforced.
""",
            "cgi-injection": """# Workflow - CGI command injection

1. Find CGI endpoints: `content_discovery(wordlist="common")`, then the JS.
2. Identify parameters from `web_surface`.
3. Test a benign marker: `;id`, `|id`, `$(id)`.
4. Look for `uid=` in the response. That is execution.
5. Record it as a finding with the exact request as evidence.
""",
        },
    ),
    (
        "attack-web-auth",
        """name: attack-web-auth
phase: attack
description: get past a login form without breaking it
requires: []
tools: [web_login, cred_test, browse]
noise: medium
blast_radius: low
""",
        """# Attack — web authentication

A login form is a hypothesis: "default credentials work here". Test it once,
properly, then record the verdict.

## Decision tree

```
Do you have a username and password to try?
├── no  -> try defaults: admin/admin, admin/password, root/root
└── yes
    ├── it worked -> validate_access(web, ...) then record the credential
    ├── it failed once -> try ONE more pair, never a loop
    └── twice failed -> mark the hypothesis failed and move on
```

## Rules

- Two attempts per form. Lockout is real and it ends the engagement.
- Never spray a password list at a login form. That is `cred_test` on a
  protocol, not this.
- A verified login is a credential finding, with the URL as evidence.

## Workflows

- `login-form` — identify and submit the form
- `default-creds` — the short default list worth trying
""",
        {
            "login-form": """# Workflow — login form

1. `web_surface(target)` to find the form and its field names.
2. `web_login(target, username, password)` — it drives a real browser.
3. Success is judged from observable state, not from the model's opinion.
4. On success: `validate_access(vector="web", ...)` then record the credential.
""",
            "default-creds": """# Workflow — default credentials

Ordered, appliance-first. Try at most two.

1. `admin` / `admin`
2. `admin` / `password`
3. `root` / `root` (network gear)
4. `admin` / `1234` (IoT, printers)

If the target is a known vendor, the manual's default beats this list.
""",
        },
    ),
    (
        "attack-smb",
        """name: attack-smb
phase: attack
description: enumerate SMB and test one credential, nothing louder
requires: []
tools: [smb_enum, cred_test]
noise: medium
blast_radius: low
""",
        """# Attack — SMB

SMB usually means Windows, which means the estate behind it.

## Decision tree

```
Port 445 open?
├── no  -> stop, this runbook does not apply
└── yes
    ├── null session readable -> record shares, look for readable ones
    ├── have a credential      -> validate_access(smb) and enumerate as that user
    └── nothing               -> record dead_end, move on
```

## Rules

- `smb_enum` first. Signing, shares and users decide everything else.
- A readable share with sensitive files is a finding: record the path.
- Never brute force SMB. Account lockout on a domain is an outage.

## Workflows

- `enum` — signing, shares, users
- `auth` — test one credential you already have
""",
        {
            "enum": """# Workflow — SMB enumeration

1. `smb_enum(target)` — quick mode first (signing, shares, users).
2. If signing is disabled, note it: relay is possible.
3. Readable share names go into the asset tree as findings.
4. Full mode (`mode="full"`) only when quick mode gave you a reason.
""",
            "auth": """# Workflow — SMB authentication

1. You need a credential from `cred_test`, `web_login` or the vault.
2. `validate_access(vector="smb", username=..., password=...)`.
3. On success, record the credential as verified with its scope.
4. Do not try the same credential on every host in a loop; the plan asks for one.
""",
        },
    ),
    (
        "attack-cred-reuse",
        """name: attack-cred-reuse
phase: attack
description: a verified credential is the cheapest way into the next host
requires: [credential]
tools: [validate_access, cred_test, smb_enum]
noise: low
blast_radius: low
""",
        """# Attack — credential reuse

Once a credential is verified anywhere, testing it on the next in-scope host is
cheaper and quieter than any exploit. This is the highest-value step in the plan.

## Decision tree

```
Is there a verified credential in the vault?
├── no  -> stop, go earn one
└── yes
    ├── untested in-scope host with a matching service -> validate_access
    ├── worked   -> record verified credential + host
    └── failed   -> record the failure, do not retry elsewhere blindly
```

## Rules

- Reuse is one attempt per host, not a spray. Lockout is shared per account.
- Track where a credential is known-good; that is the lateral map.
- Report every host the same credential opens. That is the finding.

## Workflows

- `reuse` — test one credential on one host
""",
        {
            "reuse": """# Workflow — reuse

1. Pick the credential from the vault (verified=true).
2. Pick the next in-scope host exposing a matching service.
3. `validate_access(vector=..., username=..., password=...)`.
4. Record the verdict against that step. Do not generalise without a test.
""",
        },
    ),
    (
        "attack-vuln-scan",
        """name: attack-vuln-scan
phase: attack
description: find a known vulnerability before guessing
requires: []
tools: [vuln_scan, exploit_search, sqlmap_scan]
noise: medium
blast_radius: low
""",
        """# Attack — vulnerability scanning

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
""",
        {
            "scan": """# Workflow — scan

1. `vuln_scan(target)` with the default tag set.
2. Each finding is recorded with severity and matched URL.
3. Pick the highest-severity finding that fits the tech stack.
4. Do not re-scan the same target with different severities to fish for results.
""",
            "candidates": """# Workflow — exploit candidates

1. `exploit_search("<product> <version>")` — offline, touches nothing.
2. For each candidate, note whether the version matches exactly.
3. A version mismatch means it probably will not work: say so.
4. Never run exploit code you did not get from a vetted toolkit.
""",
        },
    ),
    (
        "postex-privilege",
        """name: postex-privilege
phase: post-ex
description: prove what access actually buys you, and no more
requires: [access]
tools: [validate_access, ad_enum, smb_enum, hash_crack]
noise: low
blast_radius: medium
""",
        """# Post-exploitation — prove the access

You already have a way in. This phase answers: how far does it reach?

## Decision tree

```
What did you get?
├── local user on a host -> can you read anything sensitive?
├── domain user          -> ad_enum (bloodhound) for paths
├── admin on a host      -> what does it reach? not: what can you break?
└── hash, no password    -> hash_crack against the small list
```

## Rules

- Prove reach with read-only actions. Do not modify the target.
- No persistence, no new accounts, no disabling of logging.
- The finding is "admin on X reaches Y", with the evidence that shows it.

## Workflows

- `reach` — what this access can read or reach
- `escalate` — turn a shell-level credential into root
- `ad-path` — turn a domain user into a path
""",
        {
            "reach": """# Workflow — reach

1. With the credential, list what it can read (shares, users, configs).
2. Record the boundary: which hosts and services accept it.
3. That boundary is the finding. Do not exceed it.
""",
            "escalate": """# Workflow — escalate to root

You have SSH access. Root is a separate finding.

1. `privesc_scan(host)` — one pass: sudo rules, SUID, caps, groups, cron,
   kernel. Read-only, uploads nothing.
2. Read its findings. A passwordless sudo rule is root immediately.
3. `remote_exec(host, "sudo -l")` to confirm the rule by hand before claiming it.
4. SUID/capabilities: compare against the distro default before believing one is
   exploitable. A SUID `find` is a shell; a SUID `passwd` is not.
5. If a checker or binary is genuinely needed, `upload_file` puts it in /tmp and
   `remote_exec` runs it. Uploads need approval.
5. Anything that writes (adding a user, editing sudoers) is refused, and that is
   correct: proving root is the job, keeping it is not.

Read-only steps run freely. Anything else needs the operator's `/confirm`.
""",
            "ad-path": """# Workflow — AD path

1. `ad_enum(domain, dc, username, password, mode="bloodhound")`.
2. Read the collection summary; note escalation paths, do not exploit them yet.
3. `ad_enum(mode="adcs")` if certificate services are present.
4. Record candidate paths as findings with the evidence that supports each.
""",
        },
    ),
    (
        "report",
        """name: report
phase: report
description: write findings with evidence, and say what was not tested
requires: []
tools: [vault_write, vault_read, vault_search]
noise: low
blast_radius: none
""",
        """# Report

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
""",
        {
            "write": """# Workflow — write the report

1. `vault_read` the asset tree findings and the engagement journal.
2. For each finding: host, evidence, impact, remediation.
3. Add the coverage section from the plan's blocked steps.
4. `vault_write("kb/findings.md", ...)` then finish.
""",
        },
    ),
    (
        "attack-router",
        """name: attack-router
phase: attack
description: take a SOHO router from UPnP fingerprint to admin without an outage
requires: [web:ui]
tools: [upnp_probe, http_probe, web_crack, content_discovery, vuln_scan, exploit_search, cred_test, run_command]
noise: medium
blast_radius: high
""",
        """# Attack — SOHO router

A router is the one host on the LAN that owns the LAN: it hands out addresses,
it owns the WAN edge, and a careless click can turn it into a brick or take the
site offline. Everything below is chosen because it is reversible; the
irreversible moves are listed as hard no's and are not negotiable.

## What tells you it is a SOHO router

| signal | meaning |
|---|---|
| 80 redirects to 443, self-signed cert | appliance web UI |
| `Server: lighttpd`, `mini_httpd`, `Boa`, `GoAhead` | embedded HTTP stack |
| 1900/udp answers SSDP with `InternetGatewayDevice` | UPnP is on |
| 7547/tcp answers | TR-069, the ISP management channel |
| `/login.cgi`, `/loginStatus.cgi`, `/cgi-bin/*.cgi`, `/HNAP1/` | vendor CGI front end |
| `device:model` + `device:serial` from UPnP | the box has named itself |

The last row is the whole game. A router that gives up its model and serial
without a password has also told you what its default admin password probably is.

## Decision tree

```
Do you have device:model / device:serial from UPnP yet?
├── no  -> upnp_probe: SSDP, description, mappings. Free and quiet.
└── yes
    ├── read-only SOAP: GetExternalIPAddress, GetStatusInfo,
    │   GetGenericPortMappingEntry 0..N  -> WAN IP + forward table
    ├── serial known -> web_crack (vendor defaults, then the serial)
    │     ├── success -> credential:web, access:admin. Stop and record.
    │     └── 3 failures -> stop. A lockout ends the test and is visible.
    ├── unauthenticated page still leaks data -> access-control finding
    └── model + firmware -> vuln_scan, exploit_search, exploit_run(check=true)
```

## UPnP SOAP: read-only, and it is the fingerprint

The device description is a model/serial feed. The SOAP control endpoint
(`/upnp/control/WANIPConn1`, `/ctl/IPConn`, `/upnp/control/WANCommonIFC1`)
answers three things without a password:

- `GetExternalIPAddress` — proves the WAN address and that the call worked.
- `GetStatusInfo` — uptime and connection state.
- `GetGenericPortMappingEntry` with `NewPortMappingIndex=0..N` — the forward
  table, which is the router's real WAN exposure.

Stop there. `AddPortMapping` and `DeletePortMapping` change configuration on a
production box: capability is a finding, exercising it is an outage.

This SOAP parser family is a known bug class. Zyxel **CVE-2025-13942** is
unauthenticated OS command injection through crafted UPnP SOAP requests on
EX3510-B0 firmware through 5.17(ABUP.15.1)C0 (CVSS 9.8). Trail of Bits'
abandoned-hardware work on the Netgear WGR614v9 went the other way: three
exploitation routes against `upnpd`, ending in ROP into `system()` with the
payload parked in NVRAM ("bashsledding"). Both say the same thing: fingerprint
the model and firmware exactly, map it to a CVE, and run the vetted check. Do
not hand-craft injection at a live gateway.

## Vendor defaults, then the serial

The cheapest real win is not guessing — the device tells you the password:

- **Verizon Fios / CR1000B** — admin password is the serial number, and the
  unauthenticated status page prints the serial. `web_crack` extracts it and
  tries it.
- **Arris/Surfboard** — `admin` / `password`, or `admin` / serial.
- **Zyxel** — `admin` / `1234`, or `admin` / blank on older builds.
- **TP-Link** — `admin` / `admin`.
- **Netgear** — `admin` / `password`, or the serial on some Nighthawk builds.
- **ASUS** — `admin` / `admin` on first boot.
- **Huawei/ONT** — `admin` / `admin`, or `root` / `admin`.

Cap is **three attempts**, then stop. Appliance UIs throttle and lock out, and
a locked admin account is a visible incident.

## CGI surface and path tricks

```
/login.cgi  /loginStatus.cgi  /status.cgi  /system.cgi  /setup.cgi
/cgi-bin/luci  /cgi-bin/*.cgi  /goform/*  /apply.cgi  /HNAP1/
```

Request them unauthenticated and judge by the **body**, not the status code. A
302 to `/login` whose body still carries interface names, MACs or firmware is
an access-control finding. Try `/admin`, `/admin/`, `/./admin`, `/%2e/admin`
and a bogus cookie before calling a page protected.

## Firmware CVE

Fingerprint from `/status`, `/version`, the `Server` header, HTML comments and
the UPnP description. Then `vuln_scan`, `exploit_search`, and `exploit_run`
with `check=true` first. Appliance CVEs are overwhelmingly unauthenticated
command injection in CGI or SOAP — which is exactly what a check tells you.

## Rules

- **Login lockout:** three password attempts maximum, then record and stop.
- **Never factory-reset.** It erases the owner's config and cannot be undone
  remotely.
- **Never write WAN, PPPoE, LAN, DHCP or VLAN settings**, firewall rules, or
  port mappings. That is the outage.
- **Never flash firmware** and never touch the update endpoint. A bad flash
  bricks the device.
- Do not reboot. It is a visible outage and may lose unsaved config.
- Evidence first: a response body, a mapping list, a working credential. "It is
  probably a CR1000B" is a hypothesis, not a fact.
- No persistence, no new admin accounts, no scheduled tasks.
- One router at a time. Blast radius here is a household or an office, not a
  host.

## Workflows

- `identify` — model, serial, mappings, firmware
- `admin` — defaults then the serial, capped at three
""",
        {
            "identify": """# Workflow — identify the router

1. `http_probe("http://TARGET/")` and `https://` — title, `Server` header, TLS
   subject, redirect target.
2. `upnp_probe(target)` — SSDP, description fetch, `device:model`,
   `device:serial`, `device:vendor`, `device:firmware` facts.
3. Read-only SOAP: `GetExternalIPAddress`, `GetStatusInfo`, then
   `GetGenericPortMappingEntry` for index 0 upward until it errors.
4. `content_discovery` for `/cgi-bin/` paths only if the UI is not obvious.
5. Record the model and firmware before any credential attempt — that pair is
   what `vuln_scan` needs.
""",
            "admin": """# Workflow — router admin access

1. `web_crack(target, url="https://TARGET", max_attempts=3)` — it tries vendor
   defaults first, then the serial number it reads from the device.
2. If the serial was not extracted, take it from the `device:serial` fact and
   try it once by hand through `cred_test`/`web_login`.
3. On success: `validate_access(vector="web", ...)`. The credential is the
   finding; stop.
4. On three failures: record each attempt, note lockout risk, and move to the
   CVE path. Do not retry in a later pass in the same engagement.
""",
        },
    ),
    (
        "attack-switch",
        """name: attack-switch
phase: attack
description: read a managed switch through SNMP and find its management surface
requires: [service:snmp]
tools: [snmp_probe, cred_test, http_probe, vuln_scan, run_command]
noise: low
blast_radius: high
""",
        """# Attack — managed switch

A switch is a boring answer to an interesting question: it already knows every
MAC, every VLAN and every neighbour on the segment. You do not need to scan the
network if you can read the switch. This is the highest value-per-packet target
on a corporate LAN and the one where a single wrong write takes a floor offline.

## What tells you it is a switch

- 161/udp answers; `sysDescr` contains `Cisco IOS`, `Cisco NX-OS`, `Junos`,
  `ArubaOS`, `ProCurve`, `ExtremeXOS`, `Huawei VRP`, `MikroTik RouterOS`.
- 22/tcp SSH banner with a vendor string; 23/tcp telnet on older builds.
- LLDP/CDP neighbours visible from the next device's SNMP.
- Many MAC addresses on one port (uplink) — the shape of a switch.
- Web UI on 443 with a management certificate naming the model.

## Decision tree

```
Does 161/udp answer?
├── no  -> net_scan depth=ports. Then try the web UI / SSH banner.
└── yes
    ├── sysDescr -> vendor, model, firmware     (identity)
    ├── ifDescr + ifOperStatus                  (ports, uplinks)
    ├── dot1qVlanStaticName                     (VLAN names: MGMT, PCI, VOICE)
    ├── dot1dTpFdbAddress + dot1dTpFdbPort      (MAC table -> who is where)
    ├── ipNetToMediaPhysAddress                 (ARP -> IP to MAC)
    ├── public AND private both read?           -> read-only access to all of it
    ├── 23/tcp open, or HTTP admin without TLS  -> management exposure finding
    └── vendor defaults -> cred_test, ONE attempt per account
```

## Read-only SNMP, and nothing else

Communities to try are `public` (read) and `private` (often read too, and on
old kit write). Read the whole management view:

```
sysDescr.0           1.3.6.1.2.1.1.1.0     vendor, model, firmware
sysName.0            1.3.6.1.2.1.1.5.0     the device's real hostname
sysLocation.0        1.3.6.1.2.1.1.6.0     the room it is in
ifDescr / ifOperStatus  1.3.6.1.2.1.2.2    every port and its state
dot1qVlanStaticName  1.3.6.1.2.1.17.7.1.4.1.1   VLAN names and IDs
dot1dTpFdbAddress    1.3.6.1.2.1.17.4.3.1.1      MAC table
dot1dTpFdbPort       1.3.6.1.2.1.17.4.3.1.2      MAC -> bridge port
ipNetToMediaPhysAddress 1.3.6.1.2.1.4.22.1.2     ARP table
```

`snmp_probe depth=identity|interfaces|neighbours|vlan` wraps the first four.
The VLAN names alone are a classification of the whole network: `MGMT` means
there is a management path, `PCI` means scope matters, `VOICE` means phones,
`GUEST` means isolation is supposed to exist.

## The MAC table is an asset inventory

`dot1dTpFdbAddress` plus the OUI is a list of every device on the segment,
including ones no scan would find (sleeping laptops, printers, cameras). Map
MAC to bridge port and you have the physical port each device sits on. That is
a finding in itself: segmentation is not what the diagram says it is.

## Management surface

- **Telnet 23** — cleartext admin. A finding, not a door to knock on.
- **HTTP-only admin** — same.
- **SSH with vendor defaults** — `cred_test` once per account: `cisco`/`cisco`,
  `admin`/`admin`, `admin`/blank, `manager`/`manager`. AAA lockout locks out
  real engineers.
- **Config backup endpoints** — many switches expose `/backup`, TFTP upload of
  the running config, or a `copy running-config tftp:` path behind the UI.
  Reading a config is post-ex, not something to force.

## Walk commands that do the job

```
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1            identity
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.2.2          interfaces + states
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.17.7.1.4.1.1 VLAN names
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.17.4.3.1.1   MAC table
snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.4.22.1.2     ARP table
```

`-v2c` only; `-v3` needs a credential you do not have yet. One walk each, then
stop. The `dot1d` table gives every MAC and the bridge port it sits on; combine
it with the ARP table to get IP to MAC to physical port.

## Findings worth recording

1. SNMP readable with `public` (and worse, `private`) — full topology to any
   host on the segment.
2. Telnet or HTTP admin enabled.
3. VLAN names that disclose purpose, or a flat VLAN where the design promised
   segmentation.
4. A MAC table that shows devices no one documented.
5. Firmware at an end-of-support build (`sysDescr` version -> `vuln_scan`).

## Rules

- **Read-only SNMP only.** Never `set` an OID. A bad write reconfigures a
  switch and drops every port.
- **Never** `reload`, `write memory`, `erase startup-config`, `shutdown` an
  interface, or change a VLAN — that is an outage and likely unrecoverable in
  a maintenance window you do not control.
- One attempt per account on SSH/telnet. Lockout is shared with the engineers.
- Do not run `vuln_scan` with exploitation templates against network gear:
  a crash means a broadcast storm's worth of users offline. Check-only.
- No persistence. No local accounts, no TACACS/RADIUS changes, no ACL edits.

## Workflows

- `snmp-enum` — identity through VLANs and MAC table
- `mgmt-surface` — SSH, telnet, web admin, defaults
""",
        {
            "snmp-enum": """# Workflow — SNMP enumeration

1. `snmp_probe(target)` — identity sweep, `public` then `private`.
2. `snmp_probe(target, depth="interfaces")` — port list and states.
3. `snmp_probe(target, depth="vlan")` — VLAN IDs and names.
4. MAC table and ARP: walk `dot1dTpFdbAddress`/`dot1dTpFdbPort` and
   `ipNetToMediaPhysAddress` through `run_command` if the probe does not cover
   them.
5. Record topology facts: VLAN count, uplink ports, undocumented devices.
6. Stop before any write OID. The tree keeps what you read.
""",
            "mgmt-surface": """# Workflow — management surface

1. `net_scan(target, depth="ports")` — 22, 23, 80, 443, 830, 161.
2. `http_probe` on 80/443: read the title and the certificate subject; the CN
   usually names the model.
3. Telnet or plain HTTP open -> record as a management-exposure finding. Do not
   log in over cleartext.
4. `cred_test(target, service="ssh")` — one pass, vendor defaults.
5. Exact firmware from `sysDescr` -> `vuln_scan` with check-only templates.
""",
        },
    ),
    (
        "attack-printer",
        """name: attack-printer
phase: attack
description: open a printer's web admin and read what it stores, without printing
requires: [port:631]
tools: [http_probe, web_crack, content_discovery, snmp_probe, upnp_probe, run_command, validate_access]
noise: low
blast_radius: medium
""",
        """# Attack — printer

A printer is a server with a paper tray: embedded Linux, an unpatched web
admin, SNMP, an IPP queue, and a hard disk full of other people's documents. It
is rarely in the patch cycle, rarely in the asset inventory, and almost always
on the flat LAN.

## What tells you it is a printer

| signal | meaning |
|---|---|
| 631/tcp IPP answers | CUPS/IPP front end |
| 9100/tcp open | raw PJL/PostScript port |
| 515/tcp open | LPD |
| 161/udp `sysDescr` with `HP`, `Xerox`, `Canon`, `Ricoh`, `Brother` | SNMP identity |
| mDNS `_ipp._tcp`, `_printer._tcp`, `_pdl-datastream._tcp` | Bonjour advertising |
| web UI on 80/443 with a printer logo and a job queue | embedded admin |
| 1900/udp `urn:schemas-upnp-org:device:Printer` | UPnP |

## Decision tree

```
Is 631 or 9100 answering?
├── 631 -> IPP: read attributes and the job queue first
├── 9100 -> PJL: @PJL INFO ID / STATUS / CONFIG only
├── 80/443 -> web admin: snapshot the pages, then defaults
├── 161 -> SNMP: model, serial, contact, sometimes address book
└── all     -> web_crack defaults (max 3), then validate_access
```

## IPP on 631 — read the queue, do not submit

Read-only operations are the whole value:

```
Get-Printer-Attributes     model, firmware, serial, supported formats
Get-Jobs                   queued jobs: names, owners, document titles
Get-Printer-Description    location, admin contact, DNS-SD name
```

`ipptool` (part of CUPS) speaks it directly:
`ipptool -tv ipp://TARGET/ipp/print get-attributes.test`.
Do **not** call `Submit-Job`, `Cancel-Job` or `Purge-Jobs` on a production
printer: submitting prints paper, cancelling destroys someone's document, and
purging wipes the queue.

## PJL on 9100 — INFO only

A raw connection to 9100 accepts PJL. The read-only commands are:

```
@PJL INFO ID          model, firmware
@PJL INFO STATUS      error and paper state
@PJL INFO CONFIG      trays, memory, disks
@PJL FSDIRLIST NAME="0:/" ENTRY=1  list stored files, only if filesystem access is enabled
```

Never send `@PJL ENTER LANGUAGE`, `@PJL FSQUERY`, `@PJL DEFAULT`, or any
`@PJL RESET`/NVRAM command. Those change state or erase configuration.

## Web admin and default credentials

HP Embedded Web Server, Xerox CentreWare, Konica Minolta PageScope, Ricoh
Web Image Monitor, Canon Remote UI, Brother Web Based Management. The
vendors' own setup guides document the defaults; common ones are `admin` with a
blank password, `admin`/`admin`, `admin`/`1111` (Xerox), `admin`/`12345678`
(Konica Minolta). Try **three**, then stop — printer logins lock and the
lockout is visible to staff.

What an admin session is worth, in order:

1. **Stored print jobs / job storage** — held documents with names on them.
2. **Address book / LDAP settings** — a directory bind account and password.
3. **Scan-to-folder / SMB configuration** — a domain credential and a share path.
4. **Firmware and config** — read as evidence; changing it is the no.

## SNMP tells you the rest

`public` on 161 gives `sysDescr`, model, serial, firmware, page count, contact
and location. Some HP printers expose address-book objects; that is the
juiciest SNMP read on a printer. Do not `set` any OID.

## Success facts

`device:model`, `device:serial`, `credential:web`, `access:admin`, and a
printed-down job list. A readable web admin with a blank password is
`access:admin` — record it and stop probing.

## Read the config page before trying credentials

Unauthenticated vendor status pages (`/hp/device/DeviceInformation`,
`/status`, `/general/status.html`, `/web/guest/...`, `/cgi-bin/dynamic/...`)
often print:

- model, serial, firmware, page count;
- network config, including the Wi-Fi PSK on some models;
- SMTP server and the address-book/LDAP bind account;
- the scan-to-folder SMB path and its username.

Read them before touching the login. That page is a finding even if the
credentials never fall.

## Rules

- **Never print a test page on a production printer** unless the operator
  approves it in writing. It burns paper and toner and announces you.
- **Never retrieve or download a stored document** beyond confirming the job
  name is visible — the content is other people's data. Retrieval needs
  operator approval.
- Never purge, cancel or reorder the queue.
- Never flash firmware, restore a config, format the disk, or reset NVRAM.
- Never change scan-to-email/SMB/LDAP settings.
- No persistence: no new users, no scheduled jobs, no SNMP write.

## Workflows

- `identify` — IPP/PJL/SNMP fingerprint and queue read
- `admin` — web surface and capped default credentials
""",
        {
            "identify": """# Workflow — printer identification

1. `net_scan(target, depth="ports")` — 631, 9100, 515, 161, 80, 443.
2. If 9100 is open: send `@PJL INFO ID` and `@PJL INFO STATUS` through
   `run_command` (`printf '@PJL INFO ID\\r\\n' | nc -w3 TARGET 9100`). Read-only.
3. If 631 is open: `ipptool` Get-Printer-Attributes and Get-Jobs. Record queue
   length and job owners as a privacy finding, not job contents.
4. `snmp_probe(target)` for model, serial, contact and location.
5. `http_probe("https://TARGET/")` for the admin UI title — it names the family.
""",
            "admin": """# Workflow — printer admin

1. `http_probe` the root and `/index.html`, `/hp/device/DeviceInformation`,
   `/web/guest/en/websys/webArch/mainFrame.cgi` (vendor-dependent).
2. `web_crack(target, max_attempts=3)` — vendor defaults only, no wordlist.
3. Success: `validate_access(vector="web", ...)` and record `access:admin`.
4. Read, do not change: job storage list, address book, LDAP config, scan
   targets. Each is a finding.
5. Stop at three failures. Record the lockout risk instead of retrying.
""",
        },
    ),
    (
        "attack-camera",
        """name: attack-camera
phase: attack
description: ONVIF and RTSP enumeration, then admin access without recording people
requires: [port:554]
tools: [web_crack, http_probe, content_discovery, upnp_probe, run_command, validate_access]
noise: medium
blast_radius: medium
""",
        """# Attack — IP camera

Cameras are the most common always-on Linux box on a small network: they run a
web server, an RTSP server and an ONVIF stack, they are rarely patched, and
they are frequently installed and forgotten with the default password. They are
also the one device class where the ethical line is drawn by the operator, not
by the tool. Enumerate hard; do not watch people.

## What tells you it is a camera

| signal | meaning |
|---|---|
| 554/tcp open, `RTSP/1.0` to `OPTIONS` | RTSP streaming |
| 80/8080/8000/2020 answers `/onvif/device_service` | ONVIF |
| 37777 / 8000 open | Dahua / Hikvision private SDK |
| mDNS `_rtsp._tcp`, UPnP `MediaServer` | it advertises itself |
| web UI titled `Hikvision`, `Dahua`, `Axis`, `Reolink`, `Amcrest` | vendor web admin |
| `device:model` from ONVIF `GetDeviceInformation` | model and firmware |

## Decision tree

```
Is 554 open?
├── yes -> RTSP OPTIONS / DESCRIBE: server header names the stack
├── ONVIF on 80/8080/2020?
│    ├── WSDL fetch -> which actions are offered
│    ├── GetDeviceInformation (often no auth) -> model, firmware, serial
│    ├── GetProfiles -> stream URIs and codecs
│    └── GetSystemDateAndTime -> no auth by spec, proves the SOAP path
├── web UI -> web_crack vendor defaults (max 3)
└── success -> credential:web, access:admin. One auth check, then stop.
```

## ONVIF: the API that names the device

Every camera that speaks ONVIF exposes `/onvif/device_service`. Fetch the WSDL
first (`GET /onvif/device_service?wsdl` or `/onvif/device_service` with a SOAP
envelope) — it lists exactly which actions this firmware implements. Then send
SOAP:

- `GetDeviceInformation` — manufacturer, model, firmware version, serial,
  hardware id. Often **unauthenticated**, and it is everything `vuln_scan`
  needs.
- `GetProfiles` — media profiles with RTSP URIs.
- `GetCapabilities` — PTZ, imaging, events.
- `GetSystemDateAndTime` — no auth required by the spec; a clean check that
  SOAP works.

Authenticated calls (`GetUsers`, `GetNetworkInterfaces`, `GetStreamUri`) take a
WS-Security `UsernameToken` with a digest password. Account enumeration: some
firmware returns a distinct SOAP fault for a valid user with a wrong password
versus an unknown user. That difference is a finding; do not turn it into a
spray.

## Default credentials and vendor notes

The defaults are public in every vendor's manual: `admin`/blank,
`admin`/`admin`, `admin`/`12345` (older Hikvision), `root`/`pass`,
`admin`/`password`, `admin`/`123456`. Try **three**, then stop — cameras lock
accounts and some start an audible/visible tamper alarm.

## RTSP: prove the stream exists, then stop

`DESCRIBE rtsp://TARGET/Streaming/Channels/101` (Hikvision) or
`rtsp://TARGET/cam/realmonitor?channel=1&subtype=0` (Dahua) returns SDP with
codecs and resolution. Unauthenticated DESCRIBE proves an open stream — that is
a finding. Pull **at most one frame** to confirm, and only if the operator asked
for it; a frame can contain people, and that is a privacy decision, not a
technical one.

## Success facts

`device:model`, `device:serial`, `credential:web`, `access:admin`,
`service:rtsp`. Record the ONVIF response as evidence.

## What a camera admin session is worth

1. **ONVIF users** — `GetUsers` returns names and levels; a config backup
   sometimes returns password digests.
2. **Stream and snapshot URLs with embedded credentials** — one URL unlocks
   every viewer on the LAN.
3. **Firmware version** — maps to the CVE list and often identifies the SDK.
4. **Recording path** — SD card, NFS or an FTP target, frequently an
   unauthenticated share.
5. **Cloud/P2P serial** — pairing ID for the vendor cloud; with it, remote
   access works from anywhere.

Read the user list, stream config and firmware. Do not download footage.

## Rules

- **No recording.** One auth-check frame at most, with operator approval. No
  continuous capture, no stored video, no time-lapse.
- Do not browse private spaces on a PTZ. Move nothing.
- Never flash firmware, restore config, or reboot a camera — a dead camera is
  a security failure the owner will notice, and some are on alarm circuits.
- No persistence: no ONVIF users, no new admin accounts, no snapshot uploads.
- Three credential attempts maximum, then record lockout risk and stop.
- Do not enable/disable motion detection or tamper alarms.

## Workflows

- `onvif-identify` — WSDL, device info, profiles
- `access` — web defaults, ONVIF auth, one stream check
""",
        {
            "onvif-identify": """# Workflow — ONVIF identification

1. `net_scan(target, depth="ports")` — 554, 80, 8080, 8000, 2020, 37777.
2. `run_command` a SOAP `GetDeviceInformation` POST to
   `http://TARGET/onvif/device_service` with `Content-Type: application/soap+xml`.
3. Read manufacturer, model, firmware and serial. Record `device:model`.
4. `GetProfiles` for stream URIs; `GetCapabilities` for PTZ/imaging.
5. Stop before any authenticated action. Identify, then hand to `access`.
""",
            "access": """# Workflow — camera access

1. `http_probe` the web UI; note the vendor login page.
2. `web_crack(target, max_attempts=3)` — documented vendor defaults only.
3. ONVIF: retry `GetDeviceInformation`, then `GetUsers` with a
   UsernameToken if a credential is in hand.
4. On success: `validate_access(vector="web", ...)`, record `access:admin`.
5. RTSP: `DESCRIBE` once. One frame only with operator approval, then stop.
""",
        },
    ),
    (
        "attack-nas",
        """name: attack-nas
phase: attack
description: walk a NAS share-first, then try its admin panel, read-only
requires: [service:smb]
tools: [smb_enum, service_probe, http_probe, web_crack, content_discovery, run_command, validate_access]
noise: low
blast_radius: low
""",
        """# Attack — NAS and file server

A NAS is a file server that nobody patched: it holds the backups, the family
photos and the company's only copy of the accounts database. The shares are
usually the way in, and they are usually misconfigured in the same three ways.
Everything here is read-only, because a NAS is the worst possible place to
prove a point by deleting something.

## What tells you it is a NAS

| signal | meaning |
|---|---|
| 445/139 SMB, `dialect: SMB3`, `signing: False` | Samba or a NAS SMB stack |
| 2049 NFS + 111 rpcbind | exports |
| 548 AFP | old Mac-era NAS |
| 80/443 + 5000/5001 | Synology DSM web admin |
| 8080/443 + 8081 | QNAP QTS web admin (branded title) |
| 80/443 with `TrueNAS` title | TrueNAS/FreeNAS |
| mDNS `_smb._tcp`, `_afpovertcp._tcp`, `_adisk._tcp` | it advertises itself |
| 873 rsync banner | an rsync module is exposed |
| 3260 iSCSI | a block target, not a share |

## Decision tree

```
Is 445 open?
├── yes -> smb_enum: signing, dialect, guest, share list
│     ├── empty share list without a credential -> guest access (finding)
│     ├── readable share -> list top level only. That is the finding.
│     └── signing off -> note it, do not relay
├── 2049 open -> NFS: rpcinfo -p, showmount -e
│     ├── export to * or 0.0.0.0/0 -> anyone can mount it
│     ├── no_root_squash -> root on your box is root on the export
│     └── listing only. Never mount read-write.
├── 873 open -> rsync: list modules, then list a module read-only
└── web admin -> web_crack defaults (max 3), then read the UI
```

## SMB first: the three classic misconfigurations

1. **Guest / null sessions.** `smbclient -N -L //TARGET` with no credential.
   A share list that answers without auth is `share:smb`, and read access to a
   share is the finding. Record the share name and one directory level.
2. **Signing disabled.** `smb:signing_off`. It means a relay is *possible*; it
   is reported, not exercised. Relaying needs a coercion primitive and is
   disruptive.
3. **Weak or reused admin credentials.** One credential attempt per account.
   Do not spray a NAS — its lockout is per-account and the admins share it.

## NFS: exports are the quiet door

```
rpcinfo -p TARGET              # what RPC services exist
showmount -e TARGET            # the export list and who it is exported to
```

- `export to 0.0.0.0/0` or `*` — the export is world-mountable. A finding.
- `no_root_squash` — your local root maps to root on the export. `share:nfs_root_squash`.
- Mount **read-only** at most (`mount -o ro,nolock`), list the top level, and
  unmount. Do not write, create, chmod or delete anything on an export. A
  mistaken write to `/` on an export is a data-loss incident.

## Admin panel and backups

Default panels: Synology DSM (`admin`, blank until set), QNAP QTS
(`admin`/`admin`), TrueNAS (`admin` with the password from setup), TerraMaster
(`admin`/`admin`). Three attempts, then stop.

What an admin session is really worth:

- **Backup repositories** — Hyper Backup, Time Machine sparsebundles under
  `_adisk._tcp`, Veeam agents, `@Recycle`, `.snapshot` folders. Backups hold
  credentials for everything they protect and are usually unencrypted.
- **Shared folders and permissions** — a permission map showing what is
  readable by `guest` or `everyone`.
- **Cloud sync (Cloud Station/Cloud Sync/Hybrid Backup Sync)** — a second
  credential pair, often for an external provider.
- **Scheduled tasks** — they often run as root; read the list, change nothing.

## Success facts

`share:smb`, `share:nfs`, `share:nfs_root_squash`, `credential:web`,
`access:admin`, and a documented path to a share. A readable share from an
unauthenticated session is a finding even without a password.

## Rules

- **Read-only listing only.** `ls` the top level of a share and stop. Do not
  download, copy, move, chmod, or create anything.
- **Never delete, encrypt, rename or "test" a write.** A NAS is where the
  backups live; a write test is a data-loss incident.
- Never change shares, permissions, users or scheduled tasks.
- Never flash firmware or reset the box to factory.
- Do not mount NFS read-write. Do not mount SMB with credentials you did not
  verify.
- No persistence: no new users, no SSH keys, no sync jobs.
- Credential attempts capped at three per account.

## Workflows

- `shares` — SMB/NFS enumeration, guest access, read-only listing
- `admin-panel` — identify the panel, capped defaults, read what it stores
""",
        {
            "shares": """# Workflow — NAS shares

1. `smb_enum(target)` — signing, dialect, guest, share list.
2. `smb_enum(target, mode="null")` or `smbclient -N -L //TARGET` — does an
   unauthenticated share list answer?
3. For each readable share: list one level. Record names as evidence, download
   nothing.
4. `service_probe(target)` for NFS/rsync; then `showmount -e TARGET` and
   `rpcinfo -p TARGET`.
5. NFS: mount read-only if the operator approved, list the top level, unmount.
6. Record `share:*` facts and the export/guest evidence.
""",
            "admin-panel": """# Workflow — NAS admin panel

1. `http_probe` on 80/443/5000/5001/8080 — the title names the vendor.
2. `content_discovery` for the login endpoint if the root redirects.
3. `web_crack(target, max_attempts=3)` — vendor defaults only.
4. On success: `validate_access(vector="web", ...)`, record `access:admin`.
5. Read: shared folders and their ACLs, backup repositories, cloud sync
   accounts, scheduled task list. Each is a finding.
6. Do not touch, create, run or delete anything in the panel.
""",
        },
    ),
    (
        "attack-iot",
        """name: attack-iot
phase: attack
description: fingerprint and open an embedded device without bricking it
requires: [host:live]
tools: [upnp_probe, http_probe, web_crack, content_discovery, snmp_probe, run_command]
noise: medium
blast_radius: high
""",
        """# Attack — IoT and embedded devices

Smart plugs, hubs, cameras, doorbells, thermostats, TVs, speakers: cheap
embedded Linux with one job, no patch channel, and a web server written by
whatever contractor was cheapest. The way in is usually the web UI, the
firmware download, or the debug port. The way to fail is to brick it, and on an
embedded box that is often irreversible.

## What tells you it is an IoT device

| signal | meaning |
|---|---|
| UPnP description `urn:schemas-upnp-org:device:Basic:1` | generic embedded UPnP |
| `Server: lighttpd`, `uhttpd`, `GoAhead`, `Boa`, `mini_httpd` | tiny embedded HTTP |
| title with a vendor or a single word (`Shelly`, `Tasmota`, `Hue`) | device web UI |
| 23/tcp telnet | debug shell, often root with no password |
| 5353/udp mDNS `_http._tcp`, `_hue._tcp`, `_googlecast._tcp` | discovery |
| firmware download link (`/firmware.bin`, `/update`, `firmware.cgi`) | update endpoint |
| headers exposing `X-...` build strings or `Date: 1970` | no NTP, old firmware |

## Decision tree

```
What answered?
├── UPnP -> upnp_probe: model, serial, control URLs, firmware
├── web UI -> http_probe: title, Server, version strings, JS bundle paths
│     ├── defaults (3 max) -> access:admin
│     └── authenticated? -> the firmware endpoint is still readable
├── 23/tcp telnet -> connect once, read the banner, do NOT log in blindly
└── nothing -> the device is probably cloud-only; record that and move on
```

## Web UI first

`http_probe` the root and read the `Server` header and title, then fetch the JS
bundle (`/js/main.js`, `/static/app.js`, `/index.html`) — that is where the API
paths and version strings live. `content_discovery` with the `common` wordlist
finds `/cgi-bin/`, `/api/`, `/debug`, `/status`, `/config`, `/update`.

Default credentials are vendor-specific and documented: `admin`/`admin`,
`admin`/`1234`, `admin`/blank, `root`/`root`, `root`/blank. Try three, then
stop — cheap devices have no lockout but they do log.

## Firmware download exposure

Many devices serve their own firmware image at `/firmware.bin`, `/update`,
`/cgi-bin/firmware.cgi` or behind a firmware page with no auth. That is a real
finding: an attacker can download it, extract the root password hash, the
signing keys, the cloud broker credentials, and the update URL. Downloading one
image is read-only; **flashing anything is not**.

Also worth reading if it is exposed: `/proc`, `/sys`, `/debug`, `/status.xml`,
`/device.xml`, `/setup.xml`. Some expose running processes, memory and config
in plain text.

## Telnet and UART hints

Telnet 23 on an embedded device is usually a root shell with no password, and
it is almost always a deliberate maintenance door. Connect once, read the
banner, and record it — do not type `reboot`. UART hints you can record without
touching hardware: debug headers, `/console`, `/debug`, a serial console
advertised in the firmware, test pads visible in an install photo, baud rates
in a leaked boot log.

## Success facts

`device:model`, `device:vendor`, `device:firmware`, `credential:web`,
`access:admin`, `upnp:exposed`. A downloaded firmware image is evidence; record
its hash and keep it in the vault.

## What to do with a firmware image

The image is the best evidence on an IoT device and the thing that bricks it if
written back. Treat it as data:

- Store the image and its SHA-256 in the vault before unpacking it.
- `binwalk -e` or `unblob` to unpack; `strings` for hardcoded credentials, API
  keys, cloud broker URLs, update URLs, debug endpoints, root password hashes.
- Expect squashfs/UBIFS plus `/etc/shadow`, `/etc/config`, and NVRAM defaults.
- Never modify and re-upload the image. Never flash anything.
- A signing key or a plaintext cloud token inside the image is a critical
  finding, not a stepping stone.

## Rules

- **No bricking operations.** No firmware flash, no `mtd`/`fw_setenv`/`nvram`
  writes, no factory reset, no bootloader (U-Boot) poking, no watchdog
  disable, no power-cycle loops.
- Do not change cloud pairing, provisioning, network settings or device name —
  the owner loses the device from their app.
- Do not touch devices that are obviously life-safety or medical (locks, alarms,
  thermostats in winter, cameras on alarm circuits).
- Do not DOS a battery device: wake loops drain it.
- No persistence: no new users, no commands in autostart, no altered scripts.
- Credential attempts capped at three.

## Workflows

- `discover` — UPnP, mDNS, web header, firmware path
- `web-defaults` — capped credentials, then read-only config
""",
        {
            "discover": """# Workflow — IoT discovery

1. `upnp_probe(target)` — description, model, serial, control URL.
2. `http_probe("http://TARGET/")` — title, `Server`, any version string.
3. `content_discovery(target, wordlist="common")` — `/cgi-bin/`, `/api/`,
   `/debug`, `/config`, `/firmware.bin`, `/update`.
4. Fetch the JS bundle and grep it for endpoints and versions.
5. Record `device:model`, `device:firmware`, `upnp:exposed`. Do not fetch the
   firmware yet.
""",
            "web-defaults": """# Workflow — IoT web defaults

1. `web_crack(target, max_attempts=3)` — documented vendor defaults only.
2. On success: `validate_access(vector="web", ...)`, record `access:admin`.
3. Read: device config, network settings, cloud account, firmware version,
   update URL. Do not change any of them.
4. Firmware image readable without auth? Download it, hash it, and hand it to
   analysis — never flash it.
5. Stop. No reboot, no reset, no provisioning changes.
""",
        },
    ),
    (
        "attack-mobile-hotspot",
        """name: attack-mobile-hotspot
phase: attack
description: accept that the gateway is a phone, then find the real targets on it
requires: [net:hotspot]
tools: [run_command, http_probe, upnp_probe, net_scan, vault_write]
noise: low
blast_radius: low
""",
        """# Attack — mobile hotspot

The first fact changes everything: on a phone hotspot, the "router" is the
phone. There is no admin page to log into, no vendor default to try, no SOHO
router CVE that applies, and no configuration worth reading. Every router
template aimed at it is wasted work. Accept it, report it, and go find the
clients — they are the actual network.

## How you know, before touching anything

TERA records `net:hotspot` from the local network and SSID. The evidence:

| gateway | hands-out range | almost always |
|---|---|---|
| 172.20.10.1 | 172.20.10.0/28 | iPhone personal hotspot |
| 192.168.43.1 | 192.168.43.0/24 | Android personal hotspot |
| 192.168.42.1 / 192.168.44.1 | same /24 | Android tethering variants |
| SSID contains `iPhone`, `Android`, `Galaxy`, `Pixel`, `hotspot` | — | phone |

An iPhone hands out a `/28` — 14 addresses, tiny network, classic. Android
usually hands out a `/24`. Either way the gateway is the phone and its only
"services" are DHCP, DNS and NAT.

## Identifying the phone anyway

You do not need admin access to prove what the gateway is. Read the responses
it cannot suppress:

- **DHCP** — the gateway, the lease, the domain and the hostname hints.
- **DNS** — some iPhone builds answer for the name `iPhone`, Android for
  `android`; the reverse lookup on the gateway is often empty.
- **mDNS/Bonjour** — `_airplay._tcp` and `_companion-link._tcp` TXT records
  carry the device model (`model=iPhone15,2`, `model=MacBookPro18,3`).
- **HTTP** — port 80 on an iPhone is normally closed; a 200 with `AirTunes` or
  an `AirPlay` `Server` header identifies an Apple device. Android hotspots
  usually close 80 too.
- **UPnP** — normally absent. If `upnp_probe` answers on a hotspot, it is not
  the phone; it is a misconfigured device behind it.

Capture what each probe returned and record it as evidence. "The gateway is the
phone, model inferred from `_airplay` TXT" is a complete finding.

## Decision tree

```
Is net:hotspot in the facts?
├── yes
│    ├── do NOT run router templates. Ever.
│    ├── identify the phone via DHCP/DNS/mDNS/HTTP -> device:model (soft)
│    ├── enumerate clients: ARP table, mDNS browse, SSDP
│    └── per-client runbooks: windows, macos, printer, camera, nas
└── no -> this is a normal LAN. Use attack-router / attack-wifi-clients.
```

## The clients are the network

A hotspot exists to connect devices to the phone's uplink. The interesting
targets are the laptop, the tablet, the camera and the printer on it — and they
are all reachable from the attack host because the phone bridges them.

```
ip neigh                        # every client the host has talked to or heard
arp -an                         # same, with the MAC for OUI lookup
avahi-browse -art               # mDNS services and the names/brands behind them
nmap -sn 172.20.10.0/28         # ping sweep, only if the operator allows it
```

Then classify each client by MAC OUI and advertised service, and hand it to the
per-class runbook: `attack-windows`, `attack-macos`, `attack-printer`,
`attack-camera`, `attack-nas`, `attack-iot`.

## Success facts

`net:hotspot`, `net:mobile`, a soft `device:model` for the phone, `host:live`
and `service:advertised` for the clients. **The honest report says the gateway
is the phone and no admin access exists** — not that the router runbook failed.

## What to do with the client list

Every client on a hotspot is a candidate. Rank by what the device holds:

1. **macOS or Windows laptop** — credentials, SSH keys, browser sessions.
2. **NAS or printer** — shares, stored documents, address books.
3. **Camera** — streams and default credentials.
4. **Phone or tablet** — out of scope by default; a stranger's device is not a
   target.

Record each client on its own asset node, then open the matching runbook. The
report reads: "hotspot gateway is an iPhone (model from `_airplay` TXT); three
clients enumerated; client X is a Windows host with SMB signing off." That is
more useful than any router finding could be, and it is honest about the phone.

## Rules

- **Never run router templates against a hotspot.** `soho-router-access`,
  `appliance-web` and `upnp-audit` produce noise, cost iterations and cannot
  succeed. This is the whole point of the class.
- Do not attempt to "get into" the phone. iOS and Android are not the target
  and the runbooks are not there.
- Do not try to bypass the carrier tethering plan, change APN or abuse the
  hotspot subscription.
- Never deauthenticate or isolate clients from the hotspot.
- No traffic interception, no MITM without explicit operator approval.
- No persistence, and no changes to the phone's configuration (you cannot, and
  should not try).

## Workflows

- `identify-gateway` — prove the gateway is a phone
- `map-clients` — enumerate and classify the devices on the hotspot
""",
        {
            "identify-gateway": """# Workflow — prove the gateway is a phone

1. Read `net:hotspot` from the run facts; if absent, check the local subnet and
   SSID yourself.
2. Match the gateway against the table (172.20.10.1 iPhone, 192.168.43.1
   Android, and the /24 variants).
3. `http_probe("http://GATEWAY/")` — on a phone this normally fails or returns
   nothing. Record that, it is evidence of absence.
4. `upnp_probe(GATEWAY)` — expect no answer; if it answers, it is a device
   behind the phone, not the phone.
5. mDNS/DNS: `avahi-browse -art` and a reverse lookup on the gateway; record
   any `_airplay`/`_companion-link` model strings.
6. `vault_write` the finding: gateway is device X, no admin surface.
""",
            "map-clients": """# Workflow — map hotspot clients

1. `ip neigh` / `arp -an` — the ARP table is the client list; no scan needed for
   devices the host has already seen.
2. If the list is thin, `net_scan` the hotspot prefix (`172.20.10.0/28` or
   `192.168.43.0/24`) if the operator allows active discovery.
3. OUI lookup on every MAC; note Apple, Samsung, Intel, HP, Canon, Hikvision.
4. `avahi-browse -art`: `_device-info._tcp` gives Apple model strings,
   `_ipp._tcp` a printer, `_rtsp._tcp` a camera, `_smb._tcp` a NAS.
5. Classify each client and record it as an asset with its runbook:
   windows, macos, printer, camera, nas, iot.
6. Hand the highest-value client to its runbook. Do not spray the hotspot.
""",
        },
    ),
    (
        "attack-upnp",
        """name: attack-upnp
phase: attack
description: audit UPnP and SSDP, read actions only, never poke a hole
requires: [upnp:exposed]
tools: [upnp_probe, http_probe, run_command, vuln_scan, exploit_search]
noise: low
blast_radius: medium
""",
        """# Attack — UPnP and SSDP

UPnP is a management protocol with no authentication by design. It is the
single most useful unaudited surface on a home or small-office LAN: it names
the device, lists the WAN exposure, and on badly built firmware it accepts
commands as root. The audit is read-only. Writing a mapping is a change to
someone's firewall and on a production network that is an incident.

## The three steps of every UPnP audit

1. **Discover** — SSDP M-SEARCH on 239.255.255.250:1900.
2. **Describe** — fetch the `LOCATION` document and read the device/service list.
3. **Probe read-only SOAP actions** — the ones that return state.

## The M-SEARCH

```
M-SEARCH * HTTP/1.1
HOST: 239.255.255.250:1900
MAN: "ssdp:discover"
MX: 2
ST: ssdp:all
```

Each reply carries `LOCATION` (the description URL), `SERVER` (OS/UPnP stack
version) and `USN`. `upnp_probe` does this and follows the description for you.
The `SERVER` header is itself a version fingerprint: `Linux/3.x UPnP/1.0
MiniUPnPd/1.9` is old enough that the CVE list is short and known.

## The description document

`GET LOCATION` returns XML with:

- `friendlyName`, `manufacturer`, `modelName`, `modelNumber`, `serialNumber`,
  `firmwareVersion` — the identity, and `device:model` / `device:serial` facts
- `serviceList` — `serviceType` plus **`controlURL`**, the SOAP endpoints
- `deviceList` — embedded devices, each with its own services

The control URLs are the attack surface. On a gateway they are typically
`/upnp/control/WANIPConn1` and `/upnp/control/WANCommonIFC1`.

## Read-only SOAP actions

Send a SOAP envelope with the action name and arguments. The safe set:

| action | returns |
|---|---|
| `GetExternalIPAddress` | the WAN address — proves control works |
| `GetStatusInfo` | connection status, uptime |
| `GetConnectionTypeInfo` | IP connection type |
| `GetGenericPortMappingEntry` | one forward, by `NewPortMappingIndex` (0..N) |
| `GetSpecificPortMappingEntry` | one forward, by external port |
| `GetDefaultConnectionService` | which WAN connection the LAN routes to |

Walk `GetGenericPortMappingEntry` from index 0 until it faults. The result is
the device's **real WAN exposure list**: every port forwarded to something
inside. That is the finding — not the fact that you could add one.

The write actions are `AddPortMapping`, `DeletePortMapping`,
`SetConnectionType`, `SetFirewallConfig`. On production: never. Capability is
recorded from the description and faults; exercising it changes the firewall.

## Known vulnerable-device matching

- **Zyxel EX3510-B0, firmware through 5.17(ABUP.15.1)C0 — CVE-2025-13942.**
  Unauthenticated OS command injection through crafted UPnP SOAP requests,
  CVSS 9.8. Match the model and firmware from the description, then check with
  the vetted template. Do not hand-craft the injection at a gateway.
- **Netgear WGR614v9 and similar EOL boxes — Trail of Bits (2025).** Three
  routes against `upnpd`, including ROP into `system()` with the payload stored
  in NVRAM ("bashsledding"). The lesson for an operator: an old `upnpd` is
  often a root shell, and the model string tells you which one.
- **MiniUPnPd and SDK-upnp stacks** on old routers have a long injection
  history. `SERVER` plus `modelName` is enough for `vuln_scan`.
- **CallStranger (CVE-2020-12695)** abuses `SUBSCRIBE` callbacks for SSRF and
  amplification. Report it if the device advertises eventing; do not test it
  outside a lab.

## Success facts

`upnp:exposed`, `upnp:unauth_mapping` (only if the description advertises it
without auth — record capability, do not exercise it), `device:model`,
`device:serial`, `device:vendor`, `device:firmware`.

## Reading the mapping table

Walk `GetGenericPortMappingEntry` from index 0. Each entry is:

- `NewRemoteHost` — usually empty (anywhere); a value restricts the mapping to
  one source address.
- `NewExternalPort` — the WAN port; this is the real exposure.
- `NewInternalClient` — the LAN IP behind the hole. Name it.
- `NewInternalPort` / `NewProtocol` — where it forwards.
- `NewPortMappingDescription` — often the app or the hostname; free inventory.

Stop when the device faults (`SpecifiedArrayIndexInvalid`, error 713 for an
index past the end). Record the count and every entry: that list is the WAN
attack surface, and it is the thing an operator actually wants from a UPnP
audit.

## Rules

- Read-only actions only. No `AddPortMapping`, no `DeletePortMapping`, no
  `SetConnectionType` on anything in production.
- Capability is a finding; exploitation is an outage. Report the hole, do not
  punch it.
- No `SUBSCRIBE` floods and no SSRF testing against third parties.
- No firmware changes, no reboot, no factory reset.
- No persistence and no new mappings.
- If the target is consumer-owned and not in a declared engagement scope, stop
  at describe — identity collection is the deliverable.

## Workflows

- `discover` — M-SEARCH, description, identity
- `soap-read` — read-only actions and the forward table
""",
        {
            "discover": """# Workflow — UPnP discovery

1. `upnp_probe(target)` — SSDP M-SEARCH, description fetch, identity.
2. Confirm `upnp:exposed`; record `device:model`, `device:serial`,
   `device:vendor`, `device:firmware`.
3. Read `SERVER`: it names the UPnP stack and version.
4. Capture the `serviceList` control URLs — those are the SOAP endpoints.
5. Stop. Nothing below this line changes the device.
""",
            "soap-read": """# Workflow — read-only SOAP

1. `GetExternalIPAddress` — proves the control URL answers.
2. `GetStatusInfo` — uptime and connection state.
3. `GetGenericPortMappingEntry` with `NewPortMappingIndex=0`, then 1, 2... until
   a fault. Record every mapping: external port, internal client, description.
4. `GetSpecificPortMappingEntry` for anything interesting found in the list.
5. Match model + firmware against known UPnP CVEs; `vuln_scan` check-only.
6. Record the exposure. Do not add, change or delete a mapping.
""",
        },
    ),
    (
        "attack-wifi-clients",
        """name: attack-wifi-clients
phase: attack
description: find and classify the clients on a Wi-Fi network, never deauth
requires: [host:live]
tools: [run_command, net_scan, http_probe, smb_enum, vault_write]
noise: low
blast_radius: low
""",
        """# Attack — clients on a Wi-Fi network

On a Wi-Fi LAN the access point is the least interesting host. The clients are
laptops with credentials, phones with mail tokens, printers with stored jobs and
cameras with default passwords. Find them without breaking anyone's connection:
the neighbor table and mDNS already know most of them.

This is also the runbook for **hotspots**: when `net:hotspot` is set, the
gateway is a phone and the clients are the whole attack surface.

## Discovery that does not hurt

Do these in order. Each is quieter than the next.

1. **Neighbor table.** `ip neigh` (v4) and `ip -6 neigh` (v6, including
   link-local) — every device this host has exchanged packets with. On IPv6 the
   MAC is in the link-local neighbor cache even without DHCP.
2. **ARP table.** `arp -an` — same data with the OUI visible. Old entries are
   free history.
3. **mDNS/Bonjour.** `avahi-browse -art` (or `dns-sd -B _services._dns-sd._udp
   local`) lists services and, in the TXT records, the *model*:
   `_device-info._tcp` gives `model=MacBookPro18,3`, `_companion-link._tcp`
   identifies Apple handoff, `_ipp._tcp` is a printer, `_rtsp._tcp` a camera,
   `_smb._tcp` a NAS, `_googlecast._tcp` a TV.
4. **SSDP.** a quiet M-SEARCH on 1900 finds UPnP devices that do not advertise
   over mDNS.
5. **Targeted probe.** Only for a client you have already classified: an HTTP
   probe to a printer, an SMB connect to a Windows host. Not a sweep.
6. **Ping sweep.** `net_scan` — last resort, the noisiest option, and on a
   battery device it is rude. Ask before doing it to a whole /24.

## Classify from MAC and name

A MAC OUI plus a hostname is usually enough:

| clue | class |
|---|---|
| Apple OUI + `_companion-link` / `model=MacBookPro` | macOS |
| Apple OUI + `model=iPhone` | phone (out of scope) |
| Intel/Realtek/Dell + `DESKTOP-XXXX` / `LAPTOP-XXXX` | Windows |
| Apple/Intel + `_smb._tcp` and no `_companion-link` | a Mac or a NAS |
| Canon/HP/Brother/Epson + `_ipp._tcp` | printer |
| Hikvision/Dahua/Axis OUI + `_rtsp._tcp` | camera |
| Espressif/Tuya/Shelly OUI + `_http._tcp` | IoT |
| Synology/QNAP OUI + `_smb._tcp` | NAS |

mDNS TXT records are the single best source: they are the device's own claim
about what it is, and phones/laptops emit them without prompting.

## Decision tree

```
Do you have a client list?
├── no  -> ip neigh, arp -an, avahi-browse -art. Wait one minute, look again.
└── yes
    ├── drop broadcast/AP/multicast entries and the gateway
    ├── classify by OUI + advertised service + hostname
    ├── hand each client to its runbook:
    │     windows-identify / soho-windows-workstation
    │     macos-identify / soho-macos-access
    │     soho-linux-host
    │     soho-printer
    │     soho-iot-camera
    │     soho-smb-nas
    └── record the asset tree before probing any client
```

## Success facts

`host:live`, `device:macos`, `service:advertised`, `share:smb`, `web:ui` and a
per-client inventory in the vault. The deliverable is a classified client list
with evidence, not a count of packets.

## OS from behaviour, without touching

| clue | likely class |
|---|---|
| mDNS `_companion-link` or `_airplay` | Apple (Mac, iPhone, iPad, TV) |
| 3389 or 445 open, NTLM in responses | Windows |
| `_smb._tcp` and `_afpovertcp._tcp` on one host | macOS |
| 22 open, `_workstation._tcp` advertised | Linux |
| hostname `DESKTOP-` or `LAPTOP-` | Windows default name |
| hostname `android-` / `iPhone` / `Galaxy` | phone — out of scope |
| OUI Espressif/Tuya/Shelly | IoT |

This is passive. Do not probe a client to prove a guess; if the classification
is uncertain, record it as uncertain and move on.

## Rules

- **Never deauthenticate or isolate a client.** That is an availability attack,
  it is loud, and it is out of scope for an assessment.
- **No ARP spoofing, no evil twin, no rogue AP, no MITM** without explicit
  operator approval and a written scope for it.
- No traffic capture of third-party clients. Discovery is metadata, not content.
- Do not scan guest devices that are not in scope — a stranger's phone on a
  café Wi-Fi is not a target.
- Keep sweeps narrow and slow: a /28 hotspot, a handful of known IPs. Battery
  devices and cheap APs do not enjoy scans.
- No persistence, no changes to any client's configuration.
- Record, do not act, when you find a phone or a personal device: it is a
  privacy boundary, not a technical one.

## Workflows

- `discover` — build the client list from metadata
- `classify` — turn the list into per-class assets and hand off
""",
        {
            "discover": """# Workflow — discover clients

1. `ip neigh; ip -6 neigh; arp -an` — dump the neighbor tables to the vault as
   the first evidence snapshot.
2. `avahi-browse -art` (or `dns-sd -B _services._dns-sd._udp local`) — collect
   services and TXT models. Save the output.
3. One M-SEARCH to 1900 for UPnP-only devices.
4. OUI lookup on every MAC; drop multicast, broadcast and the gateway.
5. Only if the list is empty and the operator agrees: `net_scan` the subnet at
   the lowest possible depth.
6. `vault_write` the raw client inventory before probing anything.
""",
            "classify": """# Workflow — classify and hand off

1. For each client, read the OUI vendor and the advertised services.
2. Assign a class: windows, macos, linux, printer, camera, nas, iot, phone.
3. For the highest-value non-phone client, open its runbook and follow its
   identify workflow. One client at a time.
4. Record facts per client on its asset node: `device:*`, `service:*`, `web:ui`.
5. Skip phones and unknown personal devices. Report them as out of scope.
6. Stop when the asset tree covers the clients; there is no need to touch every
   one of them to prove the pattern.
""",
        },
    ),
    (
        "attack-tls",
        """name: attack-tls
phase: attack
description: read TLS certificates and legacy protocol support for free intel
requires: [web:ui]
tools: [http_probe, web_scan, run_command, vuln_scan]
noise: low
blast_radius: low
""",
        """# Attack — TLS and certificates

A certificate is a free identity document. It names the host, sometimes the
model, often the internal domain, and it tells you whether anyone validates
anything. A self-signed cert on an admin panel is the most common finding on a
LAN and the reason every user clicks through a browser warning.

## What the handshake tells you

```
openssl s_client -connect TARGET:443 -servername TARGET </dev/null
```

Read:

- **subject** — CN and O often name the vendor or the model (`CN=SVN100`,
  `O=Ubiquiti Inc.`).
- **issuer** — self-signed means `subject == issuer`. That is `tls:selfsigned`,
  and it means the device was never provisioned with a real cert.
- **SAN** — every name the cert claims. Internal hostnames leak here:
  `*.corp.example`, `printer-3f`, `nas.admin`, `vpn.internal`. That is free
  reconnaissance for the rest of the engagement.
- **validity** — expired certs mean nobody validates; a 10-year cert means the
  same.
- **key** — RSA 1024/DSA/SHA-1 are findings, not just weaknesses.
- **chain** — a missing intermediate is a misconfiguration; a root-signed leaf
  is a self-signed.

## SNI: name-based routing leaks vhosts

```
openssl s_client -connect TARGET:443 -servername internal.example </dev/null
```

A different certificate for a different SNI name proves a virtual server exists
behind the same IP. Cycle through candidate names you already know from the
engagement (`mail.`, `vpn.`, `admin.`, `intranet.`) and record each distinct
cert. This is read-only, one handshake per name.

## Protocol and cipher checks

```
openssl s_client -connect TARGET:443 -tls1_1 </dev/null     # legacy TLS 1.1
openssl s_client -connect TARGET:443 -tls1 </dev/null       # TLS 1.0
openssl s_client -connect TARGET:443 -cipher '3DES:@SECLEVEL=0' </dev/null
```

One handshake each. TLS 1.0/1.1, 3DES, RC4, NULL ciphers, and anonymous DH are
findings. Do not run a downgrade attack, do not MITM, do not replace a
certificate. `vuln_scan` covers the known named bugs (Heartbleed, CCS
injection, Sweet32-class) — let it, rather than hand-crafting a heartbeat.

## The appliance pattern

Self-signed cert + `Server: lighttpd` + a login page is a router/printer/camera
fingerprint, not a web app. The cert CN often *is* the model. Feed it into the
relevant runbook (`attack-router`, `attack-printer`, `attack-camera`) and keep
the cert as the evidence for identification.

## Success facts

`tls:selfsigned`, `device:model` (from cert CN), `web:ui`, and a list of leaked
hostnames. A leaked internal name is a finding on its own: it is the starting
point for the next target.

## From certificate to the next target

A leaked internal hostname is a lead, not just a finding. Take the SANs and CNs
from every cert you read, resolve them through the engagement's DNS or the
targets file, and add any that answer to the scope as new assets. A cert for
`vpn.corp.example` on a printer's IP means the certificate store was copied from
a real server, or the printer is proxying for one — both are worth a note. Check
the same names as SNI on every other TLS endpoint you find: shared certificates
mean shared infrastructure.

## What TLS findings are worth

Rank them, because the report needs a priority, not a list:

1. **Internal hostnames in a SAN.** The best find on this page: it names hosts
   you did not know existed and gives the next target.
2. **Self-signed or expired cert on an admin panel.** Real risk because staff
   click through the warning every day and nothing enforces validation.
3. **Legacy protocol support (TLS 1.0/1.1, 3DES, NULL ciphers).** A compliance
   finding; low direct impact inside a LAN.
4. **Weak key or SHA-1 signature.** Report it; it is not an entry point.

Record the PEM and a per-host matrix (protocol -> supported, subject, issuer,
expiry, SANs). "Old TLS" is not evidence; the matrix is.

## Rules

- Read-only handshakes only. One per protocol or name; no reconnect loops.
- Never MITM, never replace or install a certificate, never change TLS settings.
- Do not run a downgrade or padding-oracle attack against a production service;
  it can drop the listener.
- No brute force of names, no mass SNI enumeration of the internet.
- Credentials, if you use one, come from the vault or the operator — never from
  a cert.

## Workflows

- `cert` — subject, issuer, SAN, validity, chain
- `protocols` — legacy protocol and cipher support, check-only
""",
        {
            "cert": """# Workflow — read the certificate

1. `openssl s_client -connect TARGET:443 -servername TARGET </dev/null` and
   capture the subject, issuer, SAN, dates and chain.
2. Note `self-signed` if subject equals issuer; record `tls:selfsigned`.
3. Extract every hostname from the SAN and the CN into the vault.
4. Try up to five known internal names as SNI and record each distinct cert.
5. Save the PEM to the vault as evidence before analysing.
""",
            "protocols": """# Workflow — protocol support

1. `openssl s_client -connect TARGET:443 -tls1_1` and `-tls1` — do they
   complete? Each is a finding.
2. `-cipher '3DES:@SECLEVEL=0'` and a NULL-cipher probe — record what completes.
3. `vuln_scan` for the named TLS CVEs; check-only, no exploitation.
4. Record the protocol matrix per host: TLS1.0/1.1/1.2/1.3.
5. Stop. No downgrade attack, no listener disruption.
""",
        },
    ),
]


def write_all() -> int:
    written = 0
    for name, front, body, workflows in RUNBOOKS:
        base = RUNBOOK_DIR / name
        (base / "workflows").mkdir(parents=True, exist_ok=True)
        (base / "references").mkdir(exist_ok=True)

        router = base / "RUNBOOK.md"
        text = f"---\n{front.rstrip()}\n---\n\n{body.rstrip()}\n"
        router.write_text(text, encoding="utf-8")
        written += 1

        for wf_name, wf_body in workflows.items():
            (base / "workflows" / f"{wf_name}.md").write_text(
                wf_body.rstrip() + "\n", encoding="utf-8"
            )
            written += 1
    return written


def check() -> None:
    from terranova import runbooks

    books = runbooks.catalog(refresh=True)
    print(f"  {runbooks.stats()}")
    for book in sorted(books.values(), key=lambda b: (b.phase, b.name)):
        flows = ",".join(book.workflows) or "-"
        print(f"  {book.phase:<8} {book.name:<18} flows={flows}")


if __name__ == "__main__":
    if "--check" in sys.argv:
        check()
    else:
        count = write_all()
        print(f"  wrote {count} runbook files under {RUNBOOK_DIR}")
        check()
