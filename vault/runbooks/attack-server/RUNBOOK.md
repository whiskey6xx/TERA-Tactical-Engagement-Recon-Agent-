---
name: attack-server
phase: attack
description: take a server through its unauthenticated data services first
requires: []
tools: [service_probe, cred_test, http_probe, vuln_scan, exploit_search, privesc_scan, remote_exec, vault_write, validate_access]
noise: medium
blast_radius: high
---

# Attack — Linux server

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
