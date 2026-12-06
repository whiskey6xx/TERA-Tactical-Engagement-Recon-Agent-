# Target class: servers

Linux and Windows servers running application and data services.

## How it identifies itself

| port | service | tells you |
|---|---|---|
| 2049 | NFS | `showmount -e` lists exports with no auth |
| 6379 | Redis | `INFO server` with no password |
| 27017 | MongoDB | `isMaster` with no auth |
| 2375 / 2376 | Docker API | `/version` with no TLS client auth |
| 389 | LDAP | anonymous rootDSE |
| 9200 | Elasticsearch | `GET /` with no auth |
| 11211 | memcached | `stats` |
| 8080 | Jenkins / K8s / Grafana | API root often unauthenticated |

## Tools

| tool | use |
|---|---|
| `service_probe` | twelve protocol-specific read-only probes |
| `http_probe` | management panels and their API roots |
| `cred_test` | SSH credential, one attempt |
| `privesc_scan` | sudo, SUID, capabilities, groups, cron |
| `remote_exec` | read configs, list keys |
| `vault_write` | save evidence before analysing it |

## Templates

Templates live in `vault/templates/` (seeded from the package on first run); the ids below are entries in that library.

| template | stage | what it does |
|---|---|---|
| `server-services` | identify | NFS, Redis, Mongo, Docker API, LDAP triage |
| `soho-smb-nas` | identify | shares first, credentials second |
| `soho-linux-host` | access | SSH credential, then local enumeration |
| `soho-service-vulns` | identify | narrow Nuclei templates and service banners |

Picked automatically when the target classifies as `server`.


## The services that hand it over

- **Docker API 2375** is root on the host by definition, not "an exposure".
- **NFS with `no_root_squash`** means your root is their root.
- **Redis without auth** lets you write `authorized_keys`; no CVE needed.

## Post-ex

Application config first: `.env`, `docker-compose.yml`, `config/*.yml`. They hold
database passwords in clear. Then `~/.ssh` and `known_hosts` — the latter is a
map of what the server talks to.

A writable `/var/run/docker.sock` is privilege escalation, already proven by the
socket permissions.

## Boundaries

- Read configs, never modify them.
- Do not exfiltrate customer data: record that it is reachable, then stop.
- No container builds for escalation unless the operator asks.

## How an iteration reaches this class

The workflow classifies the target from facts, reads the matching runbook
(`attack-server`), then picks the generic template whose signature matches — for this
class: `server-services`, `soho-smb-nas`, `soho-linux-host`, `soho-service-vulns`. It renders that into a full bash script for this session,
runs it as a background job in the Kali container and checks it with timed
`job_status` calls. If the script fails, the session's `tasks/` records what was
tried, so the next pass refines the script or picks the next fitting template
instead of repeating the same reconnaissance.

Facts that would unlock another template for this class: NFS, Redis, the Docker API or anonymous LDAP - each opens the `server-services` triage.
