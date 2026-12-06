---
type: kb
title: Data services, containers and CI — authentication surfaces that hand over data
tags: [databases, docker, kubernetes, jenkins, gitlab, cloud-metadata, nfs]
created: 2026-12-06T00:57:00-0500
---

# Data services, containers and CI

A database, a container API and a CI server are all **authentication surfaces
with data behind them**. The common failure is not a clever exploit: it is a
service that answers without authentication, or an API that trusts the network.
This note is the triage order and the safe-check boundary.

## 1. Database auth in one table

| service | port | auth model | what "no auth" looks like |
|---|---|---|---|
| MSSQL | 1433/tcp | Windows (integrated) or SQL login; server roles | a login with `sysadmin`, or `sa` with a weak/blank password; `xp_cmdshell` enabled is OS command execution |
| MySQL/MariaDB | 3306/tcp | account@host + auth plugin | `root@%` with no password, or an app account with `FILE`/`SUPER` |
| PostgreSQL | 5432/tcp | `pg_hba.conf` rules: trust/peer/md5/scram | a `trust` line reachable from your address; `postgres` with no password |
| MongoDB | 27017/tcp | users/roles, or access control disabled | `isMaster`/`hello` and a read succeed with no credential |
| Redis | 6379/tcp | `requirepass` / ACL, protected-mode | `INFO server` returns without `NOAUTH` |
| Elasticsearch | 9200/tcp | security features / reverse proxy | `GET /` and `_cat/indices` return documents |
| NFS | 2049/tcp | AUTH_SYS (client-asserted UID) | `showmount -e` lists exports; `no_root_squash` or export to `*` |

Do not assume a default password. "No auth" means the service answered a
read-only request without one; that is the evidence. A default credential is a
separate claim that needs its own verification.

## 2. Safe first requests

Every one of these is read-only and should be recorded verbatim:

```
# Redis
printf 'INFO server\r\n' | nc <host> 6379

# MongoDB (driver or mongosh)
db.isMaster()            # or db.hello()

# Elasticsearch
curl -s http://<host>:9200/
curl -s http://<host>:9200/_cat/indices

# NFS
showmount -e <host>

# PostgreSQL (only with a credential)
psql 'host=<host> dbname=postgres' -c 'select version()'

# MSSQL (only with a credential)
SELECT @@version;
```

`service_probe` wraps the first four classes in one call. It is deliberately
capped: a full sweep of silent services is minutes of waiting, so it probes a
small set and reports what answered.

**Do not** run `CONFIG SET` on Redis, write a test document to Mongo, create an
index in Elasticsearch, or mount an NFS export to "check". Those are writes,
they can break the application, and they destroy the evidence that the exposure
was read-only.

## 3. Data-service escalation shapes (capability notes)

- **Redis**: with write access, the classic shape is writing a file the service
  will read (authorized_keys, cron, webshell). That is a write and an
  availability risk. Record the exposure first; escalation needs approval.
- **MongoDB/Elasticsearch**: the data is the objective. Exporting it is a
  privacy event; record the index/collection names and a minimal proof, not the
  whole dataset.
- **MSSQL**: `xp_cmdshell` (if enabled), `OPENROWSET`, linked servers and
  `sysadmin` are the escalation surface. Enabling `xp_cmdshell` is a
  configuration change, not a check.
- **PostgreSQL**: `COPY ... FROM PROGRAM` and `pg_read_file` need superuser;
  `pg_hba.conf` trust is the misconfiguration to report.
- **NFS**: `no_root_squash` plus a writable export is root-equivalent; record
  the export and options, do not mount and write.

## 4. Container and orchestration APIs

| endpoint | port | unauthenticated meaning |
|---|---|---|
| Docker Engine API | 2375/tcp (HTTP), 2376/tcp (TLS) | `/version` answers: anyone who can reach it can start a container, usually with host mounts — root on the host |
| Kubernetes API | 6443/tcp | anonymous auth may be enabled; `/version`, `/api`, `/apis` answer; RBAC may still deny |
| kubelet | 10250/tcp (auth), 10255/tcp (read-only, legacy) | anonymous auth default has changed over releases; `/healthz`, `/pods`, `/metrics` are the probes |
| etcd | 2379/tcp | no client cert/auth means the whole cluster state, including secrets |
| Jenkins | 8080/tcp, 8443/tcp | `/api/json`, `/script` (Groovy console; admin), job configs with credentials |
| GitLab | 80/443/tcp | public projects, CI variables, runner registration tokens |

Docker is the sharpest: an unauthenticated API is not "an exposure", it is
host root. Record `/version` and stop. Do not create a container to prove it.

Kubernetes anonymous access is a **configuration** question. `/version` and
`/api` answering does not mean you can read pods; RBAC may return 403. Check
`/api/v1/namespaces`, `/api/v1/pods`, `/apis` and record the status codes.
Kubelet anonymous auth and the legacy read-only port are separate settings;
verify which one is enabled.

Jenkins' `/script` console is remote code execution by design for
administrators. Reaching it anonymously is a critical finding. The Jenkins
security docs are the reference for the authorization model.

GitLab CI variables are the prize: masked variables appear in job logs only as
`[MASKED]`, but a job you can edit can echo or exfiltrate them. A runner
registration token can register a runner that receives jobs. Treat both as
credentials.

## 5. Cloud metadata

The instance metadata service is reachable **from the instance**, usually at a
link-local address. It is not a port you scan from outside; it is reached via
SSRF, a proxy, or code execution on the host.

| provider | endpoint | notes |
|---|---|---|
| AWS | `169.254.169.254`, `[fd00:ec2::254]` | IMDSv2 requires a session token (`PUT /latest/api/token`, then `X-aws-ec2-metadata-token`) |
| Azure | `169.254.169.254` | requires `Metadata: true`; instance metadata + managed identity token endpoint |
| GCP | `metadata.google.internal` / `169.254.169.254` | requires `Metadata-Flavor: Google`; service account token endpoint |
| Alibaba Cloud | `100.100.100.200` | instance metadata and RAM role credentials |

A read-only proof is one metadata field (instance id, region), not a credential
dump. If the endpoint returns role credentials, record the role and the fact of
access; do not use the credentials beyond the authorized scope.

## 6. Backup and CI as identity stores

Backup servers and CI runners are identity because they hold **credentials to
everything else**:

- Veeam/backup consoles: stored vCenter/ESXi and domain credentials.
- Jenkins: credentials plugin entries, deploy keys, cloud tokens in job configs.
- GitLab: CI/CD variables, deploy tokens, runner tokens.
- Build artifacts: `.env` files, kubeconfigs, cloud provider keys, container
  registry credentials.

The read-only check is the job/config listing, not a build. A build can execute
attacker-influenced code on a runner; that is a high-blast action.

## 7. Order of work

1. Scan the data ports with `net_scan depth=services` and `service_probe`.
2. For each answer, make the read-only request in section 2 and record the
   exact output.
3. Rank by impact: Docker API > NFS no_root_squash > unauthenticated database
   with data > anonymous kubelet/etcd > Jenkins/GitLab admin surface.
4. Stop at the exposure unless the engagement authorises a write or a container
   action. A data-service write is an outage and an evidence problem.
5. For cloud metadata, only test from a host that can reach it (SSRF, proxy,
   code execution), and record the smallest possible proof.

## 8. Ports worth scanning

`1433, 2375, 2376, 2379, 3306, 5432, 6379, 6443, 8080, 8443, 9200, 10250,
10255, 11211, 27017` plus `2049` for NFS and `389/636` for directory-backed
apps. A port being open is not an exposure; the read-only answer is.

## Sources

- Docker, Protect the Docker daemon socket —
  https://docs.docker.com/engine/security/protect-access/
- Kubernetes, Controlling access to the Kubernetes API —
  https://kubernetes.io/docs/concepts/security/controlling-access/
- Kubernetes, Kubelet authentication/authorization —
  https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/
- etcd, Security —
  https://etcd.io/docs/latest/op-guide/security/
- Jenkins, Security —
  https://www.jenkins.io/doc/book/security/
- GitLab, CI/CD variables —
  https://docs.gitlab.com/ee/ci/variables/
- Redis, Security —
  https://redis.io/docs/latest/operate/oss_and_stack/management/security/
- MongoDB, Authentication —
  https://www.mongodb.com/docs/manual/core/authentication/
- PostgreSQL, `pg_hba.conf` —
  https://www.postgresql.org/docs/current/auth-pg-hba-conf.html
- AWS, Instance metadata service —
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- Microsoft, Azure Instance Metadata Service —
  https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service
- Google Cloud, Metadata server —
  https://cloud.google.com/compute/docs/metadata/overview
