---
name: attack-identity-data-service
phase: attack
description: data-service, container, CI and cloud-metadata exposure flow with read-only proofs and write boundaries
requires: [host:live]
tools: [net_scan, service_probe, http_probe, vuln_scan, sqlmap_scan]
noise: low
blast_radius: medium
---

# Data-service exposure

Databases, container APIs and CI servers are authentication surfaces with data
behind them. The failure is usually configuration: a service that answers
without a credential, or an API that trusts the network. Prove it read-only.

## Decision tree

```
Which service answered?
├── Docker API 2375 / 2376 without client auth -> root on the host; record /version, stop
├── Kubernetes 6443 / kubelet 10250 / etcd 2379 -> check anonymous status codes, record
├── NFS 2049 -> showmount -e; no_root_squash or export to * is the finding
├── Redis / Mongo / Elasticsearch / memcached -> read-only INFO/isMaster/GET; data exposure
├── MSSQL / MySQL / Postgres -> needs a credential; do not guess one
├── Jenkins 8080 / GitLab 80,443 -> API and CI-variable surface; no builds
└── cloud metadata -> only reachable from the instance (SSRF/code exec); minimal proof
```

## Steps

1. **Ports and probes.** `net_scan(depth="services",
   ports="1433,2375,2376,2379,3306,5432,6379,6443,8080,8443,9200,10250,10255,11211,27017")`
   then `service_probe(target)` and specific ports.
2. **Docker.** `service_probe(target, port=2375)` and `2376`. `/version`
   answering without client auth is host root. Record it; do not start a
   container or mount a volume.
3. **Kubernetes.** GET `/version`, `/api`, `/api/v1/namespaces`,
   `/api/v1/pods` on 6443; `/healthz`, `/pods`, `/metrics` on 10250 (and 10255
   if present); `/version` on 2379. 401/403 is a good outcome and a fact; 200
   with objects is the finding.
4. **NFS.** `showmount -e <host>`. Record export path and options. Do not mount
   and write; `no_root_squash` is already the finding.
5. **Databases.** Redis `INFO server`; Mongo `db.isMaster()`/`db.hello()`;
   Elasticsearch `GET /` and `_cat/indices`; memcached `stats`. For MSSQL/MySQL/
   Postgres, use a credential you hold, never a guess. A single read-only query
   (`select version()`) is the proof.
6. **CI panels.** Jenkins `/api/json`, `/script` (admin only); GitLab
   `/users/sign_in`, project/CI variable pages. Do not trigger a build: a build
   executes code on a runner and can exfiltrate variables.
7. **Cloud metadata.** From a host that can reach it: AWS `169.254.169.254`
   (IMDSv2 token first) or `[fd00:ec2::254]`, Azure `169.254.169.254` with
   `Metadata: true`, GCP `metadata.google.internal` with
   `Metadata-Flavor: Google`, Alibaba `100.100.100.200`. Read one field, not a
   credential dump.
8. **SQL injection only if authorised.** `sqlmap_scan` tests one URL parameter
   at level/risk 1. It is high blast: it can corrupt data and is gated. Prefer a
   read-only proof (`version()`, `current_user`) over enumeration.

## Success signals

- Docker `/version` without auth, with the host and port.
- K8s anonymous 200 on a resource that should require auth, or 401/403 as the
  documented negative.
- NFS export list with `no_root_squash` or `*`.
- A database read-only response that includes version or an index name.
- A Jenkins/GitLab API response showing anonymous read or an exposed CI surface.
- A metadata field that proves the endpoint is reachable (region, instance id).

## Boundaries

- No writes: no `CONFIG SET`, `createIndex`, test documents, mounts, container
  starts, or builds. A write is an outage and destroys the read-only proof.
- No data exfiltration beyond a minimal proof. Index names, not records.
- No credential guessing against databases; lockout and alerting are real.
- `sqlmap_scan` only with explicit authorization, one parameter, and a stop
  condition.
- Cloud metadata credentials are out of scope beyond naming the role.

## References

- Data services and CI —
  `vault/kb/enterprise-identity/data-services-and-ci.md`
- Docker, Protect the daemon socket —
  https://docs.docker.com/engine/security/protect-access/
- Kubernetes, Controlling API access —
  https://kubernetes.io/docs/concepts/security/controlling-access/
- AWS IMDS —
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- Redis security —
  https://redis.io/docs/latest/operate/oss_and_stack/management/security/
