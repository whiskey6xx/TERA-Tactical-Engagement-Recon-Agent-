# Workflow - triage data services

1. `service_probe(target)` - probes all twelve known server ports.
2. Any hit is a finding: record what answered and what it returned.
3. NFS: check for `no_root_squash`; that is the escalation.
4. Docker/Redis with no auth: that is root, report it as critical.
