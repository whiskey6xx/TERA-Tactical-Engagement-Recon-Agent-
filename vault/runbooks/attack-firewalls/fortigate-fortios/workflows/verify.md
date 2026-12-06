# Workflow — FortiGate verify and escalate

1. Read `get system status` or Dashboard > Status. Capture the exact FortiOS
   build and the model. Mark it `confirmed`.
2. Confirm whether SSL-VPN is enabled and on which interface/port. The FortiOS
   SSL-VPN CVEs require the feature; a version match alone is not a finding.
3. Compare the build against the vendor advisory:
   - CVE-2018-13379 — SSL-VPN path traversal / credential disclosure.
   - CVE-2022-42475 — SSL-VPN heap overflow, pre-auth RCE (FG-IR-22-398).
   - CVE-2023-27997 — SSL-VPN heap overflow, pre-auth RCE (FG-IR-23-097).
   - CVE-2024-21762 — `sslvpnd` out-of-bounds write; fixed in 7.4.3, 7.2.7,
     7.0.14, 6.4.15, 6.2.16, 6.0.18 and later per FG-IR-24-015.
   - CVE-2024-55591 — Node.js websocket / CSF auth bypass (FG-IR-24-535).
4. Run `vuln_scan` with `severity: high,critical` and `tags: cve` if active
   checks are allowed. Treat a hit as a candidate until it reproduces.
5. `cve_lookup` / `exploit_search` / `research_device` are public or offline.
   Do not run `exploit_run` on a production FortiGate.
6. Read-only SNMP: interfaces, LLDP neighbours, VLAN names; no writes.
7. Stop at evidence. No policy change, no SSL-VPN reconfiguration, no firmware
   change.
