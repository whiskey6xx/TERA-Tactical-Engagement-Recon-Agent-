# Workflow — PAN-OS verify and escalate

1. Read `show system info` or Dashboard > General Information. Capture model,
   serial and exact PAN-OS version (maintenance + hotfix). Mark it `confirmed`.
2. Determine whether GlobalProtect is configured and reachable. CVE-2024-3400
   requires a GlobalProtect portal or gateway; a version match alone is not a
   finding.
3. Compare the build with the PAN advisory:
   - CVE-2024-3400 — GlobalProtect command injection; fixed in 10.2.9-h1,
     11.0.4-h1, 11.1.2-h3 and later per the advisory.
   - CVE-2024-0012 — management web interface auth bypass; often reported with
     CVE-2024-9474 privilege escalation.
   - CVE-2025-0108 — management web interface auth bypass; invokes certain PHP
     scripts, not direct RCE by itself.
4. Run `vuln_scan` with `severity: high,critical` and `tags: cve` if active
   checks are allowed. Treat a hit as a candidate until it reproduces.
5. `cve_lookup` / `exploit_search` / `research_device` are public or offline.
   Do not run `exploit_run` on a production PAN-OS device.
6. Read-only SNMP: interfaces, LLDP neighbours, VLAN names; no writes.
7. Stop at evidence. No policy change, no GlobalProtect reconfiguration, no
   firmware change, no persistence.
