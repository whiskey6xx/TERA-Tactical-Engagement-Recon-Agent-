# Workflow — SonicWall verify and escalate

1. Record the exact firmware build from the authenticated dashboard or the
   SonicOS 7 sidebar. Mark it `confirmed`; a pre-login string is `candidate`.
2. Read the SonicWall PSIRT advisory for CVE-2024-40766 and compare the build
   and generation. Gen7 ≤ 7.0.1-5035 and Gen5 ≤ 5.9.2.14-12o are the ranges
   cited by CISA; the vendor advisory is authoritative.
3. Do not map CVE-2021-20038 to SonicOS. It is the SMA100 SSL-VPN product line.
4. Check whether the SSL-VPN listener is reachable from the assessment network
   and whether it shares an interface with management. Record the exposure.
5. Run `vuln_scan` with `severity: high,critical` and `tags: cve` if the client
   allows active checks. Treat a hit as a candidate until it reproduces.
6. `cve_lookup` / `exploit_search` / `research_device` are public or offline
   lookups. Use them to build the advisory list, not to prove exploitability.
7. Read-only SNMP: interfaces, LLDP neighbours and VLAN names. Never set an OID.
8. Stop at evidence. Do not run an exploit, change a policy, add a user, or
   modify the SSL-VPN configuration.
