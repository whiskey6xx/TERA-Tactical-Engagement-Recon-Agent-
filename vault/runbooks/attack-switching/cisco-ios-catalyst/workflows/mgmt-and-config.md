# Workflow — management surface, config exposure and CVEs

1. `net_scan(target, depth="services", ports="22,23,80,443,830,4786")` — SSH,
   telnet, HTTP/HTTPS, NETCONF, Smart Install.
2. `http_probe(url)` — title, server header, TLS certificate subject. A
   model-named certificate plus a `Cisco` title identifies the platform even
   without SNMP.
3. Plain HTTP on 80 or telnet on 23 -> record a management-exposure finding. Do
   not submit credentials over either.
4. 4786 open -> Smart Install client exposed; CVE-2018-0171 is pre-auth and
   exploited in the wild. Check the ACL question, not the exploit.
5. HTTP Server feature enabled (title responds on 80/443) -> CVE-2023-20198
   applies to affected IOS-XE releases. Confirm release from `sysDescr` and the
   fixed-release list in the Cisco advisory before recording.
6. `switch-config-exposure` — GET `/backup`, `/config`, `/running-config`,
   `/nvram`, plus light content discovery. A readable config is a disclosure
   finding (communities, local users, hashes, TACACS+ key).
7. `cred_test(target, service="ssh", username="admin", max_attempts=3)` — one
   account, three attempts, stop. `login block-for` locks the source address,
   and AAA logs the attempt.
8. `cve_lookup(product, version)` and `exploit_search` — offline research.
   `vuln_scan` only with check-style tags; no exploitation against a switch.
9. Write the finding with the version string, the exposure condition and the
   fixed release. No config change, no reboot, no SNMP write.
