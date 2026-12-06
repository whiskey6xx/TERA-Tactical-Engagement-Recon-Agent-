# Workflow — management surface

1. `net_scan(target, depth="ports")` — 22, 23, 80, 443, 830, 161.
2. `http_probe` on 80/443: read the title and the certificate subject; the CN
   usually names the model.
3. Telnet or plain HTTP open -> record as a management-exposure finding. Do not
   log in over cleartext.
4. `cred_test(target, service="ssh")` — one pass, vendor defaults.
5. Exact firmware from `sysDescr` -> `vuln_scan` with check-only templates.
