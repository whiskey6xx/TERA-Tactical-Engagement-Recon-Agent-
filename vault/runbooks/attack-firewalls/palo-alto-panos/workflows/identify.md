# Workflow — PAN-OS identify

1. `net_scan` depth=services on `22,443,4443,8443,8080`.
2. `http_probe` `https://<target>/`. Record title, `Server`, final URL,
   certificate subject/issuer, and TLS verification state.
3. `web_surface` the root. Distinguish management UI from GlobalProtect.
4. GET-only portal fingerprints: `/global-protect/login.esp`,
   `/global-protect/portal/css/login.css`, `/php/login.php`.
5. If the portal is on a different hostname/interface, repeat 2–4 there. Do not
   assume one listener covers both.
6. `snmp_probe` depth=identity. Record `sysDescr`, `sysName`, `sysLocation` as
   candidate facts.
7. Mark version `candidate` unless it came from `show system info` or the
   authenticated dashboard.
8. Do not POST a credential during identify.
