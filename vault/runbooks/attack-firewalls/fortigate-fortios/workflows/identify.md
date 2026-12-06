# Workflow — FortiGate identify

1. `net_scan` depth=services on `22,80,443,10443,8443,8080`.
2. `http_probe` `https://<target>/`. Record title, `Server`, final URL,
   certificate subject/issuer, and TLS verification state.
3. `web_surface` the console root. Note whether the page is the admin GUI, a
   SSL-VPN portal, or a captive portal.
4. GET-only portal fingerprints: `/remote/login`, `/remote/logincheck`, and the
   same paths on `https://<target>:10443/`. Record status and title.
5. `snmp_probe` depth=identity. FortiGate `sysDescr` often names the model and
   firmware family; record it as a candidate unless authenticated.
6. Mark version `candidate` unless `get system status` or Dashboard > Status
   was read with a valid session.
7. Do not POST a credential during identify.
