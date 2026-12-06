# Workflow — SonicWall identify

1. `net_scan` depth=services on `22,80,443,4433,8443,8080`.
2. `http_probe` `https://<target>/`. Record status, final URL, title, `Server`,
   certificate subject/issuer, and `tls_verified=false` if self-signed.
3. If HTTPS fails, `http_probe` `http://<target>/` and note the redirect.
4. `web_surface` the console root to distinguish SonicOS 7 SPA from older CGI.
5. `snmp_probe` depth=identity (read-only). `sysDescr` usually names SonicWall
   and the firmware family; `sysName`/`sysLocation` are useful asset facts.
6. GET (only) `/sonicui/7/login/`, `/auth.html`, `/cgi-bin/welcome` and record
   which responds. Do not POST a credential here.
7. If 4433/tcp is open, GET `https://<target>:4433/` and record whether it is a
   NetExtender/Mobile Connect portal.
8. Record version as `candidate` unless it came from an authenticated dashboard.
