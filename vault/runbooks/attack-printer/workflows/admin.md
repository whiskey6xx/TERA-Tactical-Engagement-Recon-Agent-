# Workflow — printer admin

1. `http_probe` the root and `/index.html`, `/hp/device/DeviceInformation`,
   `/web/guest/en/websys/webArch/mainFrame.cgi` (vendor-dependent).
2. `web_crack(target, max_attempts=3)` — vendor defaults only, no wordlist.
3. Success: `validate_access(vector="web", ...)` and record `access:admin`.
4. Read, do not change: job storage list, address book, LDAP config, scan
   targets. Each is a finding.
5. Stop at three failures. Record the lockout risk instead of retrying.
