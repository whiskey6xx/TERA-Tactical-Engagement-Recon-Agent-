# Workflow — FortiGate access

1. Decide which surface you are on: management GUI (443/8443) or SSL-VPN
   (443/10443, `/remote/login`). A credential attempt on the wrong surface is
   wasted and can lock the wrong account.
2. Look for factory-default evidence: setup wizard, default hostname, default
   certificate, unconfigured interfaces. Record it; do not assume it.
3. Run `web_crack` with `max_attempts: 3` against the management URL. The tool
   orders known credentials, serial-like tokens from the device pages, Fortinet
   defaults and appliance defaults.
4. On success: record `credential:web` / `access:admin`; stop credential work.
5. On failure: stop. Do not use a wordlist or a second username set.
6. On lockout: stop and report. Do not work around the lock with a raw request
   or a different tool.
7. Never spray the SSL-VPN portal with directory usernames. That is a
   business-impact action against real remote workers.
