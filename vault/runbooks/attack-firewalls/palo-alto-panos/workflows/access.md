# Workflow — PAN-OS access

1. Decide which surface you are on: management UI or GlobalProtect portal.
   Credential attempts on the wrong surface are wasted and can lock the wrong
   account.
2. Look for factory-default evidence: setup wizard, default hostname, default
   certificate, unconfigured interfaces. Record it; do not assume it.
3. Run `web_crack` with `max_attempts: 3` against the management URL. The tool
   orders known credentials, serial-like tokens, PAN defaults and appliance
   defaults.
4. On success: record `credential:web` / `access:admin`; stop credential work.
5. On failure: stop. Do not use a wordlist or a second username set.
6. On lockout: stop and report. Do not work around the lock.
7. Never spray GlobalProtect with directory usernames; that is a
   business-impact action against real remote workers.
