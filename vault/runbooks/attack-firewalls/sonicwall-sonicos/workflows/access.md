# Workflow — SonicWall access

1. Confirm the URL is the management console, not the SSL-VPN portal. The
   management UI is normally 443; NetExtender/Mobile Connect is normally 4433.
2. Confirm factory-default evidence: setup wizard, default hostname, default
   certificate, unconfigured interfaces. Evidence lowers the risk of a
   pointless lockout; it does not guarantee a default.
3. Run `web_crack` with `max_attempts: 3`. The tool orders known credentials,
   serial-like tokens from the device's own pages, SonicWall defaults, then
   appliance defaults, and stops on success.
4. On success: record `credential:web` / `access:admin`; stop credential work.
   Use `web_login` only for a single credential the engagement supplied.
5. On failure: stop. Do not use a wordlist, a second username set, or a raw
   request. Record "no default credential observed".
6. On lockout: the tool records the lock and refuses further attempts. Do not
   work around it. Report the lockout time and switch to SNMP or CVE triage.
