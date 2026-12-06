# Workflow — Bonjour identification

1. `avahi-browse -art` (or `dns-sd -B _services._dns-sd._udp local`) from the
   assessment host on the same segment.
2. Read `_device-info._tcp` TXT `model=` — record `device:macos` and the model.
3. Map services: `_rfb._tcp` (Screen Sharing), `_afpovertcp._tcp` (AFP),
   `_smb._tcp` (SMB), `_airplay._tcp` (AirPlay).
4. `net_scan` the host for 22, 548, 5900, 3283 to confirm.
5. Derive account-name candidates from the Bonjour computer name.
6. Record the service map before any credential attempt.
