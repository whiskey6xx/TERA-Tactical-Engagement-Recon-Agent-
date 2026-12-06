# Workflow — map hotspot clients

1. `ip neigh` / `arp -an` — the ARP table is the client list; no scan needed for
   devices the host has already seen.
2. If the list is thin, `net_scan` the hotspot prefix (`172.20.10.0/28` or
   `192.168.43.0/24`) if the operator allows active discovery.
3. OUI lookup on every MAC; note Apple, Samsung, Intel, HP, Canon, Hikvision.
4. `avahi-browse -art`: `_device-info._tcp` gives Apple model strings,
   `_ipp._tcp` a printer, `_rtsp._tcp` a camera, `_smb._tcp` a NAS.
5. Classify each client and record it as an asset with its runbook:
   windows, macos, printer, camera, nas, iot.
6. Hand the highest-value client to its runbook. Do not spray the hotspot.
