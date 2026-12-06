# Workflow - identify a Mac with Bonjour

1. `mdns_discover(target)` - unicast mDNS to port 5353.
2. Look for `_afpovertcp` or a `model=` TXT record. Either proves macOS.
3. `net_scan(target, depth="ports")` to confirm 22/5900/445.
4. Record: macOS, model, and which remote-access services are exposed.
