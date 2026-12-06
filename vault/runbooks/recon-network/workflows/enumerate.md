# Workflow — enumerate one host

1. `net_scan(target=<ip>, depth="ports")` — top ports only, quiet profile.
2. If something interesting answers (80, 443, 445, 22, 3389, 8080), note it.
3. For a version string use `net_scan(depth="services", ports="...")` on the
   open ports only. Never scan all 65535.
4. Record what you learned. Then stop: the next step belongs to another phase.
