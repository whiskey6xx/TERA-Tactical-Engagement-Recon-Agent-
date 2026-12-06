# Workflow — discovery

1. Call `net_scan(target=<focused CIDR>, depth="discover")`.
   It probes nine common ports with TCP connect and treats a host as live only
   if one answers. No raw sockets, so it works inside the container.
2. A /24 takes roughly two minutes; a single host takes seconds. Prefer the
   focused host when the goal names one.
3. Read the returned host list. Each live host is saved to the asset tree.
4. If zero hosts, say so plainly and stop: the range may be wrong or empty.
5. Do not port-scan every host in one go. The plan will hand you one host.
