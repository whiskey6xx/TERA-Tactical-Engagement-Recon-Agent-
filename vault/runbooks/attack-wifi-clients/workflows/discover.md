# Workflow — discover clients

1. `ip neigh; ip -6 neigh; arp -an` — dump the neighbor tables to the vault as
   the first evidence snapshot.
2. `avahi-browse -art` (or `dns-sd -B _services._dns-sd._udp local`) — collect
   services and TXT models. Save the output.
3. One M-SEARCH to 1900 for UPnP-only devices.
4. OUI lookup on every MAC; drop multicast, broadcast and the gateway.
5. Only if the list is empty and the operator agrees: `net_scan` the subnet at
   the lowest possible depth.
6. `vault_write` the raw client inventory before probing anything.
