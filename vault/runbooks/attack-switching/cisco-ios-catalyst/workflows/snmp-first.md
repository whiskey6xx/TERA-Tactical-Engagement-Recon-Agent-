# Workflow — SNMP first

1. `snmp_probe(target, depth="identity")` — `public` first, then `private`. The
   summary already names vendor and model; record `sysDescr` verbatim, because
   the exact release string is what the CVE lookup needs.
2. `snmp_probe(target, depth="interfaces")` — port list and `ifOperStatus`.
   Note uplinks (many MACs behind one port) and labelled ports (`ifAlias`).
3. `snmp_probe(target, depth="vlan")` — VLAN IDs and names. `MGMT`, `VOICE`,
   `PCI`, `GUEST` classify the estate and are worth a finding on their own.
4. `snmp_probe(target, depth="neighbours")` — LLDP remote table.
5. CDP and bridge tables through `run_command`, one walk each:
   `snmpwalk -v2c -c public -t 3 -r 1 TARGET 1.3.6.1.4.1.9.9.23.1.2.1`,
   then `... 1.3.6.1.2.1.17.1.4.1.2` (bridge port to ifIndex),
   then `... 1.3.6.1.2.1.17.4.3.1` (MAC table),
   then `... 1.3.6.1.2.1.4.22.1` (ARP).
6. Map MAC to bridge port to interface to VLAN; that is "who is on which port".
7. Stop. No write OID, no `set`, no second pass of the same table.
