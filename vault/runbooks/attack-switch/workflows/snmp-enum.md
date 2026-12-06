# Workflow — SNMP enumeration

1. `snmp_probe(target)` — identity sweep, `public` then `private`.
2. `snmp_probe(target, depth="interfaces")` — port list and states.
3. `snmp_probe(target, depth="vlan")` — VLAN IDs and names.
4. MAC table and ARP: walk `dot1dTpFdbAddress`/`dot1dTpFdbPort` and
   `ipNetToMediaPhysAddress` through `run_command` if the probe does not cover
   them.
5. Record topology facts: VLAN count, uplink ports, undocumented devices.
6. Stop before any write OID. The tree keeps what you read.
