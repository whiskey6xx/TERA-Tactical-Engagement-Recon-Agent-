# Workflow - topology from the device itself

1. Pick a switch whose SNMP answered.
2. `snmp_probe(target, depth="neighbours")` - LLDP first, CDP as fallback.
3. Every neighbour name is another device you now know exists.
4. Repeat on each new device. You are building the map from the inside.
