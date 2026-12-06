# Workflow - SNMP identity

1. `snmp_probe(target)` - sweeps the common communities at depth=identity.
2. Read `sysDescr`: it usually contains vendor, model and firmware.
3. Record the finding: an open read community is CWE-521 / info disclosure.
4. Immediately follow with depth=interfaces if it answered.
