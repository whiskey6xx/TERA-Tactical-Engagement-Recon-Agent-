# Workflow — SNMP

1. `snmp_probe(target)` — tries public, private, community.
2. If it answers, the model string in sysDescr tells you the exact firmware.
3. Read more slowly and read-only:
   `run_command("snmpwalk -v2c -c public <host> 1.3.6.1.2.1.1")` for system info,
   `... 1.3.6.1.4.1` for the vendor tree (often the config).
4. Record the community string as a finding. Do not write to SNMP.
