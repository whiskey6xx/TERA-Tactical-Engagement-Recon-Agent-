# Workflow - writable SNMP

1. `snmp_probe depth=identity` with write communities: private, write, admin.
2. If a write community reads, treat it as administrative access.
3. Record as a finding with the community string as evidence.
4. Do NOT write OIDs. Read-only assessment only.
