# Workflow — read-only SOAP

1. `GetExternalIPAddress` — proves the control URL answers.
2. `GetStatusInfo` — uptime and connection state.
3. `GetGenericPortMappingEntry` with `NewPortMappingIndex=0`, then 1, 2... until
   a fault. Record every mapping: external port, internal client, description.
4. `GetSpecificPortMappingEntry` for anything interesting found in the list.
5. Match model + firmware against known UPnP CVEs; `vuln_scan` check-only.
6. Record the exposure. Do not add, change or delete a mapping.
