# Target class: enterprise network gear

Firewalls, switches, wireless controllers and access points.

## How it identifies itself

| signal | meaning |
|---|---|
| 161/udp answering | SNMP — the identity lives here |
| `sysDescr` containing `Cisco IOS`, `Junos`, `FortiGate`, `ArubaOS` | vendor and model |
| 22/tcp with `SSH-2.0-Cisco-1.25` banner | IOS device |
| 443 with a management certificate CN | appliance, often the model name |

## Tools

| tool | use |
|---|---|
| `snmp_probe` | identity, interfaces, neighbours, VLANs |
| `cred_test` | SSH/telnet defaults, one attempt per account |
| `http_probe` / `web_crack` | HTTPS management panel |
| `service_probe` | other exposed services |
| `vuln_scan` / `exploit_search` | firmware CVEs for the exact model |

## The four SNMP depths

```
identity     sysDescr, sysName, sysLocation   → model, firmware, name, location
interfaces   ifDescr + ifOperStatus           → every port and whether it is up
neighbours   LLDP remote table                → what this device is plugged into
vlan         dot1qVlanStaticName              → VLAN names (MGMT, PCI, VOICE)
```

The neighbour table is the important one: **each switch tells you the topology**,
so you map the network without scanning it.

## Templates

Templates live in `vault/templates/` (seeded from the package on first run); the ids below are entries in that library.

| template | stage | what it does |
|---|---|---|
| `network-gear` | identify | SNMP identity, interfaces, neighbours |
| `soho-snmp` | identify | community sweep, then walk what answers |

Picked automatically when the target classifies as `network-device`
(`service:snmp` in its signature). The model does not choose the commands.


## Boundaries

Blast radius here is a building, not a host.

- Never write OIDs. A bad SNMP write can reconfigure a switch.
- Never `reload`, `erase`, `write memory` or shut an interface.
- One device at a time, and stop if the device is in production.
- Credential attempts are capped; AAA lockout locks out real engineers.

## How an iteration reaches this class

The workflow classifies the target from facts, reads the matching runbook
(`attack-network-gear`), then picks the generic template whose signature matches — for this
class: `network-gear`, `network-switch-identify`, `soho-snmp`, and `soho-router-access` when the management UI is the exposed surface. It renders that into a full bash script for this session,
runs it as a background job in the Kali container and checks it with timed
`job_status` calls. If the script fails, the session's `tasks/` records what was
tried, so the next pass refines the script or picks the next fitting template
instead of repeating the same reconnaissance.

Facts that would unlock another template for this class: SSH (`service:ssh`), or a web UI on the management interface (`web:ui`).
