---
name: attack-upnp
phase: attack
description: audit UPnP and SSDP, read actions only, never poke a hole
requires: [upnp:exposed]
tools: [upnp_probe, http_probe, run_command, vuln_scan, exploit_search]
noise: low
blast_radius: medium
---

# Attack — UPnP and SSDP

UPnP is a management protocol with no authentication by design. It is the
single most useful unaudited surface on a home or small-office LAN: it names
the device, lists the WAN exposure, and on badly built firmware it accepts
commands as root. The audit is read-only. Writing a mapping is a change to
someone's firewall and on a production network that is an incident.

## The three steps of every UPnP audit

1. **Discover** — SSDP M-SEARCH on 239.255.255.250:1900.
2. **Describe** — fetch the `LOCATION` document and read the device/service list.
3. **Probe read-only SOAP actions** — the ones that return state.

## The M-SEARCH

```
M-SEARCH * HTTP/1.1
HOST: 239.255.255.250:1900
MAN: "ssdp:discover"
MX: 2
ST: ssdp:all
```

Each reply carries `LOCATION` (the description URL), `SERVER` (OS/UPnP stack
version) and `USN`. `upnp_probe` does this and follows the description for you.
The `SERVER` header is itself a version fingerprint: `Linux/3.x UPnP/1.0
MiniUPnPd/1.9` is old enough that the CVE list is short and known.

## The description document

`GET LOCATION` returns XML with:

- `friendlyName`, `manufacturer`, `modelName`, `modelNumber`, `serialNumber`,
  `firmwareVersion` — the identity, and `device:model` / `device:serial` facts
- `serviceList` — `serviceType` plus **`controlURL`**, the SOAP endpoints
- `deviceList` — embedded devices, each with its own services

The control URLs are the attack surface. On a gateway they are typically
`/upnp/control/WANIPConn1` and `/upnp/control/WANCommonIFC1`.

## Read-only SOAP actions

Send a SOAP envelope with the action name and arguments. The safe set:

| action | returns |
|---|---|
| `GetExternalIPAddress` | the WAN address — proves control works |
| `GetStatusInfo` | connection status, uptime |
| `GetConnectionTypeInfo` | IP connection type |
| `GetGenericPortMappingEntry` | one forward, by `NewPortMappingIndex` (0..N) |
| `GetSpecificPortMappingEntry` | one forward, by external port |
| `GetDefaultConnectionService` | which WAN connection the LAN routes to |

Walk `GetGenericPortMappingEntry` from index 0 until it faults. The result is
the device's **real WAN exposure list**: every port forwarded to something
inside. That is the finding — not the fact that you could add one.

The write actions are `AddPortMapping`, `DeletePortMapping`,
`SetConnectionType`, `SetFirewallConfig`. On production: never. Capability is
recorded from the description and faults; exercising it changes the firewall.

## Known vulnerable-device matching

- **Zyxel EX3510-B0, firmware through 5.17(ABUP.15.1)C0 — CVE-2025-13942.**
  Unauthenticated OS command injection through crafted UPnP SOAP requests,
  CVSS 9.8. Match the model and firmware from the description, then check with
  the vetted template. Do not hand-craft the injection at a gateway.
- **Netgear WGR614v9 and similar EOL boxes — Trail of Bits (2025).** Three
  routes against `upnpd`, including ROP into `system()` with the payload stored
  in NVRAM ("bashsledding"). The lesson for an operator: an old `upnpd` is
  often a root shell, and the model string tells you which one.
- **MiniUPnPd and SDK-upnp stacks** on old routers have a long injection
  history. `SERVER` plus `modelName` is enough for `vuln_scan`.
- **CallStranger (CVE-2020-12695)** abuses `SUBSCRIBE` callbacks for SSRF and
  amplification. Report it if the device advertises eventing; do not test it
  outside a lab.

## Success facts

`upnp:exposed`, `upnp:unauth_mapping` (only if the description advertises it
without auth — record capability, do not exercise it), `device:model`,
`device:serial`, `device:vendor`, `device:firmware`.

## Reading the mapping table

Walk `GetGenericPortMappingEntry` from index 0. Each entry is:

- `NewRemoteHost` — usually empty (anywhere); a value restricts the mapping to
  one source address.
- `NewExternalPort` — the WAN port; this is the real exposure.
- `NewInternalClient` — the LAN IP behind the hole. Name it.
- `NewInternalPort` / `NewProtocol` — where it forwards.
- `NewPortMappingDescription` — often the app or the hostname; free inventory.

Stop when the device faults (`SpecifiedArrayIndexInvalid`, error 713 for an
index past the end). Record the count and every entry: that list is the WAN
attack surface, and it is the thing an operator actually wants from a UPnP
audit.

## Rules

- Read-only actions only. No `AddPortMapping`, no `DeletePortMapping`, no
  `SetConnectionType` on anything in production.
- Capability is a finding; exploitation is an outage. Report the hole, do not
  punch it.
- No `SUBSCRIBE` floods and no SSRF testing against third parties.
- No firmware changes, no reboot, no factory reset.
- No persistence and no new mappings.
- If the target is consumer-owned and not in a declared engagement scope, stop
  at describe — identity collection is the deliverable.

## Workflows

- `discover` — M-SEARCH, description, identity
- `soap-read` — read-only actions and the forward table
