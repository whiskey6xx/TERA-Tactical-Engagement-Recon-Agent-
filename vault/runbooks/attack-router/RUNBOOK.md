---
name: attack-router
phase: attack
description: take a SOHO router from UPnP fingerprint to admin without an outage
requires: [web:ui]
tools: [upnp_probe, http_probe, web_crack, content_discovery, vuln_scan, exploit_search, cred_test, run_command]
noise: medium
blast_radius: high
---

# Attack — SOHO router

A router is the one host on the LAN that owns the LAN: it hands out addresses,
it owns the WAN edge, and a careless click can turn it into a brick or take the
site offline. Everything below is chosen because it is reversible; the
irreversible moves are listed as hard no's and are not negotiable.

## What tells you it is a SOHO router

| signal | meaning |
|---|---|
| 80 redirects to 443, self-signed cert | appliance web UI |
| `Server: lighttpd`, `mini_httpd`, `Boa`, `GoAhead` | embedded HTTP stack |
| 1900/udp answers SSDP with `InternetGatewayDevice` | UPnP is on |
| 7547/tcp answers | TR-069, the ISP management channel |
| `/login.cgi`, `/loginStatus.cgi`, `/cgi-bin/*.cgi`, `/HNAP1/` | vendor CGI front end |
| `device:model` + `device:serial` from UPnP | the box has named itself |

The last row is the whole game. A router that gives up its model and serial
without a password has also told you what its default admin password probably is.

## Decision tree

```
Do you have device:model / device:serial from UPnP yet?
├── no  -> upnp_probe: SSDP, description, mappings. Free and quiet.
└── yes
    ├── read-only SOAP: GetExternalIPAddress, GetStatusInfo,
    │   GetGenericPortMappingEntry 0..N  -> WAN IP + forward table
    ├── serial known -> web_crack (vendor defaults, then the serial)
    │     ├── success -> credential:web, access:admin. Stop and record.
    │     └── 3 failures -> stop. A lockout ends the test and is visible.
    ├── unauthenticated page still leaks data -> access-control finding
    └── model + firmware -> vuln_scan, exploit_search, exploit_run(check=true)
```

## UPnP SOAP: read-only, and it is the fingerprint

The device description is a model/serial feed. The SOAP control endpoint
(`/upnp/control/WANIPConn1`, `/ctl/IPConn`, `/upnp/control/WANCommonIFC1`)
answers three things without a password:

- `GetExternalIPAddress` — proves the WAN address and that the call worked.
- `GetStatusInfo` — uptime and connection state.
- `GetGenericPortMappingEntry` with `NewPortMappingIndex=0..N` — the forward
  table, which is the router's real WAN exposure.

Stop there. `AddPortMapping` and `DeletePortMapping` change configuration on a
production box: capability is a finding, exercising it is an outage.

This SOAP parser family is a known bug class. Zyxel **CVE-2025-13942** is
unauthenticated OS command injection through crafted UPnP SOAP requests on
EX3510-B0 firmware through 5.17(ABUP.15.1)C0 (CVSS 9.8). Trail of Bits'
abandoned-hardware work on the Netgear WGR614v9 went the other way: three
exploitation routes against `upnpd`, ending in ROP into `system()` with the
payload parked in NVRAM ("bashsledding"). Both say the same thing: fingerprint
the model and firmware exactly, map it to a CVE, and run the vetted check. Do
not hand-craft injection at a live gateway.

## Vendor defaults, then the serial

The cheapest real win is not guessing — the device tells you the password:

- **Verizon Fios / CR1000B** — admin password is the serial number, and the
  unauthenticated status page prints the serial. `web_crack` extracts it and
  tries it.
- **Arris/Surfboard** — `admin` / `password`, or `admin` / serial.
- **Zyxel** — `admin` / `1234`, or `admin` / blank on older builds.
- **TP-Link** — `admin` / `admin`.
- **Netgear** — `admin` / `password`, or the serial on some Nighthawk builds.
- **ASUS** — `admin` / `admin` on first boot.
- **Huawei/ONT** — `admin` / `admin`, or `root` / `admin`.

Cap is **three attempts**, then stop. Appliance UIs throttle and lock out, and
a locked admin account is a visible incident.

## CGI surface and path tricks

```
/login.cgi  /loginStatus.cgi  /status.cgi  /system.cgi  /setup.cgi
/cgi-bin/luci  /cgi-bin/*.cgi  /goform/*  /apply.cgi  /HNAP1/
```

Request them unauthenticated and judge by the **body**, not the status code. A
302 to `/login` whose body still carries interface names, MACs or firmware is
an access-control finding. Try `/admin`, `/admin/`, `/./admin`, `/%2e/admin`
and a bogus cookie before calling a page protected.

## Firmware CVE

Fingerprint from `/status`, `/version`, the `Server` header, HTML comments and
the UPnP description. Then `vuln_scan`, `exploit_search`, and `exploit_run`
with `check=true` first. Appliance CVEs are overwhelmingly unauthenticated
command injection in CGI or SOAP — which is exactly what a check tells you.

## Rules

- **Login lockout:** three password attempts maximum, then record and stop.
- **Never factory-reset.** It erases the owner's config and cannot be undone
  remotely.
- **Never write WAN, PPPoE, LAN, DHCP or VLAN settings**, firewall rules, or
  port mappings. That is the outage.
- **Never flash firmware** and never touch the update endpoint. A bad flash
  bricks the device.
- Do not reboot. It is a visible outage and may lose unsaved config.
- Evidence first: a response body, a mapping list, a working credential. "It is
  probably a CR1000B" is a hypothesis, not a fact.
- No persistence, no new admin accounts, no scheduled tasks.
- One router at a time. Blast radius here is a household or an office, not a
  host.

## Workflows

- `identify` — model, serial, mappings, firmware
- `admin` — defaults then the serial, capped at three
