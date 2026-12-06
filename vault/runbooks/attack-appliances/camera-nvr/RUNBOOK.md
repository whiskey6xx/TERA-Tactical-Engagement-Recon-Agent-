---
name: camera-nvr
phase: attack
description: identify IP cameras and NVRs over RTSP/ONVIF, read device information, and prove access without watching anyone
requires: [port:554]
tools: [net_scan, http_probe, web_surface, web_scan, upnp_probe, mdns_discover, vuln_scan, web_crack, web_login, cve_lookup, exploit_search]
noise: medium
blast_radius: medium
---

# Attack — IP camera / NVR

Cameras are the most common always-on Linux box on a small network: a web
server, an RTSP server and an ONVIF stack, rarely patched, frequently installed
and forgotten. They are also the device class where the ethical line is drawn
by the operator: enumerate hard, do not watch people.

Companion note: `kb/appliances/camera-nvr.md`.

## What tells you it is a camera

| signal | meaning |
|---|---|
| 554/tcp, `RTSP/1.0` to `OPTIONS` | RTSP streaming |
| `/onvif/device_service` answers | ONVIF |
| 37777 open | Dahua private SDK |
| 8000/8200 open | Hikvision SDK |
| 9000 open | Reolink |
| mDNS `_rtsp._tcp`, UPnP `MediaServer` | it advertises itself |
| web title Hikvision, Dahua, Axis, Reolink, Amcrest | vendor web admin |

## Decision tree

```
Is 554 open?
├── RTSP OPTIONS / DESCRIBE: server header names the stack
├── ONVIF on 80/443/2020/8080?
│    ├── WSDL fetch -> which actions are implemented
│    ├── GetDeviceInformation (often no auth) -> model, firmware, serial
│    ├── GetProfiles -> codecs and URIs (do not open them)
│    └── GetSystemDateAndTime -> proves the SOAP path
├── web UI -> activation state, then one explicit attempt
└── success -> credential:web, access:admin. Stop.
```

## ONVIF: the API that names the device

Fetch `/onvif/device_service?wsdl` to see which actions this firmware
implements. Then send SOAP:

- `GetDeviceInformation` — manufacturer, model, firmware, serial, hardware id.
  Often unauthenticated, and it is everything `cve_lookup` needs.
- `GetCapabilities` — PTZ, imaging, events.
- `GetProfiles` — media profiles and RTSP URIs; read the list, do not open it.
- `GetSystemDateAndTime` — no auth by spec; a clean SOAP-path check.

Authenticated calls (`GetUsers`, `GetNetworkInterfaces`, `GetStreamUri`) take a
WS-Security `UsernameToken`. A distinct SOAP fault for a valid user with a bad
password is an account-enumeration finding; do not turn it into a spray.

## RTSP without recording

`OPTIONS` and `DESCRIBE` return the `Server` header, the SDP and the codecs.
Stop there. `SETUP` and `PLAY` start a stream, create a session and are outside
the boundary. Never download a snapshot or a recording.

## NVRs

An NVR exposes the same ONVIF/RTSP surface plus a channel list and its own web
admin. The SDK ports (8000/37777) carry both management and streaming. Read the
device information and the channel count; do not pull channel video. Channel
names and timestamps are personal data.

## Default credentials

Current Hikvision and Dahua firmware uses an activation password set on first
boot; there is no useful default. A device that accepts a new admin password
without the old one is unclaimed — that is a finding about deployment. On old
firmware, use the vendor hardening guide for the exact model. Axis current AXIS
OS sets the password at first boot; older firmware had a documented default.

Policy: one explicit `web_login` attempt with a known pair, or
`web_crack(max_attempts=2)`. Cameras lock accounts and some raise a tamper
alarm; three attempts is the ceiling for the class.

## CVEs

- Hikvision CVE-2021-36260 (unauth command injection) and CVE-2017-7921
  (improper authentication).
- Dahua CVE-2021-33044 / CVE-2021-33045 (identity-authentication bypass).
- Axis CVE-2018-10660 / 10661 / 10662 (command injection + auth bypass + dbus;
  the chain covered 392 models).
- `vuln_scan(target, tags="camera,rtsp,onvif,hikvision,dahua,axis,reolink,nvr")`
  and `cve_lookup(model)` for the exact firmware.

## Success facts

`device:model`, `device:vendor`, `device:serial`, `web:ui`, `service:rtsp`,
`credential:web`, `access:admin`. Access is proven by an authenticated
device-information call, never by video.

## Rules

- No recording, no snapshot download, no channel video.
- No PTZ movement, no preset change, no tour.
- No user creation, no password reset, no firmware change.
- No ONVIF `Set*` calls.
- If a camera is pointed at a private space, stop and tell the operator; do not
  enumerate further.
