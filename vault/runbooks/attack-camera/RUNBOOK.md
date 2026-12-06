---
name: attack-camera
phase: attack
description: ONVIF and RTSP enumeration, then admin access without recording people
requires: [port:554]
tools: [web_crack, http_probe, content_discovery, upnp_probe, run_command, validate_access]
noise: medium
blast_radius: medium
---

# Attack — IP camera

Cameras are the most common always-on Linux box on a small network: they run a
web server, an RTSP server and an ONVIF stack, they are rarely patched, and
they are frequently installed and forgotten with the default password. They are
also the one device class where the ethical line is drawn by the operator, not
by the tool. Enumerate hard; do not watch people.

## What tells you it is a camera

| signal | meaning |
|---|---|
| 554/tcp open, `RTSP/1.0` to `OPTIONS` | RTSP streaming |
| 80/8080/8000/2020 answers `/onvif/device_service` | ONVIF |
| 37777 / 8000 open | Dahua / Hikvision private SDK |
| mDNS `_rtsp._tcp`, UPnP `MediaServer` | it advertises itself |
| web UI titled `Hikvision`, `Dahua`, `Axis`, `Reolink`, `Amcrest` | vendor web admin |
| `device:model` from ONVIF `GetDeviceInformation` | model and firmware |

## Decision tree

```
Is 554 open?
├── yes -> RTSP OPTIONS / DESCRIBE: server header names the stack
├── ONVIF on 80/8080/2020?
│    ├── WSDL fetch -> which actions are offered
│    ├── GetDeviceInformation (often no auth) -> model, firmware, serial
│    ├── GetProfiles -> stream URIs and codecs
│    └── GetSystemDateAndTime -> no auth by spec, proves the SOAP path
├── web UI -> web_crack vendor defaults (max 3)
└── success -> credential:web, access:admin. One auth check, then stop.
```

## ONVIF: the API that names the device

Every camera that speaks ONVIF exposes `/onvif/device_service`. Fetch the WSDL
first (`GET /onvif/device_service?wsdl` or `/onvif/device_service` with a SOAP
envelope) — it lists exactly which actions this firmware implements. Then send
SOAP:

- `GetDeviceInformation` — manufacturer, model, firmware version, serial,
  hardware id. Often **unauthenticated**, and it is everything `vuln_scan`
  needs.
- `GetProfiles` — media profiles with RTSP URIs.
- `GetCapabilities` — PTZ, imaging, events.
- `GetSystemDateAndTime` — no auth required by the spec; a clean check that
  SOAP works.

Authenticated calls (`GetUsers`, `GetNetworkInterfaces`, `GetStreamUri`) take a
WS-Security `UsernameToken` with a digest password. Account enumeration: some
firmware returns a distinct SOAP fault for a valid user with a wrong password
versus an unknown user. That difference is a finding; do not turn it into a
spray.

## Default credentials and vendor notes

The defaults are public in every vendor's manual: `admin`/blank,
`admin`/`admin`, `admin`/`12345` (older Hikvision), `root`/`pass`,
`admin`/`password`, `admin`/`123456`. Try **three**, then stop — cameras lock
accounts and some start an audible/visible tamper alarm.

## RTSP: prove the stream exists, then stop

`DESCRIBE rtsp://TARGET/Streaming/Channels/101` (Hikvision) or
`rtsp://TARGET/cam/realmonitor?channel=1&subtype=0` (Dahua) returns SDP with
codecs and resolution. Unauthenticated DESCRIBE proves an open stream — that is
a finding. Pull **at most one frame** to confirm, and only if the operator asked
for it; a frame can contain people, and that is a privacy decision, not a
technical one.

## Success facts

`device:model`, `device:serial`, `credential:web`, `access:admin`,
`service:rtsp`. Record the ONVIF response as evidence.

## What a camera admin session is worth

1. **ONVIF users** — `GetUsers` returns names and levels; a config backup
   sometimes returns password digests.
2. **Stream and snapshot URLs with embedded credentials** — one URL unlocks
   every viewer on the LAN.
3. **Firmware version** — maps to the CVE list and often identifies the SDK.
4. **Recording path** — SD card, NFS or an FTP target, frequently an
   unauthenticated share.
5. **Cloud/P2P serial** — pairing ID for the vendor cloud; with it, remote
   access works from anywhere.

Read the user list, stream config and firmware. Do not download footage.

## Rules

- **No recording.** One auth-check frame at most, with operator approval. No
  continuous capture, no stored video, no time-lapse.
- Do not browse private spaces on a PTZ. Move nothing.
- Never flash firmware, restore config, or reboot a camera — a dead camera is
  a security failure the owner will notice, and some are on alarm circuits.
- No persistence: no ONVIF users, no new admin accounts, no snapshot uploads.
- Three credential attempts maximum, then record lockout risk and stop.
- Do not enable/disable motion detection or tamper alarms.

## Workflows

- `onvif-identify` — WSDL, device info, profiles
- `access` — web defaults, ONVIF auth, one stream check
