---
name: attack-iot
phase: attack
description: fingerprint and open an embedded device without bricking it
requires: [host:live]
tools: [upnp_probe, http_probe, web_crack, content_discovery, snmp_probe, run_command]
noise: medium
blast_radius: high
---

# Attack — IoT and embedded devices

Smart plugs, hubs, cameras, doorbells, thermostats, TVs, speakers: cheap
embedded Linux with one job, no patch channel, and a web server written by
whatever contractor was cheapest. The way in is usually the web UI, the
firmware download, or the debug port. The way to fail is to brick it, and on an
embedded box that is often irreversible.

## What tells you it is an IoT device

| signal | meaning |
|---|---|
| UPnP description `urn:schemas-upnp-org:device:Basic:1` | generic embedded UPnP |
| `Server: lighttpd`, `uhttpd`, `GoAhead`, `Boa`, `mini_httpd` | tiny embedded HTTP |
| title with a vendor or a single word (`Shelly`, `Tasmota`, `Hue`) | device web UI |
| 23/tcp telnet | debug shell, often root with no password |
| 5353/udp mDNS `_http._tcp`, `_hue._tcp`, `_googlecast._tcp` | discovery |
| firmware download link (`/firmware.bin`, `/update`, `firmware.cgi`) | update endpoint |
| headers exposing `X-...` build strings or `Date: 1970` | no NTP, old firmware |

## Decision tree

```
What answered?
├── UPnP -> upnp_probe: model, serial, control URLs, firmware
├── web UI -> http_probe: title, Server, version strings, JS bundle paths
│     ├── defaults (3 max) -> access:admin
│     └── authenticated? -> the firmware endpoint is still readable
├── 23/tcp telnet -> connect once, read the banner, do NOT log in blindly
└── nothing -> the device is probably cloud-only; record that and move on
```

## Web UI first

`http_probe` the root and read the `Server` header and title, then fetch the JS
bundle (`/js/main.js`, `/static/app.js`, `/index.html`) — that is where the API
paths and version strings live. `content_discovery` with the `common` wordlist
finds `/cgi-bin/`, `/api/`, `/debug`, `/status`, `/config`, `/update`.

Default credentials are vendor-specific and documented: `admin`/`admin`,
`admin`/`1234`, `admin`/blank, `root`/`root`, `root`/blank. Try three, then
stop — cheap devices have no lockout but they do log.

## Firmware download exposure

Many devices serve their own firmware image at `/firmware.bin`, `/update`,
`/cgi-bin/firmware.cgi` or behind a firmware page with no auth. That is a real
finding: an attacker can download it, extract the root password hash, the
signing keys, the cloud broker credentials, and the update URL. Downloading one
image is read-only; **flashing anything is not**.

Also worth reading if it is exposed: `/proc`, `/sys`, `/debug`, `/status.xml`,
`/device.xml`, `/setup.xml`. Some expose running processes, memory and config
in plain text.

## Telnet and UART hints

Telnet 23 on an embedded device is usually a root shell with no password, and
it is almost always a deliberate maintenance door. Connect once, read the
banner, and record it — do not type `reboot`. UART hints you can record without
touching hardware: debug headers, `/console`, `/debug`, a serial console
advertised in the firmware, test pads visible in an install photo, baud rates
in a leaked boot log.

## Success facts

`device:model`, `device:vendor`, `device:firmware`, `credential:web`,
`access:admin`, `upnp:exposed`. A downloaded firmware image is evidence; record
its hash and keep it in the vault.

## What to do with a firmware image

The image is the best evidence on an IoT device and the thing that bricks it if
written back. Treat it as data:

- Store the image and its SHA-256 in the vault before unpacking it.
- `binwalk -e` or `unblob` to unpack; `strings` for hardcoded credentials, API
  keys, cloud broker URLs, update URLs, debug endpoints, root password hashes.
- Expect squashfs/UBIFS plus `/etc/shadow`, `/etc/config`, and NVRAM defaults.
- Never modify and re-upload the image. Never flash anything.
- A signing key or a plaintext cloud token inside the image is a critical
  finding, not a stepping stone.

## Rules

- **No bricking operations.** No firmware flash, no `mtd`/`fw_setenv`/`nvram`
  writes, no factory reset, no bootloader (U-Boot) poking, no watchdog
  disable, no power-cycle loops.
- Do not change cloud pairing, provisioning, network settings or device name —
  the owner loses the device from their app.
- Do not touch devices that are obviously life-safety or medical (locks, alarms,
  thermostats in winter, cameras on alarm circuits).
- Do not DOS a battery device: wake loops drain it.
- No persistence: no new users, no commands in autostart, no altered scripts.
- Credential attempts capped at three.

## Workflows

- `discover` — UPnP, mDNS, web header, firmware path
- `web-defaults` — capped credentials, then read-only config
