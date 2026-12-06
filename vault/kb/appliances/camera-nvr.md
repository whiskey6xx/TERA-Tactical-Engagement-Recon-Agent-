---
type: kb
title: "Appliance KB — IP cameras and NVRs"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, camera, nvr, rtsp, onvif]
---

# IP cameras and NVRs

A camera is an always-on Linux box with a web server, an RTSP server and an
ONVIF stack. An NVR is the same box plus a disk array and channel management.
Both are rarely patched, frequently installed and forgotten, and almost always
on the flat LAN. They are also the device class where the ethical line is drawn
by the operator: enumerate hard, do not watch people.

## Summary

- Find RTSP (554), ONVIF (80/443/2020/8080), the vendor SDK port (Hikvision
  8000/8200, Dahua 37777) and the web admin.
- `ONVIF GetDeviceInformation` is unauthenticated on a large share of firmware
  and returns manufacturer, model, firmware and serial.
- Current Hikvision and Dahua firmware requires an activation password at first
  boot; older firmware may still carry vendor defaults, which the vendor
  hardening guides list.
- One authentication attempt at a time. Cameras lock accounts and some start a
  tamper alarm.

## Ports and management interfaces

| port | service | what it gives |
|---|---|---|
| 554/tcp | RTSP | `OPTIONS`/`DESCRIBE` server header, codecs, stream paths |
| 80/443 | web admin | vendor UI, snapshots, configuration |
| 2020 | ONVIF (Axis) | SOAP device service |
| 8000/8200 | Hikvision SDK | proprietary management and streaming |
| 37777 | Dahua SDK | proprietary management and streaming |
| 9000 | Reolink | proprietary management |
| 3702/udp | WS-Discovery | device type and service URLs |
| 5353/udp | mDNS | `_rtsp._tcp`, `_onvif._tcp` |

RTSP is defined by [RFC 2326](https://www.rfc-editor.org/rfc/rfc2326). ONVIF's
device service is specified by the
[ONVIF Core Specification](https://www.onvif.org/specs/core/ONVIF-Core-Specification.pdf).

## Version fingerprinting

1. **RTSP** — `curl -X OPTIONS rtsp://TARGET:554/ -D -` and `DESCRIBE` return
   the `Server` header (for example an NVR/firmware string) and the SDP with
   codecs. Stop after `DESCRIBE`; `SETUP` and `PLAY` start a stream.
2. **ONVIF** — POST `GetDeviceInformation` to `/onvif/device_service`. The
   response carries `Manufacturer`, `Model`, `FirmwareVersion`, `SerialNumber`
   and `HardwareId`. No WS-Security header is needed on firmware that leaves
   the call anonymous.
3. **Web** — the login title and the unauthenticated status/JS bundle name the
   family. Hikvision `/ISAPI/System/deviceInfo`, Dahua
   `/cgi-bin/magicBox.cgi?action=getSystemInfo` and Axis
   `/axis-cgi/basicdeviceinfo.cgi` need auth; their 401 is useful evidence but
   is not a credential.
4. **WS-Discovery** — a `Probe` to 3702/udp returns the device type and the
   ONVIF service address, which distinguishes a camera from a printer or NAS.

## Default credential policy

Modern firmware has moved to an activation model: the installer sets the admin
password on first boot, so there is no useful default. Hikvision and Dahua both
publish that activation flow and both have had firmware that predates it. The
practical policy is:

- Check whether the device is still in setup/activation mode. A device that
  accepts a new admin password without the old one is a finding, not a login.
- On old firmware, use the vendor hardening guide for that model. Do not
  assume one pair across the whole family.
- For Axis, current AXIS OS requires a password at first boot; older firmware
  used a documented default. Check the model's manual.
- One explicit attempt, then stop. A failed camera login can lock the account
  and, on some models, trigger a visible or audible tamper alarm.

## Well-documented CVEs

| CVE | product | why it matters |
|---|---|---|
| [CVE-2021-36260](https://nvd.nist.gov/vuln/detail/CVE-2021-36260) | Hikvision web server | unauthenticated command injection; the vendor advisory lists the affected series. |
| [CVE-2017-7921](https://nvd.nist.gov/vuln/detail/CVE-2017-7921) | Hikvision | improper authentication; widely exploited and still seen on unpatched cameras. |
| [CVE-2021-33044](https://nvd.nist.gov/vuln/detail/CVE-2021-33044) | Dahua | identity-authentication bypass by crafted login packets. |
| [CVE-2021-33045](https://nvd.nist.gov/vuln/detail/CVE-2021-33045) | Dahua | second authentication bypass in the same advisory. |
| [CVE-2018-10660](https://nvd.nist.gov/vuln/detail/CVE-2018-10660) | Axis | shell command injection; chains with CVE-2018-10661 and CVE-2018-10662. |
| [CVE-2018-10661](https://nvd.nist.gov/vuln/detail/CVE-2018-10661) | Axis | authorization bypass; the three together gave root on 392 models. |

Vendor advisories: [Hikvision command injection
notice](https://www.hikvision.com/en/support/cybersecurity/security-advisory/),
[Dahua authentication-bypass
advisory](https://www.dahuasecurity.com/newsEvents/DahuaNotice/957). Treat a CVE
as a candidate until a non-destructive check confirms the version.

## Safe checks

- `OPTIONS` and `DESCRIBE` only. Never `SETUP`, `PLAY` or `RECORD`.
- Do not download snapshots, recordings or channel lists. Channel names and
  timestamps are privacy data.
- ONVIF: `GetDeviceInformation`, `GetCapabilities`, `GetProfiles` and
  `GetSystemDateAndTime` are read-only. Never `Set*`, `CreateUser` or PTZ.
- Do not change encoding, motion detection, users or firmware.
- An NVR exposes every channel at once. Enumerate the service, not the video.

## Lockout

Cameras commonly lock the account after a handful of failures and may log the
source address. Some raise a tamper alarm. Three attempts is the ceiling for a
whole camera class; on a camera that has already shown a lockout, stop and use
another vector (ONVIF identity, firmware CVE, exposed snapshot path) rather
than burning more attempts.
