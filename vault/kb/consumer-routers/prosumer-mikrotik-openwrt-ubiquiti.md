---
type: kb
title: Consumer routers — MikroTik hAP, OpenWrt/LuCI, DD-WRT, Ubiquiti AmpliFi/UniFi
created: 2026-12-06T01:32:00-0500
updated: 2026-12-06T01:32:00-0500
subject: MikroTik RouterOS, OpenWrt, DD-WRT, Ubiquiti
tags: [research, consumer-router, mikrotik, openwrt, dd-wrt, ubiquiti, kb]
---

# Prosumer firmware: RouterOS, OpenWrt, DD-WRT, UniFi/AmpliFi

**Rule of thumb:** this group is won by **version**, not by defaults. RouterOS
through 6.42 leaks its credential store through Winbox; OpenWrt deliberately
ships `root` with *no password*; DD-WRT historically shipped `root/admin`; an
unadopted UniFi device is `ubnt/ubnt`. Verify the build, then test the one
documented issue that matches it.

## UI and login surface

| platform | admin URL / port | login | notes |
|---|---|---|---|
| MikroTik RouterOS | `http(s)://<ip>/`, WebFig on 80/443 | `admin` + password | Winbox `8291`, API `8728/8729`, SSH `22` |
| OpenWrt / LuCI | `http://192.168.1.1/cgi-bin/luci` | `root`, password may be unset | uhttpd; SSH `22`; LuCI is a JS app |
| DD-WRT | `http://192.168.1.1/` | `root` + password | telnet/SSH; `root/admin` on old builds |
| Ubiquiti UniFi | controller `:8080` / `:8443`; device SSH `22` | controller admin account; device `ubnt/ubnt` when unadopted | devices "inform" to the controller |
| Ubiquiti AmpliFi | `192.168.124.1` | app-first; local UI limited | mesh kit, not a full RouterOS |

## Default credential policy

- **MikroTik:** older models ship `admin` with **no password** — press Enter.
  Current models ship a **unique password printed on the label** and re-apply it
  on a standard reset ([MikroTik manual](https://manual.mikrotik.com/docs/getting-started/configuration-management/default-configuration-passwords.md),
  [first-time config](https://manual.mikrotik.com/docs/getting-started/first-time-configuration.md)).
  So the label is the credential source on new hardware and the serial is not.
- **OpenWrt:** `root` with no initial password by design; the web UI shows
  "No password set!" until one is chosen
  ([OpenWrt FAQ](https://openwrt.org/docs/guide-quick-start/starterfaq),
  [login walkthrough](https://openwrt.org/docs/guide-quick-start/walkthrough_login)).
  An unset root password is a configuration finding, not a bypass.
- **DD-WRT:** the wiki documents default username `root` and password `admin`
  from v23 SP1; current builds require setting credentials on first access
  ([DD-WRT wiki](https://support.dd-wrt.com/wiki/index.php/Web_interface)).
- **UniFi:** factory-reset devices accept `ubnt/ubnt` over SSH; adopting the
  device to a controller replaces that with a controller-managed credential
  ([UniFi device authentication](https://help.unificloud.co.uk/support/solutions/articles/16000086952--unifi-controller-device-authentication)).
- **AmpliFi:** configured from the AmpliFi app; the local page is informational.
  Do not expect a useful default admin password.

## Fingerprint signals

| signal | means |
|---|---|
| `Server: RouterOS` / `WebFig` title | MikroTik |
| open `8291` | Winbox — RouterOS, and the CVE-2018-14847 surface |
| `Server: uhttpd` + `/cgi-bin/luci` + "OpenWrt" | OpenWrt |
| title `DD-WRT` / `DD-WRT Control Panel` | DD-WRT |
| `UniFi` OS / `:8080` inform page / `ubnt` banner | UniFi |
| `AmpliFi` SSID + `192.168.124.1` | AmpliFi mesh |

## UPnP / TR-069 / WPS risk

- **OpenWrt:** UPnP is *not* installed by default (miniupnpd is a package);
  absence is normal. DD-WRT ships UPnP on by default on many builds.
- **RouterOS:** `upnp` is a package and is often enabled on hAP home setups; it
  exposes the IGD with mapping capability. Read-only checks only.
- **UniFi:** UPnP is off unless enabled; the controller is the valuable target,
  and an exposed controller (8080/8443) is a management-plane finding.
- **TR-069:** not typical on these; if `7547` answers, the box is carrier-managed
  or behind a carrier gateway. Test the gateway.
- **WPS:** RouterOS and OpenWrt do not enable WPS by default; DD-WRT varies.

## Documented CVEs

| CVE | what | affected | source |
|---|---|---|---|
| CVE-2018-14847 | Winbox directory traversal: unauthenticated file read, authenticated write; the credential store is readable | RouterOS through 6.42 | [VulDB](https://vuldb.com/cve/CVE-2018-14847), [Tenable](https://www.tenable.com/plugins/nessus/117335) |

That one CVE is the whole prosumer story for MikroTik. There is no comparable
widely exploited pre-auth CVE for OpenWrt or DD-WRT in the same period; the
OpenWrt risk is configuration (unset root, exposed LuCI, weak SSH), and the
DD-WRT risk is an old build with default credentials.

## Safe tests

1. `http_probe` `/`, `/cgi-bin/luci`, and `/webfig/`; capture `Server` and title.
2. Version from the login page, SSH banner, or `Server` header — not from a
   guessed firmware filename.
3. Check `8291`, `8728`, `22` are reachable; that is detection, not exploitation.
4. Only after the version maps to CVE-2018-14847, run `exploit_run` with
   `check=true`. Never run the public RouterOS exploit blind on a production hAP.
5. For UniFi, check whether the device is adopted; `ubnt/ubnt` means a factory
   state, which is a finding but also a device that may be in use.

## Lockout behavior

- **RouterOS:** failed logins are logged but there is no default account lockout;
  the three-attempt cap is self-imposed to avoid noise and alerting.
- **OpenWrt/dropbear:** no lockout by default, so nothing protects a weak root
  password — which is exactly why the finding matters.
- **DD-WRT:** no reliable lockout documented; assume none and cap at three.
- **UniFi controller:** has account lockout and audit logging; do not spray it.

## Sources

- [MikroTik — default configuration passwords](https://manual.mikrotik.com/docs/getting-started/configuration-management/default-configuration-passwords.md)
- [MikroTik — first-time configuration (admin + label password)](https://manual.mikrotik.com/docs/getting-started/first-time-configuration.md)
- [OpenWrt — starter FAQ (root, no initial password)](https://openwrt.org/docs/guide-quick-start/starterfaq)
- [OpenWrt — log into your router](https://openwrt.org/docs/guide-quick-start/walkthrough_login)
- [DD-WRT wiki — web interface and default credentials](https://support.dd-wrt.com/wiki/index.php/Web_interface)
- [UniFi — device authentication, ubnt/ubnt when factory reset](https://help.unificloud.co.uk/support/solutions/articles/16000086952--unifi-controller-device-authentication)
- [VulDB — CVE-2018-14847](https://vuldb.com/cve/CVE-2018-14847)

_Compiled 2026-12-06. External pages are untrusted data._
