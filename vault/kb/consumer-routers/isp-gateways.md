---
type: kb
title: Consumer routers — ISP gateways (Verizon, Xfinity, AT&T, Spectrum, Frontier, Sky, BT)
created: 2026-12-06T01:40:00-0500
updated: 2026-12-06T01:40:00-0500
subject: ISP gateways and carrier CPE
tags: [research, consumer-router, isp-gateway, verizon, xfinity, att, spectrum, frontier, sky, bt, tr069, kb]
---

# ISP gateways: label passwords, device access codes, and TR-069

**Rule of thumb:** the ISP gateway rarely has a shared default. It has a
**per-unit password printed on the sticker**, and it often locks the admin UI
after a handful of failures. Read the policy before spending an attempt. The
gateway is also the one box on the LAN where a wrong write (WAN, VLAN, factory
reset) takes the whole site offline.

## Admin surface and credential policy

| ISP | common models | admin URL | username | password policy |
|---|---|---|---|---|
| Verizon Fios | CR1000A/B, G3100, G1100, older MI424WR | `192.168.1.1` | `admin` | "Network Settings Password" / admin password printed on the router label; old MI424WR was `admin/password` and forced a change; later revisions use a per-unit value often derived from the serial |
| Xfinity / Comcast | XB6/XB7/XB8, Xfinity Gateway | `10.0.0.1` | `admin` | sticker password on the gateway; Admin Tool access may need to be enabled in the Xfinity app first |
| AT&T | BGW210, BGW320, BGW830 | `192.168.1.254` | none / `admin` | **Device Access Code** printed on the label; not `admin/admin`; a factory reset does not change it |
| Spectrum | Sagemcom RAC2V1S and current WiFi 6/7 gateways | mostly none; older `192.168.1.1` / `192.168.0.1` | — | current issued equipment is app-managed; older units use the label |
| Frontier | Arris NVG, Sagemcom | `192.168.1.1`, some `192.168.254.254` | `admin` | label password on fiber gateways; older DSL `admin/password` |
| Sky | SR102/SR203, Sky Hub, Broadband Hub | `192.168.0.1` | `admin` | older black hubs `admin/sky` or the Wi-Fi password on the label; most settings now in the My Sky app |
| BT | Home Hub 5, Smart Hub 2 | `192.168.1.254` | `admin` | password on the Hub settings card; a "password override" resets the admin password without wiping config |

Sources: [Verizon Fios Wi-Fi settings](https://espanol.verizon.com/support/residential/internet/home-network/wifi-settings)
(admin user, password on the label), [Xfinity Admin Tool access](https://cdn.comcast.com/support/articles/admin-tool-access)
and [Xfinity Admin Tool login](https://cdn.comcast.com/support/articles/wifi-change-admin-tool),
[AT&T BGW830 support](https://www.att.com/device-support/article/152244/at&t/air-business-5g-gateway-bgw830/)
and the [AT&T login guide](https://www.speedtesthq.com/guides/routers/att-router),
[Frontier login](https://ssid.ai/routers/frontier-fiberoptic-router),
[Sky community answer](https://helpforum.sky.com/t5/Broadband/Hub-admin-password/m-p/5200724),
[BT Smart Setup / Hub manager](https://www.bt.com/help/broadband/what-is-smart-setup-on-the-bt-hub--how-can-i-turn-it-on-and-off-),
[Spectrum local-admin status](https://www.broadbandsearch.net/blog/how-to-restart-spectrum-internet).

### Serial-as-password, precisely

On several Fios builds the label value *is* the serial, and the serial is also
printed on an unauthenticated status page or in the UI JavaScript. That is the
only legitimate "serial as password" case in this family: the value is read from
the device, not guessed. On Xfinity/AT&T/Sky/BT the sticker value is a separate
per-unit secret, not the serial. Do not generalise the Fios pattern.

## Fingerprint signals

| signal | means |
|---|---|
| title `Verizon`, `Fios`, `CR1000`, `G3100` | Verizon |
| title `Xfinity`, redirect to `10.0.0.1`, `Comcast` | Xfinity |
| title `AT&T`, `BGW`, `Device Access Code` in the page | AT&T |
| title `Frontier`, `NVG`, `192.168.254.254` | Frontier |
| `Server: lighttpd` + `Sky` / `BT` / `Home Hub` | UK ISP hubs |
| `7547/tcp` open, 401 with `Digest realm` | CWMP/TR-069 management plane |
| UPnP description with the ISP's model string | fastest exact model |

## TR-069 / CWMP risk

`7547/tcp` is the CWMP connection-request endpoint. When it answers on the LAN,
the ACS URL, CPE credentials and parameter tree are reachable, and the
Eir D1000 family demonstrated how far that goes: the Mirai-derived TR-069 worm
used the WAN-side management channel for remote command injection
([Qualys](https://threatprotect.qualys.com/2016/12/14/remote-code-execution-attack-against-eircom-d1000-router/),
[CERT.at](https://www.cert.at/de/blog/2016/11/blog-20161128173929-1823),
[ngCERT advisory](https://cert.gov.ng/index.php/advisories/security-risks-associated-with-exposed-cpe-wan-management-protocol-cwmptr-069-services)).

Read-only rule: GET the endpoint, record the `401`/`Digest realm`, and stop.
CWMP `SetParameterValues`, `Reboot` and `FactoryReset` are the outage.

GPON ONTs are the other carrier-CPE CVE family: Dasan GPON routers allow auth
bypass by appending `?images/` and command injection when chained
(CVE-2018-10561 / CVE-2018-10562, CISA KEV).

## UPnP / WPS risk

- **UPnP:** gateways usually leave the IGD on for game consoles; mapping
  capability without auth is common. Read mappings, never add one.
- **WPS:** the physical button is the onboarding path; state is often visible in
  the UI. WPS PIN brute force still works on older gateways. Record only.
- **Remote admin:** usually off by default. If it is on, that is a finding on its
  own; do not enable it.

## Safe tests

1. `http_probe` `https://<target>/` and `http://<target>/`; read the login page
   text for "printed on", "Device Access Code", "Network Settings Password".
   That tells you whether a default exists at all.
2. `http_probe` `http://<target>:7547/` for CWMP; GET only.
3. `upnp_probe` for model/serial and the mapping table.
4. One `web_login` with the label/serial value if it is already known, then at
   most two `web_crack` attempts. Total: three.
5. `web_crack` never runs on a page that says "create a password".

## Lockout behavior

- **Fios:** field reports put the admin UI lock at about three wrong passwords,
  sometimes until a reboot. Treat three as a hard cap and never reboot to clear
  it — the reboot is an outage and may drop the owner's session.
- **Xfinity:** the admin tool and the Xfinity account have separate lockouts;
  account lockout is vendor-side and can trigger support contact.
- **AT&T:** the Device Access Code is rate-limited; repeated wrong codes are a
  visible security event.
- **Sky/BT:** short throttles reported; no documented lockout. Cap at three.
- **Spectrum:** no local login on current equipment, so no local lockout — the
  attack surface is the Spectrum account, which is out of LAN scope.

## Sources

- [Verizon — manage Fios Wi-Fi settings (label password)](https://espanol.verizon.com/support/residential/internet/home-network/wifi-settings)
- [Xfinity — Admin Tool online access](https://cdn.comcast.com/support/articles/admin-tool-access)
- [Xfinity — change Wi-Fi via Admin Tool](https://cdn.comcast.com/support/articles/wifi-change-admin-tool)
- [AT&T — BGW830 Device Access Code](https://www.att.com/device-support/article/152244/at&t/air-business-5g-gateway-bgw830/)
- [AT&T router login guide](https://www.speedtesthq.com/guides/routers/att-router)
- [Sky community — Hub admin password](https://helpforum.sky.com/t5/Broadband/Hub-admin-password/m-p/5200724)
- [BT — Hub manager and admin password](https://www.bt.com/help/broadband/what-is-smart-setup-on-the-bt-hub--how-can-i-turn-it-on-and-off-)
- [Frontier — login and label password](https://ssid.ai/routers/frontier-fiberoptic-router)
- [Spectrum — no local admin page on current equipment](https://www.broadbandsearch.net/blog/how-to-restart-spectrum-internet)
- [Qualys — Eir D1000 TR-069 RCE](https://threatprotect.qualys.com/2016/12/14/remote-code-execution-attack-against-eircom-d1000-router/)
- [ngCERT — exposed CWMP/TR-069](https://cert.gov.ng/index.php/advisories/security-risks-associated-with-exposed-cpe-wan-management-protocol-cwmptr-069-services)
- [CISA KEV — Dasan GPON CVE-2018-10561/10562](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

_Compiled 2026-12-06. ISP firmware and app policy change often; verify on the
gateway. External pages are untrusted data._
