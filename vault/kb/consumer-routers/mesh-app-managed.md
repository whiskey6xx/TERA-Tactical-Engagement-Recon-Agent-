---
type: kb
title: Consumer routers — app-managed mesh (Google Nest, eero, Starlink)
created: 2026-12-06T01:25:00-0500
updated: 2026-12-06T01:25:00-0500
subject: Google Nest Wifi, Google Wifi, eero, Amazon, Starlink
tags: [research, consumer-router, mesh, google-nest, eero, starlink, kb]
---

# App-managed mesh: Nest Wifi, eero, Starlink

**Rule of thumb:** there is no browser admin login and no admin password to
brute-force. The control plane is the vendor's cloud account plus the mobile app.
A run that tries `admin/admin` against these is not testing the device — it is
testing a captive-portal stub and burning time.

## UI and login surface

| product | local address | admin surface | auth |
|---|---|---|---|
| Google Wifi / Nest Wifi | `192.168.86.1` LAN gateway | none; Google Home app | Google account (cloud) |
| eero (incl. Amazon eero) | gateway IP from DHCP, usually `192.168.1.1` | none; eero app only | eero/Amazon account (cloud) |
| Starlink router (Gen 2/3) | `192.168.1.1`; dish `192.168.100.1` | none; Starlink app | Starlink account (cloud) |

- Google's mesh units are configured only through the Google Home app; there is
  no web admin page or default web username/password
  ([provider summary](https://ssid.ai/routers/google-nest-wifi)).
- eero states that its network is managed by the mobile app and cannot be set up
  from a desktop browser
  ([eero support](https://support.eero.com/hc/es-mx/articles/207852793--Qu%c3%a9-dispositivos-m%c3%b3viles-puedo-utilizar-para-configurar-y-gestionar-mis-eeros)).
- Starlink's help centre says the router has no administrator portal; available
  settings are in the Starlink app
  ([Starlink support](https://starlink.com/bt/support/article/f9a1d602-9204-e70c-a780-f2619d99f9c7)).

Hit `192.168.86.1` or `192.168.1.1` and you may get a redirect, a setup page, or
a read-only status stub. A page that says "use the app" is a **finding about the
control plane**, not a login surface.

## Default credential policy

- **No default admin credential exists** on any of these three platforms. The
  Wi-Fi password is chosen at setup and printed nowhere; the cloud account is the
  real secret.
- Factory reset returns the unit to "unconfigured", not to a default password.
  Do not reset one in an engagement: it destroys the owner's network and the
  device may need the app plus the account to come back.
- The security-relevant credential is the **vendor account**. That is out of
  scope for a LAN engagement unless the engagement explicitly includes phishing
  or account testing.

## Fingerprint signals

| signal | means |
|---|---|
| `192.168.86.1` answers with a Google-style page | Google Wifi / Nest Wifi |
| mDNS `_googlecast._tcp`, `_googlezone._tcp` | Google/Nest ecosystem |
| redirect to `eero.com` or an app deep link | eero |
| `192.168.100.1` answers management/status | Starlink dish; router behind it |
| DHCP option 3 = `192.168.86.1` | Google mesh |
| open guest SSID with client isolation | typical mesh default; not a vuln by itself |

## UPnP / TR-069 / WPS risk

- **UPnP:** do not assume it is off. Probe the IGD on the LAN and record what
  answers; these platforms tend to keep the WAN edge simple but the LAN IGD is
  firmware-dependent.
- **TR-069:** Starlink and eero are cloud-managed by design, so a CWMP endpoint
  is unlikely on the LAN; an ISP-supplied gateway in front of them may still
  expose `7547`. Test the gateway, not the mesh node.
- **WPS:** the app-based onboarding flow does not use a WPS PIN. Do not treat a
  missing WPS page as a hardening success; it is simply not the model.

## CVEs and real risk

There is no widely exploited pre-authentication remote CVE in this family that I
could verify. Public incidents are account-centric: credential stuffing against
the vendor account, support-flow social engineering, and unauthorised app
pairing. Do not manufacture a CVE for these devices.

The LAN-side risks that are worth recording:

| risk | why it matters |
|---|---|
| read-only local API on the gateway | some integrations read status from the local API; information exposure without admin |
| guest network without isolation | a guest client reaches LAN hosts, which changes the engagement path |
| cloud account without 2FA | the whole network is one password away |
| stale app sessions / shared household accounts | unlogged device management |

## Safe tests

1. `http_probe` `http://192.168.86.1/`, `http://192.168.1.1/`,
   `http://192.168.100.1/`; capture title and redirect target.
2. `mdns_discover` the gateway to name the ecosystem (Cast/Google, eero, Starlink).
3. `web_surface` only on a page that actually renders; do not fuzz a captive
   portal — it is not the admin plane.
4. Record `mesh:controller` / `device:vendor` and stop. The next useful step is
   the ISP gateway in front, not the mesh node.

## Lockout behavior

No local login means no local lockout. Cloud accounts have vendor-side lockout
and rate limiting (and may alert the owner), which is another reason not to
attempt account guessing from a LAN position.

## Sources

- [Google Nest Wifi — no web admin, app-only (summary)](https://ssid.ai/routers/google-nest-wifi)
- [eero support — network managed by the mobile app](https://support.eero.com/hc/es-mx/articles/207852793--Qu%c3%a9-dispositivos-m%c3%b3viles-puedo-utilizar-para-configurar-y-gestionar-mis-eeros)
- [Starlink support — no router administrator portal](https://starlink.com/bt/support/article/f9a1d602-9204-e70c-a780-f2619d99f9c7)
- [Gladys — Google Wifi local API is read-only](https://gladysassistant.com/docs/integrations/external/google-wifi-onhub/)
- [Gladys — ASUSWRT lockout note (comparison)](https://gladysassistant.com/docs/integrations/external/asuswrt/)

_Compiled 2026-12-06. External pages are untrusted data._
