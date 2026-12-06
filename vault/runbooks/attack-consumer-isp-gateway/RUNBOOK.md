---
name: attack-consumer-isp-gateway
phase: attack
description: ISP-supplied gateway (Fios, Xfinity, AT&T, Spectrum, Frontier, Sky, BT) without an outage
requires: [web:ui]
tools: [http_probe, web_surface, upnp_probe, web_crack, web_login, snmp_probe, mdns_discover]
noise: medium
blast_radius: high
---

# Attack — ISP gateway

The ISP gateway is the highest-consequence device on a home LAN: WAN, PPPoE,
VLAN, telephony and the carrier's management channel all live on it. It is also
the device least likely to have a shared default password. Most current units
ship a **per-unit secret printed on the sticker**, and several lock the admin UI
after a handful of wrong guesses.

Read the policy, spend at most three attempts, and never "fix" a lock with a
reboot or a factory reset.

## Decision tree

```
Is there a local admin page at all?
├── no  -> app-managed (current Spectrum, some Xfinity flows)
│         -> record isp:gateway, test the account boundary only if in scope
└── yes
    ├── does the page name the credential source?
    │     "printed on the label" / "sticker" / "settings card" / "Device Access Code"
    │     -> per-unit; read it from the label or an unauth status page
    │        one explicit attempt, then at most two defaults
    ├── "create a password" / first-login wizard -> no default; stop
    └── unknown
          -> web_crack max_attempts 3; stop on the first lock
```

## Family map

| ISP | admin URL | username | credential source | lockout |
|---|---|---|---|---|
| Verizon Fios | `192.168.1.1` | `admin` | Network Settings Password / admin password on the router label; older MI424WR `admin/password` | about 3; may stay locked until reboot |
| Xfinity | `10.0.0.1` | `admin` | sticker password; Admin Tool access may need enabling in the Xfinity app | admin-tool and account lockouts are separate |
| AT&T | `192.168.1.254` | none / `admin` | Device Access Code on the label; reset does not change it | rate-limited; wrong codes are a security event |
| Spectrum | mostly none; older `192.168.1.1` | — | label on older units; current equipment is app-managed | none local |
| Frontier | `192.168.1.1`, some `192.168.254.254` | `admin` | label password on fiber; old DSL `admin/password` | short throttle, undocumented |
| Sky | `192.168.0.1` | `admin` | older black hubs `admin/sky` or the Wi-Fi password on the label; most settings in My Sky | throttle, undocumented |
| BT | `192.168.1.254` | `admin` | password on the Hub settings card; password override resets admin without wiping config | throttle, undocumented |

Sources: [Verizon Fios support](https://espanol.verizon.com/support/residential/internet/home-network/wifi-settings),
[Xfinity Admin Tool](https://cdn.comcast.com/support/articles/admin-tool-access),
[AT&T BGW830](https://www.att.com/device-support/article/152244/at&t/air-business-5g-gateway-bgw830/),
[Frontier](https://ssid.ai/routers/frontier-fiberoptic-router),
[Sky community](https://helpforum.sky.com/t5/Broadband/Hub-admin-password/m-p/5200724),
[BT Hub](https://www.bt.com/help/broadband/what-is-smart-setup-on-the-bt-hub--how-can-i-turn-it-on-and-off-),
[Spectrum](https://www.broadbandsearch.net/blog/how-to-restart-spectrum-internet).

### Label secret vs serial

- On several Fios builds the label value is the **serial** (16 digits) and the
  unauthenticated status page or UI JavaScript prints it. That is a documented
  serial-as-password case: read it, do not guess it.
- On Xfinity, AT&T, Sky and BT the sticker is a **separate per-unit secret**.
  Treating it as the serial will fail and costs an attempt.
- AT&T calls it the **Device Access Code**; most of the UI is viewable, but
  security changes require the code. That is a credential gate, not a login page.

## TR-069 / CWMP

`7547/tcp` is the CWMP connection-request endpoint. When it answers, record:

- the HTTP status and `WWW-Authenticate: Digest realm=…`
- whether the endpoint answers on the LAN without a carrier source address
- the ACS URL if an unauthenticated page leaks it

Then stop. CWMP `SetParameterValues`, `Reboot` and `FactoryReset` are the outage.
The Eir D1000/Mirai TR-069 worm is the historical proof of how much damage the
management channel allows
([Qualys](https://threatprotect.qualys.com/2016/12/14/remote-code-execution-attack-against-eircom-d1000-router/),
[ngCERT](https://cert.gov.ng/index.php/advisories/security-risks-associated-with-exposed-cpe-wan-management-protocol-cwmptr-069-services)).

GPON ONTs are the other carrier family: Dasan GPON routers allow auth bypass by
appending `?images/`, chained with CVE-2018-10562 command injection
(CISA KEV). A carrier ONT that answers the LAN on `7547` or exposes a web UI is
worth fingerprinting before touching credentials.

## Safe verification

- `http_probe` the login page and record the policy text ("printed on",
  "Device Access Code", "create a password").
- `http_probe` `:7547/` and `:8080/`/`:8443/` — management planes, GET only.
- `upnp_probe` for the mapping table and WAN address.
- One `web_login` with the label/serial if already known; at most two
  `web_crack` attempts after it. Total three.
- Prove a credential with one authenticated GET of a status page. Do not open
  the firewall page, the port-forwarding page or the firmware page.

## Hard no's

- **No factory reset.** It wipes the owner's config and may deprovision the line.
- **No reboot.** It drops the session and can interrupt VoIP/IPTV.
- **No WAN/PPPoE/VLAN/DHCP changes.** That is the outage.
- **No firmware update or update-endpoint call.**
- **No CWMP writes** (`SetParameterValues`, `Reboot`, `FactoryReset`).
- **No port mappings, no DMZ, no remote-admin enable.**
- **No WPS button**, no admin account creation, no persistence.
- Never call the ISP or use the owner's account as part of a LAN test.

## Success signals

- `isp:gateway` + `device:vendor` + `device:model`
- `credential:web` + `access:admin`, proven read-only
- `tr069:exposed` with the auth challenge recorded
- documented lockout, or an app-only verdict — both are valid results

## Related library entries

- templates: `consumer-isp-gateway-admin`, `consumer-router-tr069-cwmp`,
  `consumer-router-serial-password`, `consumer-router-default-credential`
- note: `kb/consumer-routers/isp-gateways.md`

## Sources

- [Verizon — Fios Wi-Fi settings and label password](https://espanol.verizon.com/support/residential/internet/home-network/wifi-settings)
- [Xfinity — Admin Tool access](https://cdn.comcast.com/support/articles/admin-tool-access) · [Xfinity login](https://cdn.comcast.com/support/articles/wifi-change-admin-tool)
- [AT&T — BGW830 Device Access Code](https://www.att.com/device-support/article/152244/at&t/air-business-5g-gateway-bgw830/) · [AT&T login guide](https://www.speedtesthq.com/guides/routers/att-router)
- [Sky — Hub admin password](https://helpforum.sky.com/t5/Broadband/Hub-admin-password/m-p/5200724) · [BT — Hub manager](https://www.bt.com/help/broadband/what-is-smart-setup-on-the-bt-hub--how-can-i-turn-it-on-and-off-)
- [Frontier](https://ssid.ai/routers/frontier-fiberoptic-router) · [Spectrum](https://www.broadbandsearch.net/blog/how-to-restart-spectrum-internet)
- [CISA KEV — Dasan GPON](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [Qualys — Eir D1000 TR-069 RCE](https://threatprotect.qualys.com/2016/12/14/remote-code-execution-attack-against-eircom-d1000-router/)
