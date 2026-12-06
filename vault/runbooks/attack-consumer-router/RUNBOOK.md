---
name: attack-consumer-router
phase: attack
description: Consumer/SOHO router decision tree from fingerprint to admin without an outage
requires: [web:ui]
tools: [http_probe, web_surface, upnp_probe, mdns_discover, web_scan, web_crack, web_login, snmp_probe, content_discovery, cve_lookup]
noise: medium
blast_radius: high
---

# Attack — consumer SOHO router

A consumer router owns the LAN: DHCP, DNS, NAT, Wi-Fi and often the parental
controls. Almost everything that gains access is reversible; almost everything
that "fixes" a problem is an outage. This runbook keeps the first list long and
the second list empty.

Use it for retail routers, mesh kits, ONTs and prosumer firmware. The ISP-gateway
and mesh runbooks go deeper on those two cases.

## What tells you it is a consumer router

| signal | meaning |
|---|---|
| 80 → 443 redirect, self-signed cert, short CN | appliance web UI |
| `Server: lighttpd`, `mini_httpd`, `Boa`, `GoAhead`, `uhttpd` | embedded HTTP |
| 1900/udp answers SSDP with `InternetGatewayDevice` | UPnP IGD is on |
| 7547/tcp answers | TR-069, carrier-managed |
| `/login.cgi`, `/cgi-bin/luci`, `/HNAP1/`, `/goform/` | vendor CGI front end |
| `device:model` + `device:serial` from UPnP | the box named itself |
| no web login at all, app redirect | app-managed mesh (Nest, eero, Starlink) |

The last two rows decide the whole approach. A box that names itself over UPnP
has also told you what its default password probably is; a box with no login
form has no password to test.

## Decision tree

```
Do we have device:model / device:serial / device:vendor yet?
├── no
│   ├── upnp_probe        -> model, serial, WAN IP, mapping table (read-only)
│   ├── mdns_discover     -> ecosystem (Cast/Google, eero, Starlink, printer)
│   └── http_probe + web_surface -> title, Server, login bundle
└── yes
    ├── app-managed mesh? (Nest Wifi, eero, Starlink)
    │     -> record mesh:controller, stop. No local credential exists.
    ├── OpenWrt / RouterOS / DD-WRT / UniFi?
    │     -> exact firmware first
    │        RouterOS <= 6.42 -> CVE-2018-14847 check=true
    │        OpenWrt root unset -> configuration finding
    │        UniFi unadopted -> ubnt/ubnt is a factory-state finding
    ├── ISP-supplied gateway?
    │     -> read label policy (serial / Device Access Code)
    │        one serial attempt + at most two defaults; then stop
    ├── retail router?
    │     -> read policy text: "create password" means no default
    │        defaults (<=3) -> serial if it is the documented secret
    └── UI locks / "too many attempts"
          -> stop, record the lock. Do not reboot or reset.
```

## Step 1 — identity before access

- `upnp_probe` first: it is quiet, unauthenticated and returns the model, serial,
  WAN address and forwarded ports. Do not add or delete a mapping.
- `mdns_discover` second: it separates a Google/eero mesh node from a router and
  finds the management service.
- `http_probe` both schemes and capture the title/`Server`; then `web_surface`
  for the login and API bundle. Consumer UIs are increasingly JS apps and the
  login path is in the bundle, not in the HTML.
- Record `device:vendor`, `device:model`, `device:firmware` before attempting
  anything. A credential without a model is a guess.

## Step 2 — credential policy (the label is the source of truth)

| family | documented default | notes |
|---|---|---|
| TP-Link Archer/Deco | none on new; `admin/admin` on old | first login creates the password; Deco is app-first |
| Netgear / Orbi | `admin` / `password` | serial is for password recovery, not login |
| ASUS / Merlin | `admin` / `admin` or label | 5-attempt AIcloud cap; login lock |
| Linksys | `admin/admin` old; create on new mesh | Smart Wi-Fi cloud account |
| D-Link | `admin/admin`; blank on some APs | many unauth CGI CVEs |
| Tenda | `admin/admin` reported | AC15 RCE history |
| Belkin | `admin/admin` | SSID ends in last 5 serial digits |
| Xiaomi/Redmi | label value; old `admin/admin` or serial | verify the sticker |
| Huawei/ZTE ONT | carrier account; `admin/admin` reported | TR-069 managed |
| MikroTik | `admin` blank old; label password new | RouterOS |
| OpenWrt | `root`, no password | configuration finding |
| DD-WRT | `root/admin` old | set on first access now |
| UniFi | `ubnt/ubnt` when unadopted | controller overwrites after adoption |
| ISP gateway | label / Device Access Code | see the ISP runbook |

Serial-as-password is real on Fios-class gateways and some Xiaomi builds. It is
**not** a universal rule: on Netgear/ASUS/Belkin the serial is a recovery input,
and the label value is a separate secret.

## Step 3 — the three-attempt budget

Three attempts, total, per device, across templates. Appliance UIs lock and a
lock is a visible incident:

- TP-Link: anti-brute-force block; ~30 minutes or a reset to clear.
- ASUS: a few minutes, and only one admin session at a time.
- Netgear: short throttle that grows with repeats.
- Fios: about three wrong passwords; the UI may stay locked until reboot.
- OpenWrt/DD-WRT/RouterOS: usually no lockout — the cap is self-imposed.

If the page says "create a password", there is no default to test. Record that
and move to firmware/CVE, not to guessing.

## Step 4 — firmware, then CVEs

Fingerprint the exact build before mapping a CVE:

- `/status`, `/version`, the UI footer, the login banner, UPnP description.
- `cve_lookup` with the product **and** version; `exploit_search` for the model.
- `exploit_run` with `check=true` first. Router exploits are mostly
  unauthenticated command injection in CGI/SOAP; a check tells you whether the
  target is vulnerable without firing the payload.
- Known high-value families: TP-Link CVE-2023-1389, Netgear CVE-2017-5521 /
  CVE-2016-1555, ASUS CVE-2024-3080 / CVE-2023-39780, Tenda CVE-2018-5767,
  Xiaomi CVE-2019-18370, Huawei CVE-2017-17215, MikroTik CVE-2018-14847.

## Safe access verification (read-only)

After any finding, prove it without changing the device:

- `http_probe` the protected page with no cookie and with a bogus cookie; a 200
  whose body still carries serial/SSID/WAN strings is an access-control finding.
- `upnp_probe` again: the mapping list is the WAN exposure, read-only.
- `snmp_probe` `depth: identity`/`interfaces`: read-only OIDs, never `snmpset`.
- `http_probe` `:7547/` and record the auth challenge; never send CWMP writes.
- A working credential is proven by one authenticated GET of a status page, not
  by changing a setting.

## Hard no's

- **No factory reset.** It wipes the owner's config and cannot be undone remotely.
- **No reboot.** Visible outage; may lose unsaved config and drop the session.
- **No firmware upload or update-endpoint call.** A bad flash bricks the box.
- **No WAN/PPPoE/LAN/DHCP/VLAN/firewall writes.** That is the outage.
- **No AddPortMapping/DeletePortMapping.** Capability is the finding.
- **No WPS button or PIN push.** It changes radio state and is not needed.
- **No new admin accounts, no persistence, no scheduled tasks.**
- One router at a time. The blast radius is a household or a small office.

## Success signals

- `credential:web` + `access:admin` (proven with a read-only authenticated GET)
- `device:model` / `device:serial` / `device:firmware` recorded
- `upnp:exposed`, `tr069:exposed`, `snmp:community` as exposure findings
- a documented lockout is also a result: it ends the run and is reported

## Related library entries

- templates: `consumer-router-fingerprint`, `consumer-router-auth-surface`,
  `consumer-router-default-credential`, `consumer-router-serial-password`,
  `consumer-upnp-igd-surface`, `consumer-router-wifi-wps-exposure`,
  `consumer-router-snmp-identity`, `consumer-router-firmware-family`,
  `consumer-router-tr069-cwmp`
- notes: `kb/consumer-routers/tp-link-mercusys.md`, `netgear-asus.md`,
  `linksys-dlink-tenda-belkin-xiaomi-huawei-zte.md`, `prosumer-mikrotik-openwrt-ubiquiti.md`

## Sources

- [TP-Link login FAQ](https://www.vigi.com/hk/support/faq/87/) · [TP-Link lockout note](https://security.tp-link.com.cn/service/detail_article_3186.html)
- [Netgear R7900 manual](https://www.manualowl.com/m/Netgear/R7900/Manual/447859?page=11) · [ASUS FAQ 1044653](https://www.asus.com/support/faq/1044653/)
- [Linksys login](https://www.linksys.com/se/support-article/?articleNum=138462) · [Belkin RT1800](https://www.belkin.com/support-article/?articleNum=333517)
- [MikroTik default passwords](https://manual.mikrotik.com/docs/getting-started/configuration-management/default-configuration-passwords.md) · [OpenWrt FAQ](https://openwrt.org/docs/guide-quick-start/starterfaq)
- [NVD CVE-2023-1389](https://nvd.nist.gov/vuln/detail/CVE-2023-1389) · [CVE-2018-14847](https://vuldb.com/cve/CVE-2018-14847)
- [Akamai UPNProxy](https://www.akamai.com/site/en/documents/research-paper/upnproxy-blackhat-proxies-via-nat-injections-white-paper.pdf) · [ngCERT CWMP](https://cert.gov.ng/index.php/advisories/security-risks-associated-with-exposed-cpe-wan-management-protocol-cwmptr-069-services)
