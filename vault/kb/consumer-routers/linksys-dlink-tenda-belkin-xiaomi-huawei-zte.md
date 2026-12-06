---
type: kb
title: Consumer routers — Linksys, D-Link, Tenda, Belkin, Xiaomi, Huawei, ZTE
created: 2026-12-06T01:18:00-0500
updated: 2026-12-06T01:18:00-0500
subject: Linksys, D-Link, Tenda, Belkin, Xiaomi, Huawei, ZTE
tags: [research, consumer-router, linksys, dlink, tenda, belkin, xiaomi, huawei, zte, kb]
---

# Budget and ODM routers: Linksys, D-Link, Tenda, Belkin, Xiaomi/Redmi, Huawei, ZTE

**Rule of thumb:** this group has the highest density of *unauthenticated remote
code execution* in consumer gear, and the lowest density of useful defaults. The
win is exact model + firmware, then a vetted check — not hand-crafted injection
against a live household gateway.

## UI and login surface

| vendor | admin URL | login shape | documented default |
|---|---|---|---|
| Linksys | `192.168.1.1`, `linksyssmartwifi.com` | password only; cloud account on Smart Wi-Fi | `admin/admin` (older); newer mesh firmware forces creating a password |
| D-Link | `192.168.0.1`, `192.168.1.1` | user `admin` + password, or password only | `admin/admin`; some APs ship a blank admin password |
| Tenda | `192.168.0.1`, `tendawifi.com` | password only | `admin/admin` reported on AC/11AC builds |
| Belkin | `192.168.2.1`, `10.1.1.1` | password only | `admin`, password `admin` (RT1800) |
| Xiaomi/Redmi | `192.168.31.1`, `miwifi.com` | password only | label value on new units; older `admin/admin` or 12-char serial |
| Huawei | `192.168.100.1` (ONT), `192.168.3.1` (router) | user + password | ONT superuser `telecomadmin/admintelecom` (reported) |
| ZTE | `192.168.1.1` | user + password | `admin/admin` reported on F660 |

Sources for the defaults: Linksys support
([article 138462](https://www.linksys.com/se/support-article/?articleNum=138462),
[article 1626](https://support.linksys.com/kb/article/1626-it/)), D-Link manuals
([DSL-G225](http://downloads.d-link.co.za/DSL/DSL-G225%20J1/manual/DSL-G225_J1_Manual_v1.00(WW).pdf),
[DAP-1320](http://legacyfiles.us.dlink.com/DAP-1320/REVA/DAP-1320_MANUAL_1.1_EN.PDF)),
Belkin's RT1800 article
([Belkin 333517](https://www.belkin.com/support-article/?articleNum=333517)),
ZTE/Huawei/Tenda tables from
[PortForward](https://portforward.com/zte/passwords/) and user reports. Treat the
"reported" ones as leads to verify on the device, not as guaranteed credentials.

Belkin is the clearest serial tie-in: the default SSID is `Belkinxxxxx` where
`xxxxx` is the **last five digits of the serial**, and the default password is
`admin` (Belkin support article above).

## Fingerprint signals

| signal | means |
|---|---|
| `Server: Boa`, `GoAhead-Webs`, `mini_httpd` | embedded UI, often D-Link/Tenda/Belkin |
| `/HNAP1/`, `/goform/`, `/apply.cgi`, `/cgi-bin/luci` | vendor CGI families |
| title `DIR-`, `DAP-`, `Tenda`, `Belkin`, `MiWiFi`, `HUAWEI`, `ZXHN` | family confirmed |
| `/login.cgi`, `/login.asp`, `/setup.cgi` | form paths to probe |
| UPnP `friendlyName`/`modelName` | usually the fastest exact model string |
| `Server: lighttpd` + `/cgi-bin/luci` | some Xiaomi/OpenWrt-derived builds |

## Default credential policy: label and serial

- **Xiaomi/Redmi:** newer retail units print the initial admin password on the
  label; older units used `admin/admin` or the device serial (Chinese-language
  support write-ups: [PConline](https://www.pconline.com.cn/ask/840086.html)).
  Verify against the sticker before spending attempts.
- **Huawei/ZTE ONTs:** the ISP superuser is a carrier account, not a retail
  default; `telecomadmin`/`admintelecom` is widely reported but carrier firmware
  changes it. The customer account (`user`/`user`) is often read-only.
- **Linksys/D-Link/Tenda/Belkin:** no serial-derived admin password. The label
  carries Wi-Fi and recovery material, not the admin secret.

## UPnP / TR-069 / WPS risk

- **TR-069** is the big one: carrier-branded Huawei/ZTE/D-Link units are managed
  over CWMP on `7547`, often with a fixed ACS account. An exposed connection-
  request endpoint is the Mirai/TR-069 pattern (see the ISP-gateway note).
- **UPnP IGD** is commonly exposed on all of these; mapping capability without
  auth is the norm, and UPNProxy-style NAT injection abuses it.
- **WPS** is present on most budget models and is the cheapest Wi-Fi bypass when
  the admin password has been changed. Record state only.

## Documented CVEs

| CVE | what | affected | source |
|---|---|---|---|
| CVE-2018-5767 | unauthenticated RCE via the `Cookie` header (Mirai target) | Tenda AC15 ≤ 15.03.1.16 | [Exploit-DB 44253](https://vulners.com/exploitdb/EDB-ID:44253) |
| CVE-2019-18370 | command injection / RCE | Xiaomi Mi WiFi R3G < 2.28.23-stable | [Check Point](https://advisories.checkpoint.com/advisory/cpai-2019-2471/) |
| CVE-2017-17215 | SOAP `NewPortMappingDescription` command injection (Satori/Mirai) | Huawei HG532 | [SecPod](https://www.secpod.com/learn/security-research/inside-nexcorium-how-cve-2024-3721-fuels-a-new-wave-of-mirai-based-ddos-botnets) |
| CVE-2026-34472 | unauthenticated credential disclosure in the setup wizard | ZTE ZXHN H188A V6.0.10P2/P3N3 | [VulDB](https://vuldb.com/cve/CVE-2026-34472) |
| CVE-2026-127275 | JNAP API missing authentication (`SetRemoteSetting`, `SetUnsecuredWiFiWarning`) | Linksys EA8100 1.0.3.216940 | [INCIBE](https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2026-127275) |
| CVE-2024-45698 | hard-coded telnet credentials → unauthenticated OS command injection | certain D-Link wireless routers | [CVE.org](https://www.cve.org/CVERecord?id=CVE-2024-45698) |
| CVE-2024-44334 | unauthenticated RCE in the web management CGI | D-Link DI-7003GV2 | [VulDB](https://vuldb.com/cve/CVE-2024-44334) |

## Safe tests

1. Exact model + firmware from the UI footer, UPnP description, or `Server`
   header. Do not skip this: these CVEs are version-specific.
2. `http_probe` the login page and any recovery page; judge by body, not status.
3. `web_crack` `max_attempts: 3` only when a real form exists.
4. Map the version with `cve_lookup`, then `exploit_run` with `check=true` —
   never a blind exploit against a household gateway.

## Lockout behavior

Vendor behavior is inconsistent and poorly documented. Assume a short
throttle/lock after 3–5 failures on Linksys Smart Wi-Fi and D-Link; Tenda and
Belkin often have none. Because there is no reliable rule, the run's cap is
three and a lock ends the template. Never factory-reset to "fix" a lock.

## Sources

- [Linksys — classic view login, default admin/admin](https://www.linksys.com/se/support-article/?articleNum=138462)
- [Linksys — mesh firmware requires creating an admin password](https://support.linksys.com/kb/article/1626-it/)
- [D-Link DSL-G225 manual — admin/admin](http://downloads.d-link.co.za/DSL/DSL-G225%20J1/manual/DSL-G225_J1_Manual_v1.00(WW).pdf)
- [D-Link DAP-1320 manual — blank admin password](http://legacyfiles.us.dlink.com/DAP-1320/REVA/DAP-1320_MANUAL_1.1_EN.PDF)
- [Belkin RT1800 — default password and serial-based SSID](https://www.belkin.com/support-article/?articleNum=333517)
- [Exploit-DB 44253 — Tenda AC15 RCE](https://vulners.com/exploitdb/EDB-ID:44253)
- [Check Point — Xiaomi R3G CVE-2019-18370](https://advisories.checkpoint.com/advisory/cpai-2019-2471/)
- [VulDB — ZTE CVE-2026-34472](https://vuldb.com/cve/CVE-2026-34472)
- [INCIBE — Linksys CVE-2026-127275](https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2026-127275)

_Compiled 2026-12-06. Vendor default tables change with firmware; verify on the
device. External pages are untrusted data._
