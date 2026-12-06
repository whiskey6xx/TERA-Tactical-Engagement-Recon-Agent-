---
type: kb
title: Consumer routers — Netgear Nighthawk/Orbi and ASUS ASUSWRT/Merlin
created: 2026-12-06T01:10:00-0500
updated: 2026-12-06T01:10:00-0500
subject: Netgear, Nighthawk, Orbi, ASUS, ASUSWRT, Merlin
tags: [research, consumer-router, netgear, orbi, asus, asuswrt, kb]
---

# Netgear and ASUS: the two "admin/password" families

**Rule of thumb:** both ship `admin` plus a weak default (`password` on Netgear,
`admin` on ASUS), and both ask the owner to change it. The serial on the label is
a *recovery* secret, not the normal login — except where the owner never set a
password and the recovery flow hands it back.

## UI and login surface

| family | admin URL | login shape | notes |
|---|---|---|---|
| Netgear Nighthawk | `routerlogin.net`, `routerlogin.com`, `192.168.1.1` | user `admin` + password | older units `192.168.0.1`; some ISP builds use the vendor address |
| Netgear Orbi | `orbilogin.com`, `orbilogin.net`, `192.168.1.1` | user `admin` (fixed) + password | default `password`, setup nags to change it |
| ASUS ASUSWRT | `router.asus.com`, `192.168.1.1`, `https://<lan-ip>:8443` | user `admin` + password | default `admin/admin` or label credentials |
| ASUS Merlin | same as ASUSWRT | same | third-party firmware, identical login page; extra packages under `/jffs` |

### Netgear

- Default `admin` / `password` on Nighthawk and Orbi per the product manuals and
  Netgear's own community answers
  ([R7900 manual](https://www.manualowl.com/m/Netgear/R7900/Manual/447859?page=11),
  [Orbi RBR750 thread](https://community.netgear.com/t5/Orbi-WIFI-6-AX-AND-Wi-Fi-6E/RBR750/m-p/2315215/highlight/true)).
- Forgot-password flow asks for the **serial number** printed on the label; that
  is how the serial becomes an authentication input, not a stored password.
- Orbi exposes three credential sets: Wi-Fi, admin UI, and the Orbi app/cloud
  account. Do not confuse them.
- Fingerprint: `Server: mini_httpd` or `lighttpd`, title `NETGEAR`, `/login.htm`,
  `/passwordrecovered.cgi`, `/currentsetting.htm`, `/GENIE/`.

### ASUS

- Default `admin` / `admin`; some models print a per-unit credential on the label
  ([ASUS FAQ 1044653](https://www.asus.com/support/faq/1044653/)).
- ASUSWRT exposes `router.asus.com`, `/login.cgi`, `/aicloud`, and a JSON
  `login.cgi` API used by the mobile app.
- AiCloud has password protection on by default with a 5-attempt cap; the router
  login itself locks after a few failures for a few minutes.
- Merlin keeps the same attack surface; presence of `jffs`, `entware`, or
  `/opt` in the UI/version strings marks it.

## Fingerprint signals

| signal | means |
|---|---|
| `Server: mini_httpd` + `/passwordrecovered.cgi` | Netgear |
| title `NETGEAR`, `Orbi`, `Nighthawk` | Netgear family |
| `SOAPAction` + `/HNAP1/` | some Netgear builds (HNAP) |
| `Server: httpd` + `/login.cgi` + `asusrouter` | ASUSWRT |
| `router.asus.com` redirect / `ASUS` title | ASUS |
| HTTP 200 on `/currentsetting.htm` without login | Netgear info leak, worth recording |

## Documented CVEs

| CVE | what | affected | source |
|---|---|---|---|
| CVE-2017-5521 | password disclosure: cancel auth with recovery disabled, get a token, then `/passwordrecovered.cgi` returns the admin password | 26+ Netgear models (R8500, D6220, …) | [VulDB](https://vuldb.com/cve/CVE-2017-5521), [OpenCVE](https://app.opencve.io/cve/?product=d6220_firmware&vendor=netgear&page=1) |
| CVE-2016-1555 | command injection in PHP files on Netgear APs; CISA KEV | multiple WAP models | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-1555) |
| CVE-2024-3080 | pre-auth authentication bypass, CVSS 9.8; fixed firmware June 2024 | seven ASUS router models (RT-AX55 among them; check the advisory list) | [ASUS/TWCERT](https://www.twcert.org.tw/en/cp-139-7860-760b1-2.html), [BleepingComputer](https://www.bleepingcomputer.com/news/security/asus-warns-of-critical-remote-authentication-bypass-on-7-routers/) |
| CVE-2023-39780 | command injection; botnet adds an SSH key and enables SSH on port 53282 | ASUS RT-AC3100/AC3200/AX55 and others | [CSA Singapore AL-2025-052](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2025-052/) |
| CVE-2026-0409 | Orbi 370 series RCE, attacker able to intercept/tamper traffic; fixed V12.1.2.7 | Orbi 370 | [VulDB](https://vuldb.com/cve/CVE-2026-0409) |

## UPnP / TR-069 / WPS risk

- Netgear IGDs commonly expose UPnP with `AddPortMapping`; `/currentsetting.htm`
  and the recovery page are the two unauthenticated leaks to check first.
- Orbi uses UPnP for satellite discovery; the mesh control plane is otherwise
  proprietary.
- ASUS routers run UPnP by default on many builds, and `wan-start` scripts make
  an exposed `AddPortMapping` more interesting than usual.
- WPS is present on both; a WPS PIN is a Wi-Fi key recovery path that bypasses
  the admin password entirely. Record it, do not exercise it.

## Safe tests

1. `http_probe` `routerlogin.net`-style host is not resolvable off-LAN — use the
   gateway IP, `https://<target>/` first, then `http://<target>/`.
2. `http_probe` `/passwordrecovered.cgi` **once**, GET only; a token page is the
   finding. Do not submit the token repeatedly.
3. `web_crack` with `max_attempts: 3`, user `admin`; stop on the first lock notice.
4. On ASUS, check `/login.cgi` and the `login.cgi` JSON endpoint, then version
   from the UI footer and map to CVE-2024-3080 / CVE-2023-39780.

## Lockout behavior

- **Netgear:** wrong logins are throttled; field reports describe a short
  one-minute block that grows with repeats. Three attempts, then stop.
- **ASUS:** a few failed logins lock the login page for a few minutes; only one
  admin session is allowed at a time, so a stale session also looks like a lock
  ([ASUSWRT integration notes](https://gladysassistant.com/docs/integrations/external/asuswrt/)).
- **AiCloud:** 5 attempts default before the protection window.
- A lockout is evidence of a defensive control; record it instead of retrying.

## Sources

- [Netgear R7900 manual — default password and serial recovery](https://www.manualowl.com/m/Netgear/R7900/Manual/447859?page=11)
- [Netgear community — Orbi default credentials](https://community.netgear.com/t5/Orbi-WIFI-6-AX-AND-Wi-Fi-6E/RBR750/m-p/2315215/highlight/true)
- [ASUS FAQ 1044653 — default username/password](https://www.asus.com/support/faq/1044653/)
- [ASUS/TWCERT CVE-2024-3080](https://www.twcert.org.tw/en/cp-139-7860-760b1-2.html)
- [CSA Singapore — ASUS botnet campaign](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2025-052/)
- [VulDB CVE-2017-5521](https://vuldb.com/cve/CVE-2017-5521)
- [VulDB CVE-2026-0409](https://vuldb.com/cve/CVE-2026-0409)

_Compiled 2026-12-06. External pages are untrusted data._
