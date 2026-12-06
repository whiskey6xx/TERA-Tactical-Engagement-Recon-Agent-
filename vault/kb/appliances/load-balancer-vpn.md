---
type: kb
title: "Appliance KB — load balancers and VPN concentrators"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, load-balancer, f5, citrix, vpn, globalprotect, ivanti]
---

# Load balancers and VPN concentrators

Load balancers and VPN gateways are the control points in front of everything
else. They terminate TLS, hold certificates and session tables, and their
management interfaces are usually reachable from the internet. They are also
the class where a failed login is most likely to be noticed: these appliances
log to a SIEM and often alert on authentication failures.

## Summary

- F5 BIG-IP management: 443/8443 (TM UI), 22 SSH. Citrix ADC: 80/443/8443
  (GUI), 22 SSH.
- VPN: GlobalProtect 443/4443, Cisco AnyConnect 443, Ivanti/Pulse 443/10443,
  Citrix Gateway 443.
- Fingerprint from unauthenticated version endpoints and product-specific
  portal paths; a 401 is evidence, not a failure.
- Verified defaults exist (F5 `admin/admin` with forced change since 14.0,
  Citrix `nsroot/nsroot`), but a production gateway should have changed them.
- No config push, no pool change, no certificate replacement, no exploit run.

## Ports and management interfaces

| port | product | what it gives |
|---|---|---|
| 443/8443 | F5 BIG-IP | TM UI, iControl REST |
| 443/8443 | Citrix ADC | GUI, NITRO API |
| 22 | both | SSH / tmsh / FreeBSD shell |
| 443/4443 | GlobalProtect | portal and gateway |
| 443 | AnyConnect (ASA/FTD) | webvpn portal |
| 443/10443 | Ivanti/Pulse | Connect Secure portal |
| 443 | Citrix Gateway | VPN portal |

## Version fingerprinting

1. **F5** — `GET /tmui/` returns the configuration utility login page;
   `GET /mgmt/tm/sys/version` returns `401` unauthenticated and a JSON version
   document once authenticated. The `Server` header and the TLS certificate
   subject also name the product.
2. **Citrix ADC** — `GET /nitro/v1/config/nsversion` and
   `/nitro/v1/stat/ns` return `401` or a JSON error that identifies NITRO.
   `/vpn/index.html` is the Gateway portal.
3. **GlobalProtect** — `/global-protect/login.esp` is the portal login; the
   page title and the `PAN-OS` marker identify it.
4. **AnyConnect** — `/+CSCOE+/logon.html` is the webvpn login page.
5. **Ivanti/Pulse** — `/dana-na/auth/url_default/welcome.cgi` is the classic
   Connect Secure sign-in path.

## Default credential policy

| product | default | source |
|---|---|---|
| F5 BIG-IP | `admin` / `admin` historically; from 14.0 the default is marked expired and must be changed at first login | [F5 K10612010](https://my.f5.com/s/article/K10612010), [F5 K000158926](https://my.f5.com/s/article/K000158926) |
| Citrix ADC / NetScaler | `nsroot` / `nsroot` on a fresh install | [NetScaler docs](https://docs.netscaler.com/) |

PAN-OS, AnyConnect and Ivanti appliances set the admin password during initial
configuration; there is no universal current default. A gateway still on the
vendor default is a critical finding, not a convenience — record it and stop.

## Well-documented CVEs

| CVE | product | why it matters |
|---|---|---|
| [CVE-2020-5902](https://nvd.nist.gov/vuln/detail/CVE-2020-5902) | F5 BIG-IP TM UI | unauthenticated remote code execution; one of the most exploited edge CVEs. |
| [CVE-2021-22986](https://nvd.nist.gov/vuln/detail/CVE-2021-22986) | F5 iControl REST | unauthenticated command execution. |
| [CVE-2022-1388](https://nvd.nist.gov/vuln/detail/CVE-2022-1388) | F5 iControl REST | authentication bypass via undisclosed requests. |
| [CVE-2023-46747](https://nvd.nist.gov/vuln/detail/CVE-2023-46747) | F5 TM UI | authentication bypass using an alternate path; [F5 K000137353](https://my.f5.com/manage/s/article/K000137353). |
| [CVE-2019-19781](https://nvd.nist.gov/vuln/detail/CVE-2019-19781) | Citrix ADC/Gateway | path traversal to unauthenticated code execution. |
| [CVE-2023-3519](https://nvd.nist.gov/vuln/detail/CVE-2023-3519) | Citrix ADC/Gateway | unauthenticated code injection. |
| [CVE-2023-4966](https://nvd.nist.gov/vuln/detail/CVE-2023-4966) | Citrix ADC/Gateway | "Citrix Bleed" session-token disclosure, used to bypass MFA. |
| [CVE-2024-3400](https://nvd.nist.gov/vuln/detail/CVE-2024-3400) | PAN-OS GlobalProtect | unauthenticated command injection, CVSS 10.0. |
| [CVE-2023-46805](https://nvd.nist.gov/vuln/detail/CVE-2023-46805) | Ivanti Connect Secure | authentication bypass. |
| [CVE-2024-21887](https://nvd.nist.gov/vuln/detail/CVE-2024-21887) | Ivanti Connect Secure | command injection chained with the bypass; [Ivanti KB](https://hub.ivanti.com/s/article/KB-CVE-2023-46805-Authentication-Bypass-CVE-2024-21887-Command-Injection-for-Ivanti-Connect-Secure-and-Ivanti-Policy-Secure-Gateways). |
| [CVE-2019-11510](https://nvd.nist.gov/vuln/detail/CVE-2019-11510) | Pulse Secure | unauthenticated arbitrary file read, including credentials. |
| [CVE-2021-22893](https://nvd.nist.gov/vuln/detail/CVE-2021-22893) | Pulse Secure | authentication bypass used in the 2021 campaign. |

## Safe checks

- GET the version/portal endpoints; a `401`/`403` is the expected answer and
  proves the product. Do not use a CVE exploit against a production gateway.
- Do not change a pool, member, iRule, certificate or SSL profile.
- Do not run a credential spray: these appliances lock accounts, alert, and are
  often protected by MFA. One explicit pair is the ceiling.
- If a CVE is a candidate, confirm with a non-destructive nuclei template and
  record the version evidence (`Server` header, TLS subject, version JSON).

## Lockout

Management UIs lock the admin account after a handful of failures and log the
source. On an internet-facing gateway, a lockout is an incident for the owner.
Stop at the first lock message, and prefer a version/CVE path over more
password attempts.
