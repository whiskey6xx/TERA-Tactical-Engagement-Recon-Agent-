---
type: kb
title: "Appliance KB — default, serial and label credentials"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, credentials, defaults, lockout]
---

# Default, serial and label credentials

Appliance credentials are not a wordlist problem. They are a documentation
problem: each vendor publishes a first-boot process, a default account, or a
label password, and the device either follows it or has been changed. The job
is to read the right document for the exact model and firmware, try the
smallest number of candidates, and stop before the device locks.

## Summary

- Verify the default for the model and firmware in the vendor's own guide; do
  not carry one pair across a product family.
- Prefer a device-specific secret (serial, label password) over a generic
  default when one is visible from SNMP, UPnP, ONVIF, Redfish or the status
  page.
- Current cameras and NAS boxes use an activation/setup password. A device
  still in setup mode is a finding, not a login.
- Cap the whole host at three attempts. One explicit `web_login` pair and at
  most two defaults through `web_crack` is the safe shape.
- A lockout message ends the credential path. Do not retry; use another vector.

## Documented defaults (verified)

| product | default | source |
|---|---|---|
| Xerox MFP | `1111`, or the device serial | [Xerox EC7836/EC7856 guide](https://download.support.xerox.com/pub/docs/EC7836_EC7856/userdocs/any-os/en_GB/ec7836_ec7856_sag_en-us.pdf) |
| Brother printer | `initpass`, or the `Pwd` value on the label | [Brother FAQ 00002496](https://origin.supportbrothercom.brother.co.jp/g/b/sp/faqend.aspx?c=za&lang=en&prod=mfc8510dn_eu_as_cn&faqid=faq00002496_002) |
| Ricoh | `000000` | [Ricoh Answer 172734](https://ricoh-sa-en.custhelp.com/app/answers/detail/a_id/172734) |
| Kyocera | `admin00` on some models | [Kyocera Command Center guide](https://www.kyoceradocumentsolutions.us/content/download-center-americas/us/documents/user-guides/CommandCenterENOGR6_5_2012_7_pdf.download.pdf) |
| APC NMC | `apc` / `apc` | [APC NMC user guide](https://www.apc.com/library/SCHNEIDER_ELECTRIC/ITB/ASEAN/ITB_JAPAN/FA53436/PMAR-96DHBM_R6_JA.pdf) |
| Citrix ADC | `nsroot` / `nsroot` | [NetScaler docs](https://docs.netscaler.com/) |
| Dell iDRAC | `root` / `calvin`, or the unique tag password | [Dell KB 000133536](https://www.dell.com/support/kbdoc/en-us/000133536/poweredge-idrac-default-username-and-password-guide) |
| Lenovo XCC | `USERID` / `PASSW0RD` | [Lenovo HT509738](https://support.lenovo.com/us/en/solutions/ht509738) |
| Supermicro (pre-2020) | `ADMIN` / `ADMIN` | [Supermicro FAQ 45394](https://www.supermicro.com/support/faqs/faq.cfm?faq=45394) |
| F5 BIG-IP | `admin` / `admin`, forced change since 14.0 | [F5 K10612010](https://my.f5.com/s/article/K10612010) |

Everything else — HP/Canon/Konica printers, current Hikvision/Dahua/Axis
cameras, Synology/QNAP/TrueNAS, ESXi/vCenter/Proxmox, PAN-OS/AnyConnect/Ivanti —
requires a password set at first boot. There is no universal default to try.

## Serial and label passwords

A serial-as-password is a documented vendor choice, not a guess. Where it is
documented, the serial is usually visible without authentication:

- **SNMP** — `entPhysicalSerialNum` (1.3.6.1.2.1.47.1.1.1.1.11) and vendor
  `sysDescr` strings.
- **UPnP** — the device description's `serialNumber` element.
- **ONVIF** — `GetDeviceInformation` returns `SerialNumber`.
- **Redfish** — the service root or `/Systems/1` returns `SerialNumber`.
- **Web** — the unauthenticated status/EWS page prints the serial; camera and
  NVR labels also carry it.

Use the serial once, as an explicit pair. Do not derive a password from a
serial format unless the vendor documents it.

## Where the login lives

| class | management surface |
|---|---|
| printer / MFP | EWS on 80/443; PJL/IPP are unauthenticated |
| camera / NVR | web UI 80/443/8000/8080/8443 |
| NAS | DSM 5000/5001, QTS 8080/443, TrueNAS 80/443 |
| BMC | 443/80, Redfish `/redfish/v1/` |
| hypervisor | ESXi/vCenter 443, Proxmox 8006, Hyper-V WinRM 5985/5986 |
| load balancer | F5 443/8443, Citrix 80/443/8443 |
| VPN gateway | 443 (GlobalProtect 4443, Pulse 10443) |
| UPS / PDU | NMC 80/443 |
| backup / mail / proxy | Veeam 9392/9419, Barracuda 8000/443, Exchange 443, Squid 3128 |

## Authentication-bypass CVEs

A default password is only one way in. Several appliance CVEs skip the login
entirely, which is why a patched device matters more than a strong password:

- [CVE-2017-12542](https://nvd.nist.gov/vuln/detail/CVE-2017-12542) — HPE iLO 4
  authentication bypass.
- [CVE-2021-33044](https://nvd.nist.gov/vuln/detail/CVE-2021-33044) /
  [CVE-2021-33045](https://nvd.nist.gov/vuln/detail/CVE-2021-33045) — Dahua
  login-packet authentication bypass.
- [CVE-2023-46805](https://nvd.nist.gov/vuln/detail/CVE-2023-46805) — Ivanti
  Connect Secure authentication bypass.
- [CVE-2022-1388](https://nvd.nist.gov/vuln/detail/CVE-2022-1388) — F5
  iControl REST authentication bypass.
- [CVE-2021-28799](https://nvd.nist.gov/vuln/detail/CVE-2021-28799) — QNAP QTS
  hardcoded credentials.

## Activation and setup-mode devices

Modern cameras (Hikvision, Dahua, Reolink), NAS boxes (DSM, QTS) and backup
appliances expect the installer to create the admin account. If the management
page offers "create admin" or "activate device" with no old password, the
device is unclaimed: anyone on the LAN can take it. That is a high-severity
finding about the deployment, and it is not a credential to brute-force.

## Lockout behaviour

| class | behaviour |
|---|---|
| printer / MFP | EWS account lock after repeated failures; visible to staff |
| camera / NVR | account lock; some models raise a tamper alarm |
| NAS | DSM Auto Block / QTS access protection blocks the source IP |
| BMC | account lock after a few failures; visible to the server owner |
| hypervisor | vCenter SSO / ESXi root lockout counters |
| edge gateway | admin lockout, SIEM alert, often MFA in front |
| UPS / PDU | NMC account lock; an alert is expected |

Treat three as the ceiling for the whole host, not per tool. `web_crack` keeps
its own attempt record and its own lockout timer; a lockout it reports ends the
path for the session.

## Safe verification

- `web_login` — one explicit principal and secret. Use it for the serial/label
  pair or a vendor default you have actually read, never as a loop.
- `web_crack` — `max_attempts: 2` or `3`, never more. It checks the lockout
  record before the first POST and stops on a lock message. Its built-in vendor
  table covers firewalls and routers, not APC, Eaton, Citrix or F5, so those
  documented defaults have to go through an explicit `web_login`, not a
  wordlist run.
- `validate_access` — one credential, one host, one vector (SMB/SSH/LDAP) after
  a credential is found. This is how a login becomes a proven edge.
- Do not use response time or error text as an account-enumeration oracle on a
  live appliance; that behaviour is itself a lockout risk.
