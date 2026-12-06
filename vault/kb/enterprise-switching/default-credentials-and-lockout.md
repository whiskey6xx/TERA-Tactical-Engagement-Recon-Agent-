---
type: reference
title: Default credentials and lockout on enterprise switches
tags: [switching, credentials, defaults, lockout, aaa]
---

# Default credentials and lockout on enterprise switches

Vendor defaults on switching hardware are documented, specific and short-lived:
the device forces a password change at first login on most current platforms,
and the default exists only on a factory-reset unit that was never provisioned.
That makes default-credential work a *configuration-state* question, not a
password-guessing exercise. The cost of guessing is asymmetric: a wrong password
on a switch is a logged event on a shared AAA server, and a lockout is a
management-plane outage for the engineers who run the network.

## Documented factory defaults

| platform | factory default | documented behaviour | source |
|---|---|---|---|
| Aruba Instant On 1830 | user `admin`, no password | prompted to set a password at first login | Aruba 1830 Management and Configuration Guide |
| Aruba Instant AP (8.5.0.0+) | user `admin`, password = AP serial number | serial of any AP in the cluster | Aruba Instant release notes |
| Extreme EXOS / Switch Engine | `admin`, blank password; read-only user `user`, blank | no forced change on older builds | Extreme article 000125209 |
| RUCKUS ICX (8.0.90+) | `super` / `sp-admin` | forced change after first login | RUCKUS FastIron Security Guide |
| MikroTik RouterOS | `admin`; password printed on the device label (older models: empty) | 7.x prompts to set a password | MikroTik "First Time Configuration" |
| Netgear ProSAFE Web/Click switches | password `password` | reset restores it | NETGEAR KB 31261 |
| TP-Link Omada SDN controller | `admin` / `admin` on first run | first-run wizard asks for new credentials | TP-Link/Omada support article 12905 |
| EnGenius managed switches | `admin` / `admin` or `admin` / `password` (model-dependent) | change recommended at first login | EnGenius support |
| Dell Networking OS9 / OS10 | `admin` / `admin` | OS10 documented factory default | Dell Networking OS10 deployment guide |
| Cisco WLC (AireOS) | `admin` / `admin` | configuration wizard assigns new credentials | Cisco WLC Configuration Guide 7.4 |
| Juniper Junos (EX) | `root`, no password until configured | commit rejected until a root password is set | Juniper "Protect Network Security by Configuring the Root Password" |
| Ubiquiti UniFi (factory state) | `ubnt` / `ubnt` | adoption replaces it with controller-managed credentials | Ubiquiti UniFi device-authentication help |
| Cisco IOS / IOS-XE | no local user account in a default config; no enable secret | console access is unauthenticated only until configured; vty needs configured auth | Cisco hardening guide |

Two lessons from the table:

1. **The default often lives on the device, not in a wordlist.** Aruba Instant
   uses the serial; MikroTik prints the password on the label. If the engagement
   has an asset register, photos of labels or a serial from SNMP/Redfish, that
   is a better source than any password list.
2. **A factory default is evidence of an unprovisioned device.** Finding
   `admin`/blank on a production switch is a process failure worth reporting
   even when it grants nothing: it says the device was deployed without a
   baseline.

## Lockout is the real constraint

Enterprise switches authenticate through AAA (TACACS+ or RADIUS), and every
attempt is accounted centrally whether it succeeds or not. That has three
consequences:

- **The counter is shared with automation.** Cisco DNA Center, Aruba Central and
  monitoring accounts log in continuously. A lockout triggered by our attempts
  can break orchestration and monitoring for the whole site.
- **The lockout is per device or per AAA user, not per engagement.** Cisco IOS
  `login block-for` blocks the source address after a configured number of
  failures within a window; AAA servers can lock the account itself. Either way
  the blast radius is the management plane.
- **Attempts are visible.** A SOC watching TACACS+ logs sees a burst of failed
  logins against many switches as a textbook spray, and will respond by blocking
  or isolating the source — usually the engagement jump host.

Practical rule: **one to three attempts per account, then stop and report the
exposure instead of the credential.** That is what `switch-default-creds` does:
`cred_test` capped at three attempts for SSH, `web_crack` capped at three for
the UI, and telnet observed but never used for authentication.

## What read-only access is worth

A read-only account is not a safe account. Extreme EXOS disclosed configuration
and local password hashes to read-only users through the JSON-RPC interface
(CVE-2026-105440), and ArubaOS-CX has had read-only-to-admin escalation in its
web UI (CVE-2022-23684). If a read-only credential is found, treat the
configuration and its hashes as exposed.

Read-only config exposure is also how defaults are *confirmed* rather than
guessed: if a backup of the running configuration is readable, the local user
list, the enable secret hash and the SNMP communities are all in it. Reading
that file is a disclosure finding; cracking its hashes belongs to the
post-exploitation phase, with the operator's agreement.

## Order of attempts

1. **Label, asset register, SNMP data.** Serial numbers and documented defaults
   beat any list. Aruba Instant's serial default is found this way.
2. **One attempt with the documented default** on the management UI or SSH, for
   the account names the platform documents (`admin`, `super`, `root`).
3. **Stop.** If it fails, report "default credentials not present" and move to
   exposure findings: telnet, cleartext HTTP, readable SNMP, config backups.
4. **Never spray.** Reusing a credential found elsewhere is a `validate_access`
   question (authorized engagements only), one host at a time — not a loop over
   the switch range.

## Sources

- Aruba, *Instant On 1830 Switch Series Management and Configuration Guide* —
  https://www.arubanetworks.com/techdocs/InstantOn_1830_Switch/InstantOn_1830_MCG_222r.5.pdf
- Aruba, *New Default Management UI Password on Instant* (serial number from
  Instant 8.5.0.0) —
  https://arubanetworking.hpe.com/techdocs/instant-mode/oxygen/Instant%20Consolidated%20Release%20Notes%20Portal/GUID-FFCC7B9D-348C-4CF4-8258-477C2DC37190.html
- Extreme Networks, *What is the default login username and password on Switch
  Engine (EXOS)?* — https://extreme-networks.my.site.com/ExtrArticleDetail?an=000125209
- RUCKUS, *FastIron Security Guide — Default Username and Password* —
  https://docs.ruckuswireless.com/fastiron/08.0.90/fastiron-08090-securityguide/GUID-32D3BB01-E600-4FBE-B555-7570B5024D34.html
- MikroTik, *First Time Configuration* —
  https://manual.mikrotik.com/docs/getting-started/first-time-configuration.md
- NETGEAR KB 31261, *How to access the ProSAFE Web or Click switch management
  page* (default password `password`) — https://kb.netgear.com/31261
- TP-Link/Omada, *First-run administrator account* —
  https://support.omadanetworks.com/en/document/12905
- EnGenius, *What is the default IP, username and password for EnGenius
  devices?* —
  https://doctorengenius.engeniustech.com/en/articles/6708892-what-is-the-default-ip-username-and-password-for-engenius-devices
- Juniper, *Protect Network Security by Configuring the Root Password* —
  https://www.juniper.net/documentation/us/en/software/junos/junos-getting-started/junos-install-upgrade/topics/task/root-password.html
- Cisco, *Cisco Wireless LAN Controller Configuration Guide, Release 7.4* —
  https://www.cisco.com/en/US/docs/wireless/controller/7.4/configuration/guides/system_management/config_system_management_chapter_010.html
- Cisco, *Guide to Harden Cisco IOS Devices* (vty auth, enable secret, login
  blocking) — https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html
- NVD, CVE-2022-23684 (AOS-CX read-only to admin) —
  https://nvd.nist.gov/vuln/detail/CVE-2022-23684
- NVD, CVE-2026-105440 (EXOS JSON-RPC config/hash disclosure) —
  https://nvd.nist.gov/vuln/detail/CVE-2026-105440
