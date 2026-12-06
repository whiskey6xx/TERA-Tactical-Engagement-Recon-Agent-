---
type: kb
title: "Vendor management interfaces — enterprise firewalls and VPN gateways"
tags: [kb, enterprise-firewalls]
created: 2026-12-06T00:42:34
---

# Vendor management interfaces — enterprise firewalls and VPN gateways

Scope: SonicWall SonicOS, Fortinet FortiGate/FortiOS, Palo Alto PAN-OS/GlobalProtect,
Cisco ASA and Firepower FTD/AnyConnect, Check Point Gaia/Quantum, Juniper SRX/Junos,
Sophos XG/XGS, pfSense, OPNsense, WatchGuard Firebox, Zyxel ZyWALL/USG and DrayTek Vigor.

This note is a map of the management plane, not a command list. The point is to
recognise the console in front of you, know which interface is the management
plane and which is the data-plane/VPN portal, and avoid treating a documented
factory default as a live credential. Ports and paths below are defaults or
common deployments; confirm them on the device and in the vendor guide for the
exact release.

## The management plane, by product

| Product | Web console | CLI / API | VPN portal | Useful unauth signals |
|---|---|---|---|---|
| SonicWall SonicOS | HTTPS 443 (often 4433 for SSL-VPN, 8443 alt.) | SSH 22 | NetExtender/Mobile Connect, commonly 4433/tcp | `SonicWall`/`SonicOS` in title or certificate; `/sonicui/7/login/` on SonicOS 7 |
| FortiGate FortiOS | HTTPS 443, sometimes 8443 | SSH 22 | SSL-VPN web mode 443 or 10443 | `FortiGate` login page; `/remote/login`; Fortinet certificate |
| Palo Alto PAN-OS | HTTPS 443/8443 management | SSH 22 | GlobalProtect portal/gateway, usually 443 | `/global-protect/login.esp`; Palo Alto Networks certificate |
| Cisco ASA | ASDM over HTTPS 443 | SSH 22 | AnyConnect/WebVPN 443 | `/admin/public/index.html`; `/+CSCOE+/logon.html`; Cisco certificate |
| Cisco FTD | FDM/FMC management over HTTPS 443 | SSH 22 | AnyConnect 443 | FDM login page; `Cisco` certificate |
| Check Point Gaia | Gaia Portal HTTPS 443 | SSH 22, Gaia Clish | Mobile Access / Remote Access VPN, `/sslvpn` on 443 | Check Point certificate; Gaia Portal login |
| Juniper SRX | J-Web HTTPS 443 | SSH 22, NETCONF 830 | IPsec / dynamic VPN, not a web portal by default | J-Web path; Juniper certificate |
| Sophos XG/XGS | Admin console HTTPS 4444 by default; user portal 4443; VPN portal 443 (SFOS 20+) | SSH 22 | VPN portal 443 | Sophos login page; certificate |
| pfSense | webConfigurator 443 (80 redirects) | SSH 22 | IPsec/OpenVPN/WireGuard, not a web portal by default | pfSense title; Netgate certificate |
| OPNsense | webConfigurator 443 (80 redirects) | SSH 22 | IPsec/OpenVPN/WireGuard | OPNsense title; certificate |
| WatchGuard Firebox | Fireware Web UI 443 | SSH 22 | Mobile VPN (SSL/IPsec/IKEv2) | `Fireware` login page; WatchGuard certificate |
| Zyxel ZyWALL/USG | HTTPS 443 | SSH 22 | SSL-VPN portal | Zyxel login page; model in title |
| DrayTek Vigor | HTTPS 443, HTTP 80 | SSH 22 | SSL-VPN / IPsec | Vigor login page; model in title |

A management console on 443 and a VPN portal on 443 can be the same listener or
different virtual interfaces. Do not assume that reaching `https://host/` means
you are on the management plane. Read the certificate subject/SAN, the page
title, and the redirect chain first.

## Default credential policy

A vendor default is a **documented factory state**, not a vulnerability by
itself. It matters only when the device is still in that state or the password
was derived from a label value. The safe sequence is:

1. Establish the vendor and model from independent signals (certificate, title,
   SNMP, SSH banner, portal path).
2. Check whether the device looks factory-default (setup wizard, default
   hostname, default certificate, unconfigured interfaces). This is evidence,
   not proof.
3. Try at most three candidates with `web_crack` (`max_attempts: 3`), which
   orders known credentials, label/serial-like tokens, vendor defaults, then
   appliance defaults. Stop on the first lockout.
4. If the three fail, stop. Do not escalate to a wordlist or a spray. The
   answer is the recovery path, a configuration finding, or a different vector.

Documented defaults found in vendor material during this pass:

| Product | Documented default | Caveat |
|---|---|---|
| SonicWall SonicOS | `admin` / `password` | Factory-reset state; the reset guide uses it after booting factory defaults |
| FortiGate FortiOS | `admin`, no password | Factory-reset state; FortiOS prompts for a new password at first login |
| Palo Alto PAN-OS | `admin` / `admin` (standard); `admin` / `paloalto` in FIPS/CC | First login forces a change on current releases |
| Cisco ASA | no default username; enable password blank by default; ASDM has allowed a blank username with the enable password | Deployment-state dependent; not a universal `user:pass` pair |
| Check Point Gaia | `admin` / `admin` at the first-time wizard | The wizard requires a change; production gateways should not still have it |
| Juniper SRX | root has no password on a factory-default device (console/first boot) | Console state; do not assume SSH root is passwordless |
| Sophos Firewall | `admin` / `admin` | Documentation says change immediately; admin console default 4444 |
| pfSense | `admin` / `pfsense` | Netgate warns not to keep it, even in a lab |
| OPNsense | `root` / `opnsense` | Installer/appliance image; console and web UI |
| WatchGuard Firebox | `admin` / `readwrite` | Classic activation; the wizard sets a new passphrase |
| Zyxel ZyWALL/USG | `admin` / `1234` | Older USG/VPN guides; confirm model/firmware |
| DrayTek Vigor | `admin` / `admin` on current models; older models `admin` with blank password | Model-dependent; DrayTek's own KB lists both |

Do not turn this table into a universal credential list. A changed password is
the normal case. A default that is documented for an old firmware may be wrong
on the current one.

## Where the label and serial live

The serial is useful for asset identity, warranty/licence checks, and — on some
consumer/ISP gear — a label-derived password. It is **not** a general firewall
password. Read it, record it, and only test it as a password where the vendor
documents that behaviour.

| Product | Label / serial location | In-product location |
|---|---|---|
| SonicWall | Bottom/back label; registration card | System > Status; SonicOS 7 sidebar shows firmware and serial after login |
| FortiGate | Back/bottom label | `get system status`; Dashboard > Status |
| PAN-OS | Appliance label | Dashboard > General Information; `show system info` |
| Cisco ASA/FTD | Chassis label | `show version`; FDM/FMC inventory |
| Check Point | Appliance label | `show version all`; Gaia system information |
| Juniper SRX | Chassis label | `show version`; `show chassis hardware` |
| Sophos | Appliance label | Admin console device management / firmware page |
| pfSense | Not a hardware serial on software installs | Dashboard / System > General |
| OPNsense | Hardware-dependent | Dashboard / system information |
| WatchGuard | Appliance label | Firebox status / Web UI |
| Zyxel | Bottom label | Web UI status page |
| DrayTek | Bottom label | Web UI status page |

A serial seen in an unauthenticated page or a TLS certificate is a hint, not an
authenticated inventory fact. Record the source.

## What to capture before leaving the identify stage

- Management URL, status, redirect chain and page title.
- TLS certificate subject/SAN and issuer; self-signed is common and is a
  deployment finding, not automatically a vulnerability.
- SSH banner and NETCONF port if present.
- SNMP `sysDescr`, `sysName`, `sysLocation` if a read-only community answers.
- VPN portal path and whether it is the same listener as management.
- Model/firmware if it can be read without authentication; otherwise mark it
  unknown and move on.

## Sources

- SonicWall, reset/recover administrator password: https://www.sonicwall.com/support/knowledge-base/how-do-i-recover-or-reset-the-administrator-password-for-a-sonicwall-firewall-appliance/kA1VN0000000KI90AM
- SonicWall, check firmware version: https://www.sonicwall.com/support/knowledge-base/how-to-check-the-current-sonicwall-firewall-firmware-version/kA1VN0000000GHj0AM
- Fortinet, default administrator password: https://docs.fortinet.com/document/fortigate/7.6.8/administration-guide/099980/default-administrator-password
- Fortinet, firmware version check: https://docs.fortinet.com/document/fortigate/7.0.0/firmware-upgrade-guide
- Fortinet, get the serial via CLI/GUI: https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-get-the-serial-number-via-CLI-and-GUI/ta-p/360003
- Palo Alto, PAN-OS CLI quick start (default admin): https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/get-started-with-the-cli
- Palo Alto, show system info: https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics
- Palo Alto, find the serial number: https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA1Ki000000wkIHKAY
- Cisco ASA, management access / enable authentication: https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html
- Cisco ASDM, management access: https://www.cisco.com/c/en/us/td/docs/security/asa/asa910/asdm710/general/asdm-710-general-config/admin-management.pdf
- Check Point, first-time configuration wizard (admin/admin): https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_Chassis_Installation_and_Upgrade_Guide/Topics-Chassis-IUG/Running-FTCW-in-Gaia-Portal.htm
- Check Point, Gaia system information (`show version all`): https://sc1.checkpoint.com/documents/R80.40/WebAdminGuides/EN/CP_R80.40_Gaia_AdminGuide/Topics-GAG/System-Information-Overview.htm
- Juniper SRX initial configuration (root no password): https://www.juniper.net/documentation/us/en/hardware/qsg/srx5400/topics/task/step-7.html
- Sophos, manage Sophos Firewall: https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/StartupHelp/ManageSophosFirewall/index.html
- Sophos, admin and user port defaults: https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/AdminSettings/index.html
- pfSense, default username and password: https://docs.netgate.com/pfsense/en/latest/usermanager/defaults.html
- OPNsense, quickstart / default credentials: https://docs.opnsense.org/hardware/quickstart.html
- WatchGuard Firebox quick start (admin/readwrite): http://www.watchguard.com/help/docs/wsm/11/en-US/QSG_Firebox_T30_T50.pdf
- Zyxel ZyWALL USG user guide (admin/1234): https://download.zyxel.com/ZyWALL_USG_1000/user_guide/ZyWALL%20USG%201000_2.11.pdf
- DrayTek, default password: https://www.draytek.co.uk/support/guides/kb-defaultpassword
- Fortinet SSL-VPN web mode (10443 example): https://docs.fortinet.com/document/fortigate/7.4.14/administration-guide/579694
- SonicWall SSL-VPN / NetExtender port: https://www.sonicwall.com/support/knowledge-base/how-do-i-configure-the-ssl-vpn-feature-for-use-with-netextender-or-mobile-connect/kA1VN0000000DYM0A2
- Palo Alto GlobalProtect portal login: https://docs.paloaltonetworks.com/globalprotect/user-guide/6-0/globalprotect-app-for-mac/download-and-install-the-globalprotect-app-for-mac
- Check Point Mobile Access portal (`/sslvpn`): https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_MobileAccess_AdminGuide/CP_R82_MobileAccess_AdminGuide.pdf
