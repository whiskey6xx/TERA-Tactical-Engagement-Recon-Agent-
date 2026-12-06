---
type: kb
title: "Version and fingerprint signals — enterprise firewalls"
tags: [kb, enterprise-firewalls]
created: 2026-12-06T00:42:34
---

# Version and fingerprint signals — enterprise firewalls

The version is the pivot for every later decision: default-credential history,
CVE family, fixed-release check, and whether a VPN portal is exposed. On a
firewall the version is also one of the easiest facts to get wrong, because the
unauthenticated surface is deliberately sparse and a login page can be a
customised portal rather than the device's own UI.

Treat every version as one of three grades:

- **confirmed** — read from an authenticated dashboard or CLI (`get system
  status`, `show system info`, `show version`), or from a vendor API with a
  documented authentication path.
- **candidate** — inferred from a banner, certificate, page footer, SNMP
  `sysDescr`, or a build string. Useful for triage; not enough to call a CVE.
- **unknown** — the UI is customised, proxied, or stripped. Record unknown and
  use a non-version vector.

## Where the signal lives

1. **TLS certificate.** Subject/CN, SAN and issuer often name the product family
   (`SonicWall`, `Fortinet`, `Palo Alto Networks`, `Cisco`, `Check Point`,
   `Juniper`, `Sophos`, `pfSense`, `OPNsense`, `WatchGuard`, `ZyXEL`,
   `DrayTek`). A self-signed certificate is normal on an appliance and is not a
   vulnerability. A shared/default certificate is a deployment finding.
2. **HTTP title and static assets.** Login pages frequently carry the product
   name and a build string. A custom portal can remove it.
3. **HTTP headers.** Vendor-specific `Server` values are less common than they
   used to be, but redirect behaviour and cookie names are still useful
   (`webvpn` for Cisco, `SESSID` for PAN-OS GlobalProtect).
4. **SSH banner.** `SSH-2.0-...` can identify Junos, Cisco, FortiOS or a
   generic appliance. Do not attempt SSH credentials just because the banner
   is readable.
5. **SNMP `sysDescr`.** Often the best single pre-auth identity signal on
   enterprise gear: vendor, model, firmware and sometimes the build. A read-only
   community is enough; never write an OID.
6. **VPN portal path.** The path is a product fingerprint even when the page is
   branded: `/global-protect/login.esp` (PAN-OS GlobalProtect),
   `/+CSCOE+/logon.html` (Cisco AnyConnect/WebVPN), `/remote/login`
   (FortiGate SSL-VPN), `/sslvpn` (Check Point Mobile Access), and the
   SonicWall SSL-VPN listener commonly on 4433.
7. **Authenticated dashboard.** The only place a version is confirmed. On
   SonicOS 7 the firmware version and serial are in the sidebar; on FortiOS
   `get system status`; on PAN-OS Dashboard > General Information or
   `show system info`; on Cisco ASA `show version`; on Gaia `show version all`;
   on Junos `show version`.

## Vendor-specific signals

| Product | Strong signals | Version confirmation | Common false positive |
|---|---|---|---|
| SonicWall SonicOS | `SonicWall`/`SonicOS` title or certificate; `/sonicui/7/login/`; SSL-VPN on 4433 | Dashboard sidebar (SonicOS 7); System > Status | SonicWall SMA is a different product line with a different portal |
| FortiGate FortiOS | `FortiGate` login page; Fortinet certificate; `/remote/login`; 10443 SSL-VPN | `get system status`; Dashboard > Status | FortiProxy and FortiWeb share branding; confirm the product |
| Palo Alto PAN-OS | `/global-protect/login.esp`; `SESSID` cookie; Palo Alto certificate | `show system info`; Dashboard > General Information | Panorama is management-only; Prisma Access is not the same appliance |
| Cisco ASA | ASDM page; `/+CSCOE+/logon.html`; Cisco certificate | `show version` | FTD is a different OS/management stack from classic ASA |
| Cisco FTD | FDM login page; Cisco certificate; management 443 | FDM/FMC inventory; `show version` on the FTD CLI | A standalone ASA running ASDM is not FTD |
| Check Point Gaia | Gaia Portal; Check Point certificate; `/sslvpn` | `show version all` | A management server and a gateway can be separate hosts |
| Juniper SRX | J-Web; Juniper certificate; SSH 22; NETCONF 830 | `show version`; `show chassis hardware` | Junos also runs on EX switches and MX routers |
| Sophos XG/XGS | Sophos login page; admin console 4444; user portal 4443; certificate | Admin console firmware page | Sophos UTM 9 (older) is not XG/XGS |
| pfSense | `pfSense` title; Netgate certificate; webConfigurator | Dashboard / System > General | A custom theme can remove branding |
| OPNsense | `OPNsense` title; certificate; webConfigurator | Dashboard / system information | A pfSense-derived theme is not OPNsense |
| WatchGuard Firebox | `Fireware` login page; WatchGuard certificate | Fireware Web UI / status | Fireware OS version is not the appliance model |
| Zyxel ZyWALL/USG | Zyxel login page; model in title; 443 | Web UI status page | Zyxel also sells APs, switches and consumer routers |
| DrayTek Vigor | Vigor login page; model in title; 443/80 | Web UI status page | DrayTek also sells modems and APs |

## Turning a candidate into a CVE check

1. Pin the product **and** the feature: FortiOS SSL-VPN, PAN-OS GlobalProtect,
   SonicOS management/SSL-VPN, Cisco ASA web services, Junos J-Web, Sophos
   Webadmin/User Portal, Zyxel IKE/CGI, DrayTek Web UI.
2. Open the vendor advisory for the candidate version. Record the fixed
   release and the required configuration. A CVE that needs a feature the
   device does not run is not a finding.
3. Use `vuln_scan` with a tight severity (`high,critical`) and tags (`cve`), or
   `cve_lookup` for the model. A nuclei hit is a candidate until the template
   reproduces; the tool's confirmation pass is the minimum bar.
4. Do not use `exploit_run` on a production firewall. A failed exploit can drop
   the data plane or the management plane. That is an outage, not a test.
5. Mark the report honestly: `version candidate`, `CVE candidate`, `not
   reproduced`, or `confirmed by vendor advisory only`.

## Pitfalls that produce wrong conclusions

- **Shared certificates.** A service provider or a lab can reuse one
  certificate across many devices. Certificate CN alone is weak.
- **Reverse proxies and load balancers.** The TLS endpoint may not be the
  firewall. The backend can be a different version.
- **Custom portals.** Enterprises commonly brand the VPN portal and remove the
  vendor string. Use the path, cookie and certificate together.
- **Management vs data plane.** The interface you reach on 443 may be the VPN
  portal, not the admin UI. Trying admin credentials there can lock VPN accounts
  and does not prove management access.
- **Version strings in HTML.** A build string in a login page can be a
  JavaScript asset version, not the appliance firmware. Confirm against a
  second signal.
- **Old default credentials.** A documented default from a 2011 user guide may
  be wrong on the current release. Cite the version range.

## What to record

- Raw signal: URL, status, title, certificate subject/issuer, SSH banner,
  `sysDescr`, or authenticated command output.
- Grade: confirmed / candidate / unknown.
- Product and feature, not just vendor.
- Fixed release and advisory URL for any CVE candidate.
- Whether the feature required by the CVE is actually reachable.

## Sources

- SonicWall, firmware version: https://www.sonicwall.com/support/knowledge-base/how-to-check-the-current-sonicwall-firewall-firmware-version/kA1VN0000000GHj0AM
- Fortinet, firmware version: https://docs.fortinet.com/document/fortigate/7.0.0/firmware-upgrade-guide
- Palo Alto, view settings and statistics: https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics
- Cisco ASA, `show version` example: https://www.cisco.com/c/en/us/td/docs/security/asa/quick_start/5506X/5506x-quick-start.pdf
- Check Point, system information: https://sc1.checkpoint.com/documents/R80.40/WebAdminGuides/EN/CP_R80.40_Gaia_AdminGuide/Topics-GAG/System-Information-Overview.htm
- Juniper, J-Web for SRX/EX: https://www.juniper.net/documentation/us/en/internal/archives/topics/concept/j-web-for-srx-ex-archives.html
- Sophos, device management / firmware: https://docs.sophos.com/nsg/sophos-firewall/22.0/help/ja-jp/webhelp/onlinehelp/CommandLineHelp/DeviceManagement/index.html
- WatchGuard, Fireware Web UI versions: https://www.watchguard.com/help/docs/help-center/fr-fr/Content/en-US/Fireware/installation/version_upgrade_new_c.html
- Zyxel USG release notes (GUI/version examples): https://download.zyxel.com/USG2200/firmware/USG2200_4.70(ABAE.0)C0_2.pdf
- DrayTek Vigor release notes (firmware/web version fields): https://www.draytek.co.uk/support/downloads/vigor-2767/older-firmware/firmware-538
- Palo Alto GlobalProtect portal URL: https://docs.paloaltonetworks.com/globalprotect/user-guide/6-0/globalprotect-app-for-mac/download-and-install-the-globalprotect-app-for-mac
- Fortinet SSL-VPN web mode (10443): https://docs.fortinet.com/document/fortigate/7.4.14/administration-guide/579694
- SonicWall SSL-VPN / NetExtender port: https://www.sonicwall.com/support/knowledge-base/how-do-i-configure-the-ssl-vpn-feature-for-use-with-netextender-or-mobile-connect/kA1VN0000000DYM0A2
- Check Point Mobile Access portal: https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_MobileAccess_AdminGuide/CP_R82_MobileAccess_AdminGuide.pdf
