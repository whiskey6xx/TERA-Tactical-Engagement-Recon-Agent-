---
type: kb
title: "Default credentials and device labels — policy and practice"
tags: [kb, enterprise-firewalls]
created: 2026-12-06T00:42:34
---

# Default credentials and device labels — policy and practice

Default credentials are a **state**, not a bug class. A firewall that still
accepts `admin`/`password` is misconfigured; a firewall that rejects it is
normal. The tester's job is to establish the state with the smallest number of
attempts, record the evidence, and stop before the attempt becomes a lockout or
an outage.

This note covers the policy, the documented defaults, where the label and serial
live, and how to use a serial safely. It deliberately does not provide a
wordlist or a spray order beyond what the tool already implements.

## Policy

1. **Authorization first.** Credential testing needs an authorized engagement
   with a declared scope. `web_crack`, `web_login`, `validate_access` and
   `cred_test` all enforce this in code. Do not work around the gate.
2. **One capped pass.** `web_crack` with `max_attempts: 3` is the library
   standard for firewall web UIs. It tries known credentials, serial-like
   tokens from the device's own pages, vendor defaults and appliance defaults,
   then stops. Do not raise the cap for a firewall.
3. **Stop on lockout.** A lockout is a denial-of-service against the real
   administrator and can end the engagement. The tool records the lock and
   refuses further attempts; respect that. Do not use a second tool or a raw
   HTTP request to continue.
4. **No spraying.** Enterprise VPN portals authenticate directory users. A
   three-password pass against `admin` is not a spray, but a password list
   against many usernames is. Do not run one. The value is in the exposure and
   the default state, not in guessing a user's password.
5. **One credential path at a time.** Do not hit the web UI, SSH and VPN portal
   simultaneously. A lockout on one can trigger account lockout across the
   estate if the firewall is the RADIUS/LDAP client.
6. **Record, do not retain.** Record the principal and the fact of success for
   the report. Do not paste the secret into a report, a ticket or a KB note. The
   vault credential note is the store.
7. **MFA is a stop sign.** If the portal asks for a second factor, a correct
   password is not access. Record `credential:web` only if the tool's success
   signal is real; do not claim admin access from a password prompt alone.

## Documented defaults

The table below is a reading of vendor material, not a universal answer key.
Firmware version, model, first-login policy and the customer's provisioning all
change the result.

| Product | Documented default | Notes / source caveat |
|---|---|---|
| SonicWall SonicOS | `admin` / `password` | Factory-reset boot; SonicWall's recovery KB uses it after booting factory defaults |
| FortiGate FortiOS | `admin`, no password | Factory reset; FortiOS prompts to set a password at first login (7.6.5+ enforces policy) |
| Palo Alto PAN-OS | `admin` / `admin`; `admin` / `paloalto` in FIPS/CC | Current releases force a change at first login |
| Cisco ASA | no default username; enable password blank by default; ASDM may allow blank username + enable password | Deployment state; not a `user:pass` pair you can assume |
| Check Point Gaia | `admin` / `admin` at first-time wizard | The wizard sets new passwords; production gateways should not retain it |
| Juniper SRX | root has no password on a factory-default device | Console/first-boot state; not an SSH credential assumption |
| Sophos Firewall | `admin` / `admin` | Change immediately; admin console default 4444 |
| pfSense | `admin` / `pfsense` | Netgate says change it, even in a lab |
| OPNsense | `root` / `opnsense` | Installer/appliance image; console and web UI |
| WatchGuard Firebox | `admin` / `readwrite` | Classic activation; the setup wizard sets a new passphrase |
| Zyxel ZyWALL/USG | `admin` / `1234` | Older USG/VPN guides; confirm model and firmware |
| DrayTek Vigor | `admin` / `admin` (current); older `admin` with blank password | DrayTek's own KB lists both generations |

What is **not** in this table: a universal vendor password, a serial-as-password
rule for enterprise firewalls, or a claim that a default survives hardening.
Serial-as-password is documented for some ISP/consumer gateways, not for the
enterprise firewalls in this scope.

## Where the label and serial live

The label is useful for asset identity and licence/warranty checks. It is also
the first place to look when a device documents a label-derived password.

| Product | Physical label | In-product |
|---|---|---|
| SonicWall | Bottom/back; registration card | System > Status; SonicOS 7 sidebar after login |
| FortiGate | Back/bottom | `get system status`; Dashboard > Status |
| PAN-OS | Appliance label | Dashboard > General Information; `show system info` |
| Cisco ASA/FTD | Chassis label | `show version`; FDM/FMC inventory |
| Check Point | Appliance label | `show version all`; Gaia system information |
| Juniper SRX | Chassis label | `show version`; `show chassis hardware` |
| Sophos | Appliance label | Device management / firmware page |
| pfSense | Software installs have no appliance serial | Dashboard / System > General |
| OPNsense | Hardware-dependent | Dashboard / system information |
| WatchGuard | Appliance label | Firebox status / Web UI |
| Zyxel | Bottom label | Web UI status page |
| DrayTek | Bottom label | Web UI status page |

The serial can also appear in a TLS certificate, an unauthenticated status page
or a JavaScript bundle. `web_crack` already looks for serial-like tokens on the
device's own pages and tries them before the generic defaults. That is a
target-specific candidate, not proof that the vendor uses the serial as a
password.

## Lockout and account safety

Vendor documentation rarely publishes exact lockout thresholds, and they vary
by release and authentication source. Treat any of these as a reason to stop:

- the login page returns a lockout message;
- responses slow dramatically or start returning 429/403;
- the tool reports `LOCKED OUT`;
- the UI asks for a captcha or an unlock code;
- the customer says the admin is locked out.

A firewall is often the RADIUS/LDAP client for the whole estate. Locking the
local `admin` can block the customer's own management access, and locking a
directory account can affect other systems. The conservative cap is three
attempts per account per engagement, then a different vector.

## Safe sequence

1. Fingerprint the product and confirm the management plane (not the VPN
   portal).
2. Check for factory-default evidence: setup wizard, default hostname, default
   certificate, unconfigured interfaces. Record it.
3. `http_probe` the console to capture title, headers and redirect chain.
4. `web_crack` with `max_attempts: 3`. It verifies each success and records a
   credential note.
5. On success: stop credential work, record `access:admin`, and move to
   read-only verification.
6. On failure: stop. Do not try a wordlist, a second username set or a raw
   request. Record `no default credential observed` and move to SNMP, VPN
   portal exposure, CVE triage or a configuration finding.

## What to write in the report

- The exact console URL and product/version grade.
- Which default was tested, and whether the device looked factory-default.
- The number of attempts and the lockout state at the end.
- The result: `accepted`, `rejected`, `locked`, `MFA required`, or `not tested`.
- The evidence: status code, response marker, timestamp.
- Never the password itself.

## Sources

- SonicWall, reset administrator password: https://www.sonicwall.com/support/knowledge-base/how-do-i-recover-or-reset-the-administrator-password-for-a-sonicwall-firewall-appliance/kA1VN0000000KI90AM
- Fortinet, default administrator password: https://docs.fortinet.com/document/fortigate/7.6.8/administration-guide/099980/default-administrator-password
- Palo Alto, PAN-OS CLI quick start (default admin): https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/get-started-with-the-cli
- Palo Alto, Panorama getting started (admin/admin; forced change from 9.0.4): https://docs.paloaltonetworks.com/content/dam/techdocs/en_US/pdf/panorama/panorama-getting-started.pdf
- Cisco ASA, management access / enable authentication: https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html
- Cisco ASDM, management access: https://www.cisco.com/c/en/us/td/docs/security/asa/asa910/asdm710/general/asdm-710-general-config/admin-management.pdf
- Check Point, first-time configuration wizard: https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_Chassis_Installation_and_Upgrade_Guide/Topics-Chassis-IUG/Running-FTCW-in-Gaia-Portal.htm
- Juniper SRX initial configuration: https://www.juniper.net/documentation/us/en/hardware/qsg/srx5400/topics/task/step-7.html
- Sophos, manage Sophos Firewall: https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/StartupHelp/ManageSophosFirewall/index.html
- pfSense, default username and password: https://docs.netgate.com/pfsense/en/latest/usermanager/defaults.html
- OPNsense, quickstart: https://docs.opnsense.org/hardware/quickstart.html
- WatchGuard Firebox quick start: http://www.watchguard.com/help/docs/wsm/11/en-US/QSG_Firebox_T30_T50.pdf
- Zyxel ZyWALL USG user guide: https://download.zyxel.com/ZyWALL_USG_1000/user_guide/ZyWALL%20USG%201000_2.11.pdf
- DrayTek, default password: https://www.draytek.co.uk/support/guides/kb-defaultpassword
