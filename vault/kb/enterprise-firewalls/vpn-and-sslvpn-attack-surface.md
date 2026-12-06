---
type: kb
title: "VPN and SSL-VPN attack surface — enterprise firewalls"
tags: [kb, enterprise-firewalls]
created: 2026-12-06T00:42:34
---

# VPN and SSL-VPN attack surface — enterprise firewalls

The VPN portal is usually the only firewall service intentionally reachable
from the internet. That makes it the highest-value pre-authentication surface
on the device: a bug here is reachable without a credential, often without a
session, and sometimes before the VPN daemon has finished parsing the request.

This note covers the portal fingerprints, the bug classes, the safe checks, and
the point at which a test should stop.

## Portal fingerprints

| Product | Portal / path | Common port | Notes |
|---|---|---|---|
| Palo Alto PAN-OS GlobalProtect | `/global-protect/login.esp`, `/global-protect/portal/` | 443 (or a dedicated interface) | `SESSID` cookie; portal and gateway can be separate |
| Cisco ASA AnyConnect / WebVPN | `/+CSCOE+/logon.html`, `/webvpn/` | 443 | `webvpn` cookie; classic ASA and FTD differ |
| FortiGate SSL-VPN | `/remote/login`, `/remote/logincheck` | 443 or 10443 | Web mode portal; tunnel mode uses the same listener |
| SonicWall SSL-VPN | `/sslvpn` on the SSL-VPN listener | 4433 by default | NetExtender / Mobile Connect; management stays on 443 |
| Check Point Mobile Access | `/sslvpn` | 443 | Remote Access VPN / Mobile Access blade |
| Sophos Firewall | Admin console 4444; user portal 4443; VPN portal 443 (SFOS 20+) | 443 / 4443 / 4444 | Do not confuse the admin console with the VPN/user portal |
| Juniper SRX | J-Web 443; IPsec/dynamic VPN is not a web portal by default | 443 / 500 / 4500 | Junos VPN is usually IKE/IPsec, not a browser portal |
| pfSense / OPNsense | No single vendor portal; OpenVPN/IPsec/WireGuard | 1194/udp, 51820/udp, 500/4500 | The web UI is management, not a VPN portal |
| WatchGuard | Mobile VPN with SSL/IPsec/IKEv2 | 443 / 500 / 4500 | Fireware Web UI is management |
| Zyxel ZyWALL/USG | SSL-VPN portal | 443 | Model/firmware dependent |
| DrayTek Vigor | SSL-VPN portal | 443 | Model/firmware dependent |

A GET to the portal path is a fingerprint, not an authentication attempt. A 200,
302 or 401 all tell you the listener exists. Do not POST credentials just
because the page is there.

## What can go wrong

### 1. Pre-auth memory corruption in the VPN daemon

The request parser is complex, internet-facing and often written in C. Historic
examples include FortiOS `sslvpnd` (CVE-2022-42475, CVE-2023-27997,
CVE-2024-21762), PAN-OS GlobalProtect (CVE-2021-3064, CVE-2024-3400), and
Cisco ASA WebVPN (CVE-2018-0101). The exploitability varies, but the assessment
question is simple: is the VPN feature enabled, and is the version in the
vendor's affected range?

### 2. Authentication bypass in the portal

A path, header, cookie or parameter reaches a protected endpoint without a
session. PAN-OS management-interface bypasses (CVE-2024-0012, CVE-2025-0108) are
management-plane examples; VPN portals have their own history. The tell is a
response that should require a session but does not.

### 3. Path traversal / file read

The portal reads a file based on user input. FortiOS CVE-2018-13379 is the
canonical SSL-VPN credential-disclosure example; Cisco ASA CVE-2020-3187 is the
web-services equivalent. These can leak session files, credentials or
configuration without authentication.

### 4. Command injection in a portal component

GlobalProtect CVE-2024-3400 is the clearest recent case: arbitrary file creation
in the telemetry path led to OS command injection with root privileges. Smaller
UTM vendors have the same pattern in CGI handlers (Zyxel CVE-2022-30525,
DrayTek CVE-2020-8515).

### 5. SAML / SSO / MFA policy gaps

A portal can delegate authentication to an IdP and still be weak: a mis-issued
assertion, a permissive group mapping, a fallback local account, or an MFA
prompt that can be skipped. This is a policy review, not a scanner finding.

### 6. Client and split-tunnel exposure

The VPN client download/update channel, the split-tunnel route list, and the
"allow access to the management interface from VPN" setting can turn a valid
user into a path to the firewall's own management plane. Test only with an
authorized account, and do not change the configuration.

## Safe checks

1. **Fingerprint the listener.** `http_probe` the portal URL; record status,
   final URL, `Server`, title and certificate. `web_surface` the portal root to
   see the client-side app and login endpoint.
2. **Check the portal paths.** A short read-only `curl` loop (or separate
   `http_probe` calls) for the vendor paths above. GET only. No POST, no
   credential, no session.
3. **Confirm the version.** Portal pages rarely expose a reliable firmware
   version. Use the management plane if authorized; otherwise SNMP
   `sysDescr`, the certificate, and the authenticated dashboard. Mark a
   portal-only version as a candidate.
4. **Map the CVE to the feature.** GlobalProtect CVE-2024-3400 needs a
   GlobalProtect portal or gateway; FortiOS SSL-VPN CVEs need SSL-VPN. A
   listing on the internet is not proof of exploitability.
5. **Run a tight CVE check.** `vuln_scan` with `severity: high,critical` and
   `tags: cve`, or a single vendor template. A hit is a candidate until it
   reproduces.
6. **Stop.** Do not run an exploit, do not upload a file, do not attempt a
   login spray, and do not test MFA bypass against real users.

## What not to do

- **No password spraying.** A VPN portal authenticates real directory users.
  Locking them out is a business impact, not a finding.
- **No credential stuffing.** Even with a breach corpus, this is out of scope
  for a firewall assessment unless the engagement explicitly allows it.
- **No exploit chain on a production gateway.** A failed pre-auth exploit can
  reboot or crash the firewall. The availability impact is the whole site.
- **No client-side exploitation.** Do not lure a user or tamper with the VPN
  client installer.
- **No session hijacking of real users.** Do not capture or replay another
  user's session.
- **No configuration changes.** Do not add a portal, user, route or policy to
  "prove" a point.

## Decision tree

```
Is a VPN portal reachable?
├── no  -> record the management plane only; VPN is not exposed
└── yes
    ├── which portal? (path + title + cert)
    ├── is the version confirmed?
    │   ├── no  -> SNMP / management / cert; mark candidate
    │   └── yes -> match vendor advisory (feature + fixed release)
    ├── is the required feature enabled?
    │   ├── no  -> CVE not applicable; record why
    │   └── yes -> run a tight check-only template
    ├── does the check reproduce?
    │   ├── yes -> finding (candidate/confirmed), stop exploitation
    │   └── no  -> record not reproduced
    └── authorized test account?
        ├── no  -> stop; do not guess user credentials
        └── yes -> test policy with that account only, read-only
```

## What to record

- Portal URL, status, final URL, certificate subject/issuer, cookie names.
- Product, portal type (SSL-VPN, GlobalProtect, AnyConnect, IKEv2), and whether
  it is the same listener as management.
- Version grade and source.
- CVE ID, advisory URL, fixed release and required feature.
- The exact check performed and its result (reproduced / not reproduced / not
  attempted), with a timestamp.
- Any lockout, MFA prompt or rate-limit observed — these are evidence, not
  obstacles to work around.

## Sources

- Palo Alto, GlobalProtect portal login URL: https://docs.paloaltonetworks.com/globalprotect/user-guide/6-0/globalprotect-app-for-mac/download-and-install-the-globalprotect-app-for-mac
- Palo Alto, CVE-2024-3400: https://security.paloaltonetworks.com/CVE-2024-3400
- Palo Alto, CVE-2021-3064 (GlobalProtect memory corruption, NVD): https://nvd.nist.gov/vuln/detail/CVE-2021-3064
- Palo Alto, CVE-2024-0012: https://security.paloaltonetworks.com/CVE-2024-0012
- Palo Alto, CVE-2025-0108: https://security.paloaltonetworks.com/CVE-2025-0108
- Cisco, AnyConnect/WebVPN path examples: https://www.cisco.com/c/en/us/td/docs/security/asa/asa81/command/ref/i1.pdf
- Cisco, CVE-2018-0101: https://blogs.cisco.com/security/cve-2018-0101
- Cisco, CVE-2020-3187: https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-path-JE3azWw43
- Fortinet, SSL-VPN web mode: https://docs.fortinet.com/document/fortigate/7.4.14/administration-guide/579694
- Fortinet, FG-IR-24-015 (CVE-2024-21762): https://www.fortiguard.com/psirt/FG-IR-24-015
- Fortinet, FG-IR-24-535 (CVE-2024-55591): https://www.fortiguard.com/psirt/FG-IR-24-535
- Fortinet, CVE-2018-13379 background: https://www.fortinet.com/blog/psirt-blogs/fortios-ssl-vulnerability
- SonicWall, SSL-VPN / NetExtender port: https://www.sonicwall.com/support/knowledge-base/how-do-i-configure-the-ssl-vpn-feature-for-use-with-netextender-or-mobile-connect/kA1VN0000000DYM0A2
- Check Point, Mobile Access portal (`/sslvpn`): https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_MobileAccess_AdminGuide/CP_R82_MobileAccess_AdminGuide.pdf
- Check Point, CVE-2024-24919: https://blog.checkpoint.com/security/enhance-your-vpn-security-posture/amp/
- Sophos, admin and user portal ports: https://docs.sophos.com/nsg/sophos-firewall/23.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/AdminSettings/index.html
