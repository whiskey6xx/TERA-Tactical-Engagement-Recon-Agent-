---
type: kb
title: VPN and SSL-VPN appliances — fingerprinting, auth surfaces, CVE families
tags: [vpn, ssl-vpn, remote-access, appliances, cve]
created: 2026-12-06T00:36:55-0500
---

# VPN and remote-access appliances

A VPN concentrator is the highest-value box on the perimeter and usually the
only one that *must* be reachable from the internet. It terminates
authentication, holds a certificate, and — once you are through it — you are
inside the flat LAN with a route to everything.

That is why this class owns a decade of the worst pre-auth CVEs: the login page
is the door, and the door is open by design.

## 1. Fingerprint before anything

| signal | what it means |
|---|---|
| TLS cert CN/SAN | often the literal product (`vpn.example.com`, `FortiGate`, device serial) |
| issuer | self-signed vendor CA is a strong tell |
| login path | the most reliable single fingerprint (table below) |
| cookie names | `SVPNCOOKIE` (Fortinet), `webvpncontext` (Cisco), `LastMRH_Session` (Citrix), `DanaUser` (Pulse) |
| body strings | "GlobalProtect", "FortiClient", "AnyConnect", "NetScaler" |
| `/remote/info`, `/global-protect/portal/config` | unauthenticated config endpoints that leak version |
| favicon hash | stable per product |
| TLS handshake details (JARM) | product-family clustering when everything else is stripped |

| product | login path |
|---|---|
| Fortinet FortiGate SSL-VPN | `/remote/login`, `/remote/logincheck` |
| Pulse / Ivanti Connect Secure | `/dana-na/auth/url_default/welcome.cgi` |
| Palo Alto GlobalProtect | `/global-protect/login.esp` |
| Citrix ADC / Gateway | `/vpn/index.html`, `/logon/LogonPoint/tmindex.html` |
| SonicWall SSL-VPN | `/sslvpn/Login/Login` |
| Cisco ASA / FTD AnyConnect | `/+CSCOE+/logon.html` |
| Check Point Remote Access | `/clients/` |

Note the split: **GlobalProtect portal** (443, usually the same box) and the
**PAN-OS management interface** (443 or 4443) are different services with
different CVEs. Do not assume a GlobalProtect CVE applies to the management
plane, or the reverse.

## 2. Auth surfaces

| surface | test | note |
|---|---|---|
| username/password | ≤3 attempts, then stop | often backed by AD → lockout risk is real |
| client certificate (mTLS) | is the portal reachable without a cert? | if yes, password path exists |
| SAML / IdP redirect | which IdP? | the IdP becomes the target; creds leave the appliance |
| MFA / OTP | is it enforced pre- or post-password? | post-password means the password alone is a partial win |
| realm / domain selection | enumerate realms | realm names leak AD structure |
| host checker / posture | does it gate before or after auth? | often bypassable by user-agent |
| local vs AD auth | local accounts are usually weaker | `admin` local account often exists |

The appliance frequently has **two** identity systems: local emergency accounts
(rarely rotated) and the AD backend (locked out by policy). The local account is
the one with the default, and the one nobody watches.

## 3. CVE families that matter

These are the shapes, not a complete list. Always confirm the fixed-in version
for the exact firmware train.

| product | CVE | class | pre-auth |
|---|---|---|---|
| FortiOS SSL-VPN | CVE-2018-13379 | path traversal → plaintext credentials | yes |
| FortiOS SSL-VPN | CVE-2022-42475 | heap overflow → RCE in `sslvpnd` | yes |
| FortiOS SSL-VPN | CVE-2023-27997 ("XORtigate") | heap overflow → RCE | yes |
| FortiGate admin | CVE-2022-40684 | auth bypass on admin interface | yes |
| Pulse / Ivanti | CVE-2019-11510 | arbitrary file read → creds, sessions | yes |
| Ivanti Connect Secure | CVE-2023-46805 + CVE-2024-21887 | auth bypass + command injection chain | yes |
| Ivanti Connect Secure | CVE-2024-21893 | SSRF | yes |
| PAN-OS GlobalProtect | CVE-2024-3400 | command injection (telemetry config required) | yes |
| PAN-OS management | CVE-2024-0012 + CVE-2024-9474 | auth bypass → root | yes |
| Citrix ADC | CVE-2019-19781 | path traversal → RCE | yes |
| Citrix ADC | CVE-2023-3519 | RCE | yes |
| Citrix ADC | CVE-2023-4966 ("CitrixBleed") | session token disclosure | yes |
| SonicWall | CVE-2024-40766 | improper access control | yes |
| Cisco ASA | CVE-2018-0101 | double free → RCE in webvpn | yes |
| Cisco ASA | CVE-2020-3187 | path traversal, file read | yes |
| Check Point Gateway | CVE-2024-24919 | information disclosure | yes |

Two lessons from this table:

1. **The most valuable pre-auth bugs are file reads.** CVE-2018-13379 and
   CVE-2019-11510 both hand over credentials or session tokens, which are worth
   more than a shell on an appliance that is often a hardened appliance OS.
2. **Chains beat singles.** CVE-2023-46805 (bypass) + CVE-2024-21887
   (injection) is a bypass plus a primitive; the first alone is not RCE.

## 4. The check ladder

Never fire a pre-auth RCE to "see if it works". A crash on the VPN head-end
disconnects every remote worker — that is an outage, and it is the single most
common way this class gets mishandled.

```
version known?  --no-->  read /remote/info, login footer, cert, JS bundle
   |
  yes
   v
CVE list for that version  --empty-->  stop; record version only
   |
   v
file-read / info-disclosure class?  --yes-->  one read of a file that should
                                              not be readable; that IS proof
   |
   no (RCE class)
   v
vendor check or nuclei template exists? --no-->  do not fire; report version
   |
   yes
   v
run check-only; only a positive check justifies a single exploit attempt
```

Proof for a file-read class is a benign artefact: a config file's first lines, a
session database, `/etc/passwd`-style output. Proof for RCE is a single benign
command (`id`) — not a payload, not a foothold, and not a webshell.

## 5. Post-auth: what access actually means

Once authenticated, record:

- the **internal IP** the tunnel assigns (proves the tunnel, not just the login);
- **routes** and DNS suffix → which segments are reachable;
- whether **split tunnelling** is on (a client-side config issue);
- the **auth backend** (AD realm, local account);
- what the portal exposes *inside*: bookmarks, RDP shortcuts, file shares.

A VPN login with no reachable segment is a credential finding, not access. A
VPN login with a route to the DC is a network compromise. Say which one you
have.

## 6. Special cases

- **CitrixBleed (CVE-2023-4966)** leaks session tokens from memory. Using a
  leaked token is session hijacking; the evidence is the token, and you must
  not change anything the session can change.
- **SAML assertions**: an unsigned or weakly-signed assertion is a real class
  (SAML signature wrapping). It requires an IdP in the path — out of scope for
  a pure appliance assessment, but worth naming in the report.
- **MFA fatigue / push bombing** is a social attack. Do not.
- **Host-checker bypass** by user-agent is low-noise and legitimate to note.
- **Default local accounts**: many appliances keep a local `admin`/`root` even
  when AD is configured. That account is the one with a shipped default.

## 7. Rules

- **Check-only.** A pre-auth exploit on production VPN is an availability
  incident waiting to happen.
- One attempt per account. The VPN is usually AD-backed; lockout hits real
  remote workers.
- Read-only proof. No user creation, no policy change, no config write.
- If the appliance is the perimeter for a client's staff, stop at the finding
  once a version-level vulnerability is demonstrated.
- Never test a DoS-shaped CVE (resource exhaustion, malformed packet floods).

## 8. Do this next

1. Cert + login path + cookie → product family, one request.
2. Read the unauthenticated version endpoint (`/remote/info`, portal config).
3. Map the auth surfaces: local vs AD, MFA placement, cert requirement.
4. Build the CVE list for **that** firmware; discard anything without a
   version-range match.
5. Prefer file-read/info-disclosure; a single benign read is proof.
6. RCE: check-only; fire only on a positive check, one attempt.
7. On success: internal IP, route, DNS suffix — that is the access statement.

## Sources

- Fortinet PSIRT advisories — https://www.fortiguard.com/psirt
- CVE-2018-13379 (FortiOS SSL-VPN path traversal) — https://nvd.nist.gov/vuln/detail/CVE-2018-13379
- CVE-2023-27997 (FortiOS XORtigate) — https://nvd.nist.gov/vuln/detail/CVE-2023-27997
- CVE-2019-11510 (Pulse Secure file read) — https://nvd.nist.gov/vuln/detail/CVE-2019-11510
- CVE-2023-46805 and CVE-2024-21887 (Ivanti chain) — https://nvd.nist.gov/vuln/detail/CVE-2024-21887
- CVE-2024-3400 (PAN-OS GlobalProtect) — https://nvd.nist.gov/vuln/detail/CVE-2024-3400
- CVE-2024-0012 (PAN-OS management auth bypass) — https://nvd.nist.gov/vuln/detail/CVE-2024-0012
- CVE-2019-19781 and CVE-2023-3519 (Citrix ADC) — https://nvd.nist.gov/vuln/detail/CVE-2023-3519
- CVE-2023-4966 (CitrixBleed) — https://nvd.nist.gov/vuln/detail/CVE-2023-4966
- CVE-2024-40766 (SonicWall) — https://nvd.nist.gov/vuln/detail/CVE-2024-40766
- CVE-2024-24919 (Check Point) — https://nvd.nist.gov/vuln/detail/CVE-2024-24919
- CISA KEV catalog (which of these are exploited in the wild) — https://www.cisa.gov/known-exploited-vulnerabilities-catalog
