---
type: kb
title: Enterprise identity — AD, SMB, Kerberos, NTLM relay, ADCS at planning level
tags: [active-directory, kerberos, ntlm, smb, adcs, relay]
created: 2026-12-06T00:36:55-0500
---

# Enterprise identity

On a Windows network the objective is almost never "root on a box". It is **a
credential that is accepted somewhere else**. The 2015 Ukraine grid intrusion,
the Bangladesh Bank heist and the Target breach all followed the same shape:
steal or reuse a credential, then walk. That is why this note is about identity
first and exploitation second.

Scope discipline: this is planning-level. Every action below has a detection
signal, and several have availability risk. Record evidence; do not persist.

## 1. Map the domain before touching a host

Unauthenticated, low-noise, and highly informative:

| probe | what it yields |
|---|---|
| DNS SRV: `_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp` | domain name, DC list |
| LDAP 389 `rootDSE` anonymous read | `defaultNamingContext`, `dnsHostName`, `domainFunctionality`, `namingContexts` |
| SMB 445 negotiate | NetBIOS domain, dialect, **signing required?** |
| Kerberos 88 pre-auth error | user existence (`KDC_ERR_C_PRINCIPAL_UNKNOWN` vs pre-auth required) |
| NTP offset | >5 min skew breaks Kerberos; measure before blaming a credential |
| 3268 (global catalog), 5985 (WinRM), 3389 (RDP) | access paths once you hold a credential |

RootDSE anonymous read is still enabled on many domains and costs one packet.
Domain functional level tells you which escalation classes are even possible.

## 2. One credential changes everything

With any valid domain user, the priority order is:

1. **Password policy** — lockout threshold and observation window. Read it
   *before* any spray, not after.
2. **BloodHound collection** (`ad_enum`) — ACL edges, sessions, delegation,
   GPO, LAPS. This is the map of "what this credential can reach".
3. **Kerberoasting** — request TGS for accounts with SPNs, crack offline. No
   traffic to the target after the request; RC4 tickets crack fastest.
4. **AS-REP roasting** — accounts with "do not require Kerberos
   pre-authentication" return an encrypted blob crackable offline.
5. **ADCS** — the most reliable domain escalation of the last five years
   (below).
6. **Delegation** — unconstrained (coerce a DC), constrained, RBCD.

The distinction that matters for reporting: a **local admin** on one host is
containment; a **domain user with an ACL path to Domain Admin** is a domain
finding. Name which one you proved.

## 3. Kerberos, in the five facts a planner needs

- A **TGT** proves identity to the KDC; a **TGS** proves it to a service. Both
  are encrypted with keys derived from the account's password — which is why
  tickets can be cracked offline.
- **RC4 (etype 23)** tickets are crackable orders of magnitude faster than AES.
  A domain that still issues RC4 is a finding.
- **Clock skew**: default tolerance is 5 minutes. Skew produces
  `KRB_AP_ERR_SKEW`, which looks like a wrong password.
- **SPN scanning** finds service accounts; service accounts are often
  over-privileged and rarely rotated.
- **Pre-auth** is the difference between AS-REP roastable and not.

## 4. NTLM and relay

NTLM is challenge/response (MS-NLMP). The capture (`NetNTLMv2`) is crackable
offline, but the higher-value use is **relay**: forward the authentication to
another service instead of cracking it.

Relay works only where the target does not require integrity:

| target service | relay works when | blocked by |
|---|---|---|
| SMB | signing **not required** | SMB signing; default-on for recent Windows client/server builds |
| LDAP | signing not required, channel binding off | LDAP signing + EPA |
| HTTP (ADCS web enrollment) | EPA off | Extended Protection |
| MSSQL | rarely; usually negotiated signing | — |

Two things must both hold: a **coercion** primitive to make a machine
authenticate to you, and a **target** that accepts the relayed identity. Neither
alone is an attack.

Coercion families (planning level, all noisy): `PetitPotam` (MS-EFSRPC,
CVE-2021-36942), `PrinterBug` (spooler), `DFSCoerce`. The relay target of choice
is ADCS HTTP enrollment.

Also: LLMNR/NBT-NS/mDNS poisoning turns any failed name resolution into a
credential capture. On a modern network it is common and loud in defender
telemetry. Do not run it blindly on a production segment.

## 5. ADCS: the misconfiguration class

ADCS is attractive because the misconfiguration is *configuration*, not a
memory bug: no exploit binary, no crash risk.

| class | condition | outcome |
|---|---|---|
| **ESC1** | template allows requester-supplied subject **and** client-auth EKU **and** enroll rights for a low-priv user | request a cert as `administrator` |
| **ESC2** | any-purpose EKU / no EKU | cert usable for client auth |
| **ESC3** | enrollment agent template misconfigured | enroll on behalf of another user |
| **ESC4** | low-priv write access to a template object | rewrite the template into ESC1 |
| **ESC6** | `EDITF_ATTRIBUTESUBJECTALTNAME2` set on the CA | SAN injection on any template |
| **ESC8** | HTTP enrollment endpoint without EPA | NTLM relay to `/certsrv` → cert for the relayed machine/user |

The tell is `adcs:esc` / `adcs:template` facts from `ad_enum`. ESC8 is the one
that chains with coercion, and it is also the one most often left unhardened.

## 6. Domain escalation classics — and their blast radius

| CVE | what it is | risk to run |
|---|---|---|
| CVE-2020-1472 (Zerologon) | Netlogon crypto flaw → DC machine account reset | **availability**: resets the DC account password; can break replication |
| CVE-2021-42278 + CVE-2021-42287 (noPac) | sAMAccountName spoofing → DA | high noise, low crash risk |
| CVE-2021-34527 (PrintNightmare) | spooler RCE / driver load | can destabilise the print stack |
| CVE-2021-36942 (PetitPotam) | EFSRPC coercion | used as a relay primitive, not an exploit |

Zerologon in particular must never be fired "to check". Its check is a version
and patch-level determination, not a packet that changes a password. Anything
that changes a machine account, a password, or a service state is a
configuration change and requires explicit authorization beyond scope.

## 7. What proves what

| claim | proof | not proof |
|---|---|---|
| valid domain credential | LDAP bind / `whoami` output with domain name | a 200 from a login page |
| local admin on a host | service creation or SAM read succeeds | a share listing |
| domain admin | DCSync rights exercise, or DA group membership read | a Kerberoastable SPN |
| ADCS escalation | issued certificate with `administrator` SAN, usable for auth | template flagged ESC1 |
| relay successful | authenticated session as the relayed machine/user | captured NetNTLMv2 hash |

Record hashes and tickets as `credential:verified` only after a *use* proves
them. A captured hash that has never been cracked or relayed is `observed`.

## 8. Do this next

1. DNS SRV → domain + DC. RootDSE anonymous read.
2. SMB negotiate: domain name, signing required.
3. Kerberos pre-auth probe: user enumeration only if the objective needs it.
4. No credential? Stop and look for one elsewhere (config backups, shares,
   printer address books, VPN profiles) before touching AD exploitation.
5. Credential? Password policy first, then BloodHound.
6. Rank paths by noise and blast radius: ADCS misconfig > Kerberoast >
   delegation > CVE.
7. Any CVE that changes account state → check version only, report, do not fire.

## 9. Honest limits

- BloodHound output is a *graph*, not access. It ranks paths.
- Kerberoast success depends on password strength; a strong service account
  yields nothing and costs noise.
- Relay requires a coercion primitive you may not have.
- Most real intrusions use valid credentials from somewhere else (Target's HVAC
  vendor, Ukraine's VPN account). If the network has no credential to steal,
  the AD path may be the wrong branch entirely.

## Sources

- RFC 4120, Kerberos V5 — https://www.rfc-editor.org/rfc/rfc4120
- Microsoft MS-NLMP (NTLM) — https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4
- Microsoft, SMB signing defaults — https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- SpecterOps, "Certified Pre-Owned" (ADCS ESC1–ESC8) — https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
- CVE-2020-1472 Zerologon — https://nvd.nist.gov/vuln/detail/CVE-2020-1472
- CVE-2021-42278 / CVE-2021-42287 noPac — https://nvd.nist.gov/vuln/detail/CVE-2021-42278
- CVE-2021-34527 PrintNightmare — https://nvd.nist.gov/vuln/detail/CVE-2021-34527
- CVE-2021-36942 PetitPotam — https://nvd.nist.gov/vuln/detail/CVE-2021-36942
- MITRE ATT&CK T1558, Steal or Forge Kerberos Tickets — https://attack.mitre.org/techniques/T1558/
- MITRE ATT&CK T1557, Adversary-in-the-Middle — https://attack.mitre.org/techniques/T1557/
- MITRE ATT&CK T1552, Unsecured Credentials — https://attack.mitre.org/techniques/T1552/
- Local: `docs/RESEARCH-AGENTS-AND-HACKS.md` (Morris trust files, Target, Ukraine, Bangladesh Bank)
