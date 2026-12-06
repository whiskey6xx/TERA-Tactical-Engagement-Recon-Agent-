---
type: kb
title: ADCS — certificate templates, ESC classes and safe enumeration
tags: [adcs, certificates, esc1, esc8, certipy, active-directory]
created: 2026-12-06T00:51:00-0500
---

# ADCS

Active Directory Certificate Services is an identity provider hiding in the
public-key infrastructure. A certificate issued by the enterprise CA is accepted
as authentication material by AD. When a template or CA is misconfigured, a
low-privileged user can ask the CA for a certificate that says
"administrator" and then log on as that account.

The attack is configuration, not memory corruption: no exploit binary, no
crash, and often no patch to wait for. That is why it is the highest-value AD
review after credential reuse.

## 1. The objects that matter

| object | why it matters |
|---|---|
| CA (`pKIEnrollmentService`) | the issuing authority; its flags and ACL decide what it will sign |
| Certificate template (`pKICertificateTemplate`) | EKUs, subject rules, enrollment rights and ACLs |
| Enterprise CA object (`CertificationAuthority`) | CA security descriptor and officer rights |
| NTAuth store | which CA certificates are trusted for smart-card logon |
| `pKIEnrollmentService` `cACertificate` | the CA certificate; chain of trust |

A template is dangerous when its **configuration** permits impersonation and
its **enrollment rights** include a principal the attacker controls. Both halves
must hold.

## 2. The ESC classes (the 2021 set)

The "Certified Pre-Owned" paper defined ESC1-ESC8. Later ESC9-ESC15 were added
by the community; treat the list as living and verify against the current
Certipy wiki before quoting a number.

| class | condition | result |
|---|---|---|
| **ESC1** | template allows client authentication, has "Enrollee supplies subject" (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), and low-priv enrollment rights | request a certificate with an arbitrary SAN, e.g. `administrator` |
| **ESC2** | template has "Any Purpose" EKU or no EKU | certificate can be used for client auth or as an enrollment agent |
| **ESC3** | enrollment-agent template (`Certificate Request Agent` EKU) is enrollable, and a second template permits enrollment on behalf of another user | obtain an agent certificate, then request as the target |
| **ESC4** | low-priv principal has write access to the template object (`GenericAll`, `WriteDACL`, `WriteOwner`, `GenericWrite`) | rewrite the template into ESC1, then enroll |
| **ESC5** | weak ACLs on the CA server, CA objects or the templates container | take control of the PKI, not just one template |
| **ESC6** | CA flag `EDITF_ATTRIBUTESUBJECTALTNAME2` is set | any request may carry an attacker-chosen SAN, even on a template that should not allow it |
| **ESC7** | the principal has CA officer rights (`Manage CA` / `Manage Certificates`) | approve pending requests or issue certificates directly |
| **ESC8** | HTTP enrollment endpoint (web enrollment) does not enforce Extended Protection for Authentication (EPA) | relay an NTLM authentication to the enrollment endpoint and obtain a certificate for the relayed machine/user |

ESC8 is the bridge to [ntlm-relay](ntlm-relay.md): the CA becomes the relay
target, and the output is a certificate, not a session. ESC11 is the same idea
over the RPC `ICertPassage` interface when RPC encryption is not enforced.

## 3. What a finding looks like

A template flagged ESC1 is **not** proof of domain admin. The proof is an issued
certificate whose subject/SAN is a privileged account and that can be used to
authenticate. Record the chain:

1. Template name, CA name, and the specific condition (ESC number plus the
   setting that establishes it).
2. The enrollment right that made it reachable (which group/principal).
3. Whether a certificate was requested and what identity it asserted.
4. Whether that certificate authenticated (PKINIT / Schannel) and to what.

If no certificate was requested, the finding is "template is vulnerable", with
the CA and template named. That is still a high-severity configuration finding;
it is not the same claim as "domain compromised".

## 4. Safe enumeration

`certipy find` reads LDAP and the CA's RPC interface. It does not request a
certificate. That is the read-only step:

```
certipy find -u <user>@<domain> -p '<password>' -dc-ip <dc> -stdout
```

`ad_enum(mode="adcs")` wraps the same collection and emits `adcs:esc<N>` and
`adcs:template` facts when it sees the conditions. It still requires a valid
domain credential and explicit authorization because the surrounding ADCS work
can issue certificates; the collection itself is read-only.

What to read in the output:

- **Template name** and **CA name** — the two identifiers a report needs.
- **Enrollment rights** — who can enroll: a group you control, `Domain Users`,
  `Authenticated Users`, or everyone.
- **EKU / any purpose / no EKU** — whether the certificate can authenticate.
- **Subject rules** — `Enrollee supplies subject` is the ESC1 tell.
- **CA flags** — the `EDITF_ATTRIBUTESUBJECTALTNAME2` bit for ESC6.
- **Web enrollment** endpoints and their EPA setting for ESC8.

Do not run `certipy req` "to see if it works" on a production CA. Issuance is
logged, the certificate persists, and revocation is not automatic. If the
engagement authorises a proof, request for a test principal you control, name
the certificate, and document revocation.

## 5. Using a certificate (capability)

Once a certificate is issued, two authentication routes matter:

- **PKINIT** — obtain a TGT with the certificate, then use Kerberos.
- **Schannel** — use the certificate for TLS client authentication (LDAP/S,
  RDP, IIS).

Both are capabilities, not template steps. The report should say which route
was proven and against which service. A certificate that authenticates to LDAP
but not to a DC's PKINIT may still be a directory read primitive.

## 6. Defence and detection

| control | effect |
|---|---|
| Remove `Enrollee supplies subject` unless a template genuinely needs it | closes ESC1 |
| Require manager approval for sensitive templates | adds a human gate |
| Audit template and CA ACLs; remove `WriteDacl`/`WriteOwner` from non-PKI admins | closes ESC4/ESC5 |
| Remove `EDITF_ATTRIBUTESUBJECTALTNAME2` unless required | closes ESC6 |
| Enforce EPA on AD CS HTTP endpoints; prefer HTTPS with channel binding | closes ESC8 |
| Enable certificate strong mapping / security extension | raises the bar on ESC9/ESC10 |
| Monitor certificate issuance (`4886`/`4887`) and template changes (`4899`) | detects abuse |

ADCS abuse is often *legitimate-looking* issuance. The detection that scales is
not a signature; it is a baseline of who normally enrolls for what, plus alerts
on new template ACLs, CA flag changes, and certificates with privileged SANs.

## 7. Tooling

| job | command | safe? |
|---|---|---|
| enumerate templates/CA | `certipy find -u ... -p ... -dc-ip ... -stdout` | read-only |
| TERA wrapper | `ad_enum(domain=..., dc=..., username=..., password=..., mode="adcs")` | read-only collection |
| request a certificate | `certipy req ...` | changes PKI state; needs authorisation |
| authenticate with a cert | `certipy auth -pfx ...` | uses the credential; proof step |
| relay to web enrollment | `certipy relay` / `ntlmrelayx` | ESC8; high blast |

## 8. Limits

- A vulnerable template with no enrollment right for you is not exploitable.
- A certificate for a low-privileged account is not domain admin; read the
  subject and the target service.
- ESC8 needs a coercion primitive and an EPA-misconfigured endpoint; neither is
  guaranteed.
- Patching the CA does not invalidate certificates already issued. Revocation
  and key rotation are separate actions.

## Sources

- SpecterOps, "Certified Pre-Owned" (ESC1-ESC8) —
  https://specterops.io/blog/2021/06/17/certified-pre-owned/
- Certified Pre-Owned paper (PDF) —
  https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
- Certipy wiki (current ESC reference) — https://github.com/ly4k/Certipy/wiki
- Microsoft, Active Directory Certificate Services overview —
  https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview
- MITRE ATT&CK T1649, Steal or Forge Authentication Certificates —
  https://attack.mitre.org/techniques/T1649/
