---
type: kb
title: NTLM relay and coercion — prerequisites, not commands
tags: [ntlm, relay, coercion, smb-signing, ldap-signing, pass-the-hash]
created: 2026-12-06T00:53:00-0500
---

# NTLM relay and coercion

NTLM is a challenge/response protocol. The server sends a challenge, the client
returns a response derived from its password hash, and the server validates it.
An attacker who can sit in the middle does not need to crack the response: they
can **forward** it to another service that accepts the same identity. That is
relay.

Relay is an authorization trick, not a memory exploit. It succeeds only when a
set of independent conditions line up, and the most useful thing a planner can
do is check those conditions rather than run a relay.

## 1. What the attacker needs

1. **A victim authentication** to the attacker (via name-resolution poisoning
   or coercion), or any captured NTLM negotiation.
2. **A target service** that accepts NTLM and does not require integrity
   protection on the authentication.
3. **An identity with rights** on that target. Relay gives you the victim's
   authorization, not the attacker's.
4. **A usable protocol path** — SMB, LDAP, HTTP, MSSQL, RPC — and the target's
   protections must not block the relayed session.

If any one is missing, the relay fails. That is why "SMB signing is off" alone
is a lead, not a finding.

## 2. The protection matrix

| target | relay succeeds when | blocked by |
|---|---|---|
| SMB | server does not require SMB signing | SMB signing required |
| LDAP | LDAP signing not required and channel binding not enforced | LDAP signing + EPA/channel binding |
| HTTP (ADCS web enrollment) | Extended Protection for Authentication (EPA) not enforced | EPA, HTTPS with channel binding |
| HTTP (other IIS/Exchange) | EPA off and NTLM accepted | EPA, Kerberos-only auth |
| MSSQL | rarely; TDS signing/encryption and the login's rights decide | forced encryption, signing, low-priv login |
| RPC (ICertPassage, ESC11) | RPC privacy/encryption not enforced | RPC encryption |

Windows defaults move. Recent Windows client/server releases have stricter SMB
signing defaults than older ones, and LDAP signing/channel binding is commonly
enforced in hardened domains. **Measure the exact listener** with `nxc smb`,
`nmap --script smb2-security-mode`, or the LDAP banner; do not quote a default.

## 3. Coercion

Poisoning waits for a victim to mis-resolve a name. Coercion makes the victim
authenticate on demand:

| primitive | protocol | notes |
|---|---|---|
| PetitPotam | MS-EFSRPC | the original LSA spoofing issue was assigned CVE-2021-36942; patched in current builds, still useful against unpatched hosts |
| PrinterBug | MS-RPCE / spoolss | spooler service must be running; often disabled on DCs now |
| DFSCoerce | MS-DFSNM | DFS namespace service |
| ShadowCoerce | MS-FSRVP | file-server VSS agent |

These are **noisy** and can affect service stability. They are also
authenticated in most current variants; an unauthenticated coercion is a
vulnerability finding, not a default assumption.

Name-resolution poisoning (LLMNR/NBT-NS/mDNS) is the other half: it is a
capture technique that becomes a relay when the captured authentication is
forwarded. Responder and `mitm6` are the common tools; both are loud in defender
telemetry and can break name resolution on a production segment.

## 4. The relay target of choice

AD CS HTTP enrollment is the classic relay target because the output is a
certificate. If the endpoint does not enforce EPA, a relayed machine or user
authentication can enroll a certificate for that identity; the certificate then
authenticates. That is ESC8 in [adcs](adcs.md).

LDAP relay is the other high-value path: a relayed domain-controller or
privileged machine account can write directory objects (for example, configure
resource-based constrained delegation). The exact impact depends on the relayed
identity and the target's LDAP protections; do not claim domain admin from a
successful bind alone.

## 5. Capture versus crack versus relay

| outcome | what you have | what it proves |
|---|---|---|
| NetNTLMv2 capture | challenge/response | a credential was exposed; crackable offline, perhaps |
| cracked NetNTLMv2 | plaintext password | a password, if it is still valid |
| relayed session | an authenticated session as the victim | access to *that* target with *that* identity |
| NT hash (pass-the-hash) | the hash itself | authentication as the user over NTLM, without cracking |

**Pass-the-hash is a capability, not a template action.** An NT hash can be
used in place of a password by tools that speak NTLM (SMB, WMI, some LDAP
paths). It does not require cracking and it is not blocked by password length;
it is blocked by controls that remove NTLM or protect the credential material
(Protected Users, credential isolation, disabling NTLM where possible). The
report should name the hash source and the host where it was used; a hash that
was never used is `observed`, not `verified`.

## 6. What to check before planning a relay

- SMB signing **required** on the intended target? (`nxc smb`, nmap
  `smb2-security-mode`.)
- LDAP signing and channel binding enforced? (LDAP banner, `nxc ldap`, Windows
  policy.)
- AD CS web enrollment present, and EPA off? (`certipy find`; HTTP response
  headers; do not relay to test.)
- A coercion primitive available and the service running?
- The victim identity has rights on the target, and the target is in scope?
- Is the network flat enough for poisoning, and is that authorised?

If the answer to any is unknown, the honest state is "relay candidate", not
"relay works".

## 7. Defence and detection

| control | effect |
|---|---|
| Require SMB signing on servers and clients | removes SMB relay |
| Require LDAP signing and channel binding | removes LDAP relay |
| Enforce EPA on IIS/ADCS/Exchange | removes HTTP relay |
| Disable LLMNR/NBT-NS/mDNS where not needed | removes the poisoning surface |
| Disable NTLM where the estate allows; audit remaining use | shrinks the whole class |
| Protected Users for privileged accounts | blocks NTLM authentication for those accounts |
| Tier admins; separate admin accounts | limits what a relayed identity can reach |
| Monitor authentication anomalies, spooler/EFSRPC calls, and certificate issuance | detects coercion and ESC8 |

The defender's advantage is that relay requires the *absence* of a control.
Inventory which controls are missing; that is the finding, before any packet is
relayed.

## 8. Tooling

| job | tool | caution |
|---|---|---|
| signing posture | `nxc smb`, `nmap --script smb2-security-mode` | read-only |
| LDAP posture | `nxc ldap`, LDAP banner | read-only |
| capture | Responder | noisy; authorisation required |
| DHCPv6/DNS takeover | `mitm6` | can disrupt name resolution |
| relay | `ntlmrelayx` | high blast; not a template action |
| coercion | PetitPotam/PrinterBug/DFSCoerce | can destabilise services |
| ADCS relay target | `certipy relay` | ESC8; issues a certificate |

## Sources

- MITRE ATT&CK T1557.001, Name Resolution Poisoning and SMB Relay —
  https://attack.mitre.org/techniques/T1557/001/
- Microsoft, NTLM overview —
  https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview
- Microsoft, [MS-NLMP] NTLM Authentication Protocol —
  https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4
- MITRE ATT&CK T1550.002, Pass the Hash —
  https://attack.mitre.org/techniques/T1550/002/
- PetitPotam — https://github.com/topotam/PetitPotam
- Responder — https://github.com/lgandx/Responder
- mitm6 — https://github.com/dirkjanm/mitm6
- HackTricks, NTLM —
  https://hacktricks.wiki/en/windows-hardening/ntlm/
