---
type: kb
title: AD attack paths — from anonymous directory to a domain path
tags: [active-directory, kerberos, bloodhound, acl, delegation, attack-path]
created: 2026-12-06T00:45:00-0500
---

# AD attack paths

Active Directory is an authorization graph wearing a directory's clothes. The
objective is rarely "root on one box"; it is **a principal that is trusted
somewhere else**. Everything below is about proving that trust, not collecting
tools.

This note is the map. The mechanics of each edge are in
[kerberos-roasting](kerberos-roasting.md), [adcs](adcs.md) and
[ntlm-relay](ntlm-relay.md). The planning-level summary is
[enterprise-identity](../techniques/enterprise-identity.md).

## 1. What a domain exposes before authentication

| port | service | pre-auth value |
|---|---|---|
| 53/tcp+udp | DNS | SRV records name the DCs: `_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.<domain>` |
| 88/tcp | Kerberos | realm name, pre-auth behaviour, user-existence oracle |
| 135/tcp | MS-RPC endpoint mapper | which RPC interfaces the host offers |
| 137-139/tcp+udp | NetBIOS | legacy name service and SMB session transport |
| 389/tcp | LDAP | anonymous `rootDSE`: `defaultNamingContext`, `dnsHostName`, `domainFunctionality` |
| 445/tcp | SMB | domain/NetBIOS name, dialect, signing requirement |
| 464/tcp | kpasswd | password-change service |
| 636/tcp | LDAPS | directory over TLS; certificate often names the domain |
| 3268/3269 | Global Catalog | forest-wide search, LDAP/LDAPS |
| 5985/5986 | WinRM | remote management once a credential exists |
| 9389/tcp | AD Web Services | the SOAP surface behind the AD PowerShell module |

The first three useful facts are: **domain name**, **DC identity**, and **SMB
signing required?** All three are obtainable without a credential on a default
configuration. Anonymous LDAP is increasingly disabled; if `rootDSE` refuses,
that is a result, not a failure.

`nmap --script ldap-rootdse` works where `ldapsearch` is not installed, and
`nxc ldap <host>` prints the domain and signing posture in one line. Record
which one answered so the finding is reproducible.

## 2. Anonymous enumeration is a budget

Without credentials the only safe questions are:

- Does null SMB/RPC answer? `rpcclient -U '' -N <dc> -c enumdomusers`
- Does anonymous LDAP answer, and what is the naming context?
- Does the domain publish more than it should through DNS or the Global Catalog?

Do not guess a base DN. Do not run a RID sweep against a production DC "to see";
it is noisy and adds nothing until you know what you are looking for. A domain
that answers null RPC with a user list has already handed you the input for a
targeted AS-REP check.

## 3. One credential changes the questions

With any valid domain user the priority order is:

1. **Password and lockout policy** — before anything that authenticates.
   `lockoutThreshold` and `lockoutObservationWindow` decide whether a single
   wrong guess is safe. A policy of 3 attempts is not an invitation.
2. **BloodHound collection** (`ad_enum`, mode `bloodhound`) — group membership,
   sessions, ACL edges, delegation, GPO links, LAPS readers, ADCS objects. It
   is a map of reachable principals, not proof of access.
3. **Kerberoast / AS-REP roast** — offline cracking; see the dedicated note.
4. **ADCS** — the most reliable configuration-driven escalation; see
   [adcs](adcs.md).
5. **Delegation and ACL abuse** — the edges BloodHound ranks highest.
6. **Classic CVEs** — version-check only unless the engagement explicitly
   authorises a state-changing exploit.

The distinction that belongs in a report: **local admin on one host** is
containment; **a domain user with a reachable ACL edge to Domain Admin** is a
domain finding. Say which one was proven, with the output that proves it.

## 4. The edges worth naming

| edge | where it lives | what it gives |
|---|---|---|
| `GenericAll` / `GenericWrite` | user, group, computer, GPO | reset a password, add a member, write an SPN, rewrite a logon script |
| `WriteDACL` | object security descriptor | grant yourself any of the above |
| `WriteOwner` | object owner | take the object, then rewrite its DACL |
| `ForceChangePassword` | user object | set a new password without knowing the old one |
| `AddMember` | group object | join a privileged group |
| `AllExtendedRights` | user/computer | includes password reset and, on the domain object, replication rights |
| DCSync (`DS-Replication-Get-Changes*`) | domain object | request password hashes as a DC would |
| `msDS-AllowedToActOnBehalfOfOtherIdentity` | computer object | resource-based constrained delegation |
| `msDS-KeyCredentialLink` | user/computer | shadow credentials (certificate-based logon) |
| `ms-Mcs-AdmPwd` / `msLAPS-Password` | computer object | local administrator password, if readable |

Two practical cautions:

- **Writing an SPN or a key credential is a change.** It can be reverted, but it
  is still persistence-shaped and needs explicit authorisation. Prefer a
  read-only path to the same proof.
- **DCSync is not a "check".** It reads password material. Its blast radius is
  the credibility of the engagement, not just the target.

## 5. Delegation in one page

- **Unconstrained**: a service trusted for delegation can impersonate any user
  to any service. Compromise of that host plus coercion of a DC is a domain
  path; the coercion is the noisy part.
- **Constrained**: the account may delegate only to named SPNs. Look for
  `msDS-AllowedToDelegateTo` and whether protocol transition is allowed.
- **Resource-based constrained delegation (RBCD)**: the *target* computer
  decides who may impersonate to it via
  `msDS-AllowedToActOnBehalfOfOtherIdentity`. Write access to that attribute is
  the edge; `ms-DS-MachineAccountQuota` often supplies the attacker-controlled
  computer account.

## 6. Trusts and the forest boundary

A parent/child trust is not a free jump: SID filtering and selective
authentication decide what crosses. A forest trust with SID filtering disabled
is a finding. Enumerate trusts read-only (`nltest /domain_trusts` from a Windows
host you control, or the trust objects in LDAP), then treat the other side as a
separate engagement until scope says otherwise.

## 7. CVEs: check the version, not the exploit

| CVE | shape | why it is not a template step |
|---|---|---|
| CVE-2020-1472 (Zerologon) | Netlogon crypto flaw | resets a machine account password; can break replication |
| CVE-2021-42278 + CVE-2021-42287 (noPac) | sAMAccountName spoofing | noisy, and the exploit changes account state |
| CVE-2021-34527 (PrintNightmare) | spooler/driver load | can destabilise the print stack |
| CVE-2022-26923 (Certifried) | machine-account certificate mapping | patched; certificate issuance still persists access |

For all four, the safe contribution is a **version and patch determination**
plus a finding. Firing the exploit is an operator decision with a documented
rollback, not an autonomous step.

## 8. Tooling and safe checks

| job | tool | safe default |
|---|---|---|
| port and service facts | `net_scan depth=services` | one target, no `--script` beyond banners |
| SMB posture | `smb_enum` | quick mode, null/guest only |
| LDAP rootDSE | `service_probe port=389`, nmap `ldap-rootdse` | base search only |
| directory graph | `ad_enum mode=bloodhound` | needs a credential; collection only |
| ADCS templates | `ad_enum mode=adcs`, `certipy find` | read-only; does not request a certificate |
| Kerberos roast | `impacket-GetNPUsers`/`GetUserSPNs` | request only; crack offline |
| proof | `validate_access` | one principal, one host, one vector |

Rules that keep the engagement defensible: no spraying, no account-state
changes without approval, no DCSync or certificate request as a "test", and no
Credential dump left on disk. If a check cannot be made read-only, the finding
is "the condition exists", with the evidence that established it.

## Sources

- Microsoft, Active Directory Domain Services overview —
  https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview
- Microsoft, Kerberos authentication overview —
  https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview
- BloodHound documentation — https://bloodhound.readthedocs.io/
- MITRE ATT&CK T1087.002, Domain Account —
  https://attack.mitre.org/techniques/T1087/002/
- MITRE ATT&CK T1484, Domain or Tenant Policy Modification —
  https://attack.mitre.org/techniques/T1484/
- CVE-2020-1472 — https://nvd.nist.gov/vuln/detail/CVE-2020-1472
- CVE-2021-42278 — https://nvd.nist.gov/vuln/detail/CVE-2021-42278
- CVE-2021-34527 — https://nvd.nist.gov/vuln/detail/CVE-2021-34527
- CVE-2022-26923 — https://nvd.nist.gov/vuln/detail/CVE-2022-26923
