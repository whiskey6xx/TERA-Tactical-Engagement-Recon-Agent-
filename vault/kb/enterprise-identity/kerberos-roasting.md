---
type: kb
title: Kerberos roasting — AS-REP, Kerberoast and the offline crack
tags: [kerberos, asrep, kerberoast, hashcat, active-directory]
created: 2026-12-06T00:49:00-0500
---

# Kerberos roasting

Kerberos tickets are encrypted with keys derived from account passwords. That
single design fact produces the quietest credential attacks in an AD estate:
ask the KDC for a ticket, take it offline, and crack it where the target cannot
see you. **Neither roast needs a password to start; both need something else.**

## 1. The exchange in five lines

1. Client sends `AS-REQ` for a **TGT** to the KDC (port 88).
2. KDC returns `AS-REP`; the TGT is encrypted with the `krbtgt` key. If
   pre-authentication is required, the client must first prove it knows its own
   password by encrypting a timestamp.
3. Client presents the TGT in a `TGS-REQ` for a **service ticket** (TGS) for an
   SPN.
4. KDC returns a TGS encrypted with the **service account's** key.
5. Client presents the TGS to the service.

The attacker's opportunity is in the parts encrypted with a *user or service
account key*. Pre-authentication is the guard on step 2; disabling it for an
account is what makes AS-REP roasting possible.

## 2. AS-REP roasting

**Condition:** the account has "Do not require Kerberos pre-authentication"
(`userAccountControl` bit `DONT_REQ_PREAUTH`, `0x400000`).

**What you need:** the realm and a username list. No password, no valid
credential. The KDC answers an `AS-REQ` for that user with an AS-REP whose
encrypted part is crackable offline.

**What the hash looks like:** `$krb5asrep$23$...` for RC4-HMAC. Hashcat mode
**18200**. AES variants exist and use different, slower modes; TERA's
`hash_crack` selects 18200 from the prefix.

**Reality check:** you cannot roast a user you cannot name. User enumeration
comes from LDAP, null RPC/SAMR, a share, or an email directory. If anonymous
enumeration is closed, AS-REP roasting waits until you have a credential or a
list.

## 3. Kerberoasting

**Condition:** a service account has an SPN, and you hold **any valid domain
user** (or a machine account) that can request a TGS for it.

**What you get:** a TGS encrypted with the service account's key. The KDC hands
it out because that is its job; the service is never contacted. Crack it
offline.

**Format and mode:** `$krb5tgs$23$...` for RC4-HMAC, hashcat mode **13100**.
AES TGS tickets are slower to crack and use separate modes. RC4 is a finding in
itself: a domain that still issues RC4 service tickets gives an attacker a much
cheaper crack.

**Target selection:** service accounts are often over-privileged, long-lived,
and shared between applications. An SPN on a normal user account is a lead; an
SPN on an account in a privileged group is a path. `GetUserSPNs` lists the
candidates without requesting tickets.

## 4. Targeted Kerberoast and AS-REP

Both have a write-side variant:

- **Targeted Kerberoast:** if you can write `servicePrincipalName` on a user,
  set a temporary SPN, request a TGS, then remove it. This is an object
  modification and must be authorised and reverted.
- **Targeted AS-REP:** if you can write `userAccountControl`, clear the
  pre-auth bit, request the AS-REP, then restore it. Same caution, plus a real
  availability risk if the change is not reverted.

The read-only roasts need no writes. Prefer them. A write that persists is
indistinguishable from an attacker's persistence to a defender, and it is
outside the "prove, do not break" boundary.

## 5. Cracking practice

- **Wordlist first, rules second.** `hash_crack` uses a small list by default;
  a real service-account password may need a larger list or rules. Offline
  cracking is not detectable, but it is also not free: budget CPU time.
- **RC4 before AES.** Request RC4 where the domain allows it; the crack is
  orders of magnitude cheaper.
- **A cracked password is not yet access.** Validate it with `validate_access`
  against one host and one vector before treating it as a credential.
- **A ticket is not a password.** A TGT/TGS can be used directly (pass-the-
  ticket) without cracking; that is a separate capability. Record which one you
  have, because the remediation differs: password reset does not invalidate a
  forged or stolen ticket until the relevant keys are rotated.

## 6. Detection and defence

| control | effect |
|---|---|
| Require pre-authentication for all accounts | removes AS-REP roasting; audit the `DONT_REQ_PREAUTH` flag |
| Strong, unique service-account passwords (gMSA) | makes Kerberoast cracks impractical |
| Remove unnecessary SPNs; least privilege for service accounts | shrinks the target set |
| Disable RC4 where compatibility allows | removes the cheap crack |
| Monitor `4769` (TGS request) volume and RC4 etype | Kerberoasting is a burst of TGS requests for many SPNs |
| Monitor `4768` for accounts with pre-auth disabled | AS-REP requests stand out |
| Rotate `krbtgt` twice after a suspected compromise | invalidates forged TGTs, not cracked service passwords |

Kerberoasting is not "noisy" in the packet sense — a handful of TGS requests is
normal — but it is anomalous in *volume and diversity* of SPNs from one
principal. Defenders who only look for exploit traffic miss it.

## 7. Tooling

| job | command | notes |
|---|---|---|
| list SPN accounts | `impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc>` | no ticket requested |
| request TGS | add `-request` | writes `$krb5tgs$` hashes |
| AS-REP candidates | `impacket-GetNPUsers <domain>/ -dc-ip <dc> -usersfile users.txt -no-pass -request` | needs a user list |
| crack | `hash_crack(hash, mode="18200")` / `mode="13100"` | auto-detects from prefix |
| domain/DC discovery | `nxc smb <host>`, `nmap --script ldap-rootdse` | pre-auth |
| graph context | `ad_enum mode=bloodhound` | needs a credential |

`impacket-GetNPUsers`/`GetUserSPNs` are installed as console scripts in the
Kali container used by TERA; the `impacket-` prefix avoids the older
`/usr/share/doc/.../examples/` path assumptions.

## 8. Limits worth stating in a report

- A strong service-account password yields **no crack**. The finding is then
  "Kerberoastable SPN exists", not "credential compromised".
- AS-REP roasting requires a roastable account *and* its name.
- A cracked password may be stale, restricted by logon hours, or useless
  outside its tier. Validate before claiming access.
- Roasting does not bypass lockout because it never guesses online; the
  cracking is offline. Do not confuse it with spraying.

## Sources

- harmj0y, "Roasting AS-REPs" —
  https://blog.harmj0y.net/activedirectory/roasting-as-reps/
- MITRE ATT&CK T1558.003, Kerberoasting —
  https://attack.mitre.org/techniques/T1558/003/
- MITRE ATT&CK T1558.004, AS-REP Roasting —
  https://attack.mitre.org/techniques/T1558/004/
- RFC 4120, The Kerberos Network Authentication Service (V5) —
  https://www.rfc-editor.org/rfc/rfc4120
- Microsoft, Kerberos authentication overview —
  https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview
- HackTricks, Pentesting Kerberos 88 —
  https://hacktricks.wiki/en/network-services-pentesting/pentesting-kerberos-88/
