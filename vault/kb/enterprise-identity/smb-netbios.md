---
type: kb
title: SMB and NetBIOS — signing, shares, null sessions and what they prove
tags: [smb, netbios, llmnr, signing, shares, relay]
created: 2026-12-06T00:47:00-0500
---

# SMB and NetBIOS

SMB is the file, print, RPC and named-pipe transport of a Windows estate. A
misread SMB result sends the rest of an engagement down the wrong branch, so
this note is about **what each answer means** rather than a command dump.

## 1. Ports and dialects

| port | transport | notes |
|---|---|---|
| 139/tcp | SMB over NetBIOS Session Service | legacy; still seen on older servers and appliances |
| 445/tcp | SMB directly over TCP | the modern surface; `microsoft-ds` |
| 137/udp | NetBIOS Name Service | name registration/resolution; the NBT-NS poisoning surface |
| 138/udp | NetBIOS Datagram Service | legacy datagram/browse traffic |
| 443/udp | SMB over QUIC | SMB 3.1.1 inside TLS; a closed 445 does not rule SMB out |

SMB1 is the old dialect and should be treated as a finding, not a convenience.
SMB2/SMB3 carry signing and encryption. `smbclient -m SMB2` and nmap
`smb2-capabilities` tell you what actually negotiated.

## 2. Signing is the relay decision

SMB signing puts a keyed signature over each message. **If the server does not
require signing, an attacker who can relay a victim's NTLM authentication to
that server can act as the victim without cracking anything.** That is why
`smb:signing_off` matters more than the SMB version.

Read it from the negotiate, before authentication:

- `nxc smb <host>` prints `signing:True/False`.
- `nmap -p445 --script smb2-security-mode` prints "signing enabled and
  required" vs "enabled but not required".
- `smb_enum` returns a signing line and the share list.

Do not over-read the answer. Signing policy can differ per server and per
dialect, and recent Windows client/server releases have stricter defaults
(Windows 11 24H2 Enterprise/Pro/Education require both inbound and outbound
signing; Windows Server 2025 requires outbound signing). Verify the exact
listener in scope rather than quoting a default.

## 3. Null and guest sessions

A **null session** is an anonymous SMB logon (`-N`, `-U ''`). A **guest
session** maps to the Guest account. Both are restricted by policy on modern
Windows, but appliances and NAS boxes still expose them.

What each result means:

| result | meaning | next step |
|---|---|---|
| share list returned, no auth | anonymous/guest read of the share list | test read access to named shares, do not assume write |
| `STATUS_ACCESS_DENIED` on `IPC$` | anonymous RPC blocked | stop; use a credential |
| `STATUS_LOGON_FAILURE` | guest disabled or bad guest mapping | record; do not retry |
| user/group list from `rpcclient` | SAMR allowed anonymous | record as a directory exposure |
| no answer at all | SMB filtered or host down | confirm with a TCP connect |

`IPC$` is the named-pipe share behind RPC. Readable `SYSVOL` and `NETLOGON`
are normal for authenticated domain users, not an anonymous finding; they
become interesting when they contain scripts, `cpassword` values from legacy
Group Policy Preferences, or deployment credentials.

## 4. Reading shares without breaking them

Listing a share is read-only. Writing a test file, changing an ACL, or opening a
file with a macro is not, and can destroy evidence or trigger AV. Useful
read-only checks:

- Share names, comments and whether the listing is anonymous.
- Directory listings at the root; then one level down if the root is empty.
- File names that suggest backups, scripts, configs, keys or database dumps.
- `smbclient` `ls`, `smbmap -r`, or the TERA `smb_enum` output.

A readable share is a finding only when it contains something sensitive. A
share name by itself is a lead. Record the path and the exact file that proves
the exposure.

## 5. NetBIOS, LLMNR and mDNS

These are name-resolution fallbacks, not SMB itself:

- **NBT-NS** (137/udp): NetBIOS name service.
- **LLMNR** (5355/udp): link-local multicast name resolution.
- **mDNS** (5353/udp): `.local` resolution.

When DNS fails, a Windows host may ask one of these, and any host on the link
can answer. Responding with the attacker's address turns the victim's next SMB
connection into an authentication attempt to the attacker. That is the
**capture** half; the **relay** half is [ntlm-relay](ntlm-relay.md).

Safe network-side check: confirm whether the protocols are in use and whether
the segment is flat enough for poisoning to matter. Do not run poisoning on a
production segment without explicit authorisation; it is noisy, it can break
name resolution, and it is easy to attribute.

## 6. SMB enumeration ladder

1. **Presence** — TCP 445 (and 139) open.
2. **Negotiate** — dialect, NetBIOS/domain name, signing required?
3. **Null/guest** — share list, `IPC$`, SAMR.
4. **Share content** — read-only listing of the shares that answered.
5. **Credentialed view** — only with a credential that has been validated;
   effective access is the intersection of share permissions and NTFS ACLs.
6. **Relay viability** — signing off plus a coercion primitive; see the relay
   note. Do not test by relaying against production.

## 7. Common misreads

- **"Signing is enabled" is not "signing is required."** Relay depends on
  required.
- **A share listing is not read access.** Test the specific file, not the
  directory name.
- **`STATUS_ACCESS_DENIED` is evidence of existence.** A hidden share can be
  distinguished from a missing one by the error, though servers may normalise
  it.
- **SMB1 disabled is not "SMB hardened".** SMB2/3 signing and NTLM restrictions
  are separate settings.
- **A NAS is not a domain controller.** It may speak SMB, LDAP and Kerberos and
  still be a Synology/QNAP appliance with its own auth model.

## 8. Tooling and ports

| job | command | safe? |
|---|---|---|
| dialect/signing | `nxc smb <host>`, `nmap --script smb2-security-mode,smb2-capabilities` | yes, pre-auth |
| OS/domain hint | `nmap --script smb-os-discovery` | yes |
| share list | `smbclient -L //<host>/ -N -m SMB2` | yes, may be denied |
| null RPC | `rpcclient -U '' -N <host> -c enumdomusers` | read-only, noisy-ish |
| TERA enumeration | `smb_enum(target, mode="quick")` | yes |
| deep enumeration | `smb_enum(target, mode="full")` | more noise |
| relay evidence | `nxc smb <host> --gen-relay-list` | writes a local file only |

Ports worth scanning with SMB: 139, 445; adjacent identity ports 53, 88, 135,
389, 464, 636, 3268, 3269. SMB alone does not tell you whether the host is a
workstation, a member server or a DC; the identity surface does.

## Sources

- Microsoft, Control SMB signing behavior —
  https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- Microsoft, SMB security hardening —
  https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- Microsoft, Overview of file sharing using SMB 3 —
  https://learn.microsoft.com/en-us/windows-server/storage/file-server/file-server-smb-overview
- HackTricks, 139/445 Pentesting SMB —
  https://hacktricks.wiki/network-services-pentesting/pentesting-smb/
- MITRE ATT&CK T1557.001, Name Resolution Poisoning and SMB Relay —
  https://attack.mitre.org/techniques/T1557/001/
- MITRE ATT&CK T1021.002, SMB/Windows Admin Shares —
  https://attack.mitre.org/techniques/T1021/002/
