---
name: attack-identity-smb-file-server
phase: attack
description: SMB and file-server flow from signing and shares to one validated credential and read-only post-access
requires: [service:smb]
tools: [smb_enum, validate_access, win_exec, exploit_search, vuln_scan]
noise: medium
blast_radius: low
---

# SMB / file server

SMB is the most common enterprise surface and the easiest to over-test. The
order is: **signing, shares, content, one credential, post-access**. Any write
to a share is a separate, authorised decision.

## Decision tree

```
445 open?
├── signing required?
│   ├── yes -> relay is not the path; focus on shares and credentials
│   └── no  -> note relay candidate; do not relay without a coercion and scope
├── null/guest share list?
│   ├── yes -> list roots read-only, record sensitive files, stop before writing
│   └── no  -> need a credential
└── credential?
    ├── validate_access(vector="smb") -> access:user or access:admin
    ├── win_exec("whoami /priv")      -> token privileges
    └── no credential -> record dead end; look for one elsewhere
```

## Steps

1. **Negotiate, do not authenticate.**
   `smb_enum(target, mode="quick")`; `nxc smb <host>`; nmap
   `smb2-security-mode,smb2-capabilities`. Record dialect, domain and signing.
2. **Shares.** `smbclient -L //<host>/ -N -m SMB2` and `-U 'guest%'`. A share
   list is not read access; test one root listing per share, read-only.
3. **Content, read-only.** `smbclient //<host>/<share>` then `ls`. Look for
   backups, scripts, configs, keys, database dumps. Record the exact path that
   proves sensitivity; do not download the estate.
4. **One credential.** `validate_access(host=<host>, principal=..., secret=...,
   vector="smb", domain=...)`. On success TERA promotes the credential; the
   attack-path ladder advances.
5. **Post-access.** `win_exec(target=<host>, command="whoami /priv")`,
   `net localgroup administrators`, `cmdkey /list`. Use the vault credential;
   do not paste a password into a template.
6. **Version context only.** `exploit_search("smb windows")` and
   `vuln_scan` are candidate generators. An SMB CVE that changes service state
   is checked by version, not fired.

## Relay is a separate decision

Signing off is a **precondition**, not a finding. Relay also needs a victim
authentication, a coercion primitive, and a target that accepts the relayed
identity. If those are not all established, the finding is "SMB signing not
required on <host>". See `vault/kb/enterprise-identity/ntlm-relay.md`.

## Success signals

- Signing requirement and dialect recorded from the negotiate.
- Share names and one read-only directory listing per readable share.
- A credential validated against one host over SMB, with the server OS/dialect
  in the output.
- Local admin or a token privilege proven with `whoami /priv` or `net
  localgroup administrators`.
- A specific sensitive file path (not a whole share) as evidence.

## Boundaries

- No share writes, no file deletion, no ACL changes, no `-c` command execution
  through `smbclient`.
- No SMB password spraying: domain lockout is shared across services.
- No relay, poisoning or coercion against production without explicit
  authorisation and a rollback plan.
- Exploit candidates are not exploits. PrintNightmare-class actions can
  destabilise the print stack and are out of scope for this flow.

## References

- SMB and NetBIOS — `vault/kb/enterprise-identity/smb-netbios.md`
- NTLM relay — `vault/kb/enterprise-identity/ntlm-relay.md`
- Microsoft SMB signing —
  https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- HackTricks SMB —
  https://hacktricks.wiki/network-services-pentesting/pentesting-smb/
