# Target class: Windows endpoints

Workstations and member servers in a Windows estate.

## How it identifies itself

| signal | meaning |
|---|---|
| 445/tcp open | SMB; `smb_enum` reports signing and shares |
| 3389/tcp open | RDP |
| 5985 / 5986 | WinRM, plain and TLS |
| 88, 389, 636 | domain controller (Kerberos, LDAP) |
| 135 | RPC endpoint mapper |

## Tools

| tool | use |
|---|---|
| `smb_enum` | signing state, shares, users |
| `cred_test` | one SMB/WinRM credential attempt |
| `win_exec` | run one command with a credential (SMB or WinRM) |
| `privesc_scan(platform="windows")` | five read-only escalation checks |
| `ad_enum` | domain enumeration once a credential exists |
| `vuln_scan` | MS17-010 and friends |

## Templates

Templates live in `vault/templates/` (seeded from the package on first run); the ids below are entries in that library.

| template | stage | what it does |
|---|---|---|
| `windows-identify` | identify | SMB/WinRM/RDP surface, signing state, shares |
| `windows-access` | access | one credential, then a proof command over SMB/WinRM |
| `soho-windows-workstation` | identify/access | the SOHO composite: SMB surface, anonymous session, one credential, then WinRM escalation |

Picked automatically when the target classifies as `windows`
(`service:smb` / `rdp` / `winrm` in its signature). The runbook is
`attack-windows`.


## Proving access

Authentication is not proof. Run a command and see the account:

```
win_exec(target, "whoami /priv", protocol="winrm")
```

Then `privesc_scan(target, platform="windows")` for what that account can become.
`SeImpersonatePrivilege` is the potato family; `cmdkey /list` entries unlock
other hosts.

## Signing is a weakness, not an exploit

`signing: False` means an SMB relay is *possible*. Relaying needs coercion and is
disruptive: record it as a finding, do not perform it.

## Boundaries

- `secretsdump`, LSASS and SAM dumping are refused outright.
- Spraying without approval is refused; it locks out real users.
- Destructive commands never reach the host.

## How an iteration reaches this class

The workflow classifies the target from facts, reads the matching runbook
(`attack-windows`), then picks the generic template whose signature matches — for this
class: `windows-identify`, `windows-access`, `soho-windows-workstation`, and `soho-smb-nas` if it turns out to be a file server. It renders that into a full bash script for this session,
runs it as a background job in the Kali container and checks it with timed
`job_status` calls. If the script fails, the session's `tasks/` records what was
tried, so the next pass refines the script or picks the next fitting template
instead of repeating the same reconnaissance.

Facts that would unlock another template for this class: RDP or WinRM (`service:rdp`, `service:winrm`), which make escalation worth attempting.
