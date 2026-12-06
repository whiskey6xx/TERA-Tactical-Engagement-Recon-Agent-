# Workflow — SMB surface

1. `net_scan(target, depth="ports")` — confirm 445, 3389, 5985.
2. `smb_enum(target)` — signing, dialect, shares, users, guest.
3. Null/guest session: `smbclient -N -L //TARGET`, one enumeration pass.
4. `nmap -p3389 --script rdp-ntlm-info TARGET` — domain, host, build, NLA.
5. Record `smb:signing_off`, `share:smb`, `service:rdp`, `service:winrm`.
6. Stop. Credentials are the next phase, not this one.
