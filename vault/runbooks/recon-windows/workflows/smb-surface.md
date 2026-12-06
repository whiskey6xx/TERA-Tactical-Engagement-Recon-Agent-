# Workflow - SMB surface

1. `net_scan(target, depth="ports")` - confirm 445.
2. `smb_enum(target)` - signing, shares, users.
3. Note signing=False and any readable share as findings.
4. Stop. Credentials are the next phase.
