# Workflow — SMB enumeration

1. `smb_enum(target)` — quick mode first (signing, shares, users).
2. If signing is disabled, note it: relay is possible.
3. Readable share names go into the asset tree as findings.
4. Full mode (`mode="full"`) only when quick mode gave you a reason.
