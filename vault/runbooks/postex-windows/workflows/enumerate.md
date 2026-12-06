# Workflow — enumerate

1. `win_exec(target, "systeminfo")` — patch level, which decides the CVE path.
2. `win_exec(target, "net localgroup administrators")`.
3. `smb_enum(target)` again now that you hold admin: shares look different.
4. Record what this access reaches. That boundary is the finding.
