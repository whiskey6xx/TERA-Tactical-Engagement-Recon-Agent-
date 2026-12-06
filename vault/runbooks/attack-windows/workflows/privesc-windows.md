# Workflow - Windows privilege escalation

1. `privesc_scan(target, platform="windows")` runs five read-only checks.
2. Lead with `SeImpersonatePrivilege` - that is the potato family.
3. `cmdkey /list` entries are saved credentials; they often unlock other hosts.
4. `AlwaysInstallElevated` set means any MSI runs as SYSTEM.
5. Confirm the finding by reading, not by exploiting.
