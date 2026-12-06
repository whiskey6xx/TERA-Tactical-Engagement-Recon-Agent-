# Workflow — SSH to root, read-only

1. `cred_test(target, service="ssh")` — one attempt, ordered list.
2. Success: `validate_access(vector="ssh", ...)`; the credential is verified.
3. `remote_exec(host, "id; sudo -l; uname -a")` — context and sudo rules.
4. `privesc_scan(host)` — SUID, caps, cron, timers, writable units.
5. Verify the best lead by hand (`sudo -n <cmd>`, or a writable unit file).
6. Record `access:root` only with the command output that proves it.
