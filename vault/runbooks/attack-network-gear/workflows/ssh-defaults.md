# Workflow - SSH defaults

1. Confirm 22/tcp open with `net_scan depth=ports`.
2. `cred_test(target, service="ssh")` - it uses a short ordered list, not a spray.
3. Success: the credential is verified and stored.
4. Failure: record it, do not retry a list. AAA lockout locks engineers out too.
