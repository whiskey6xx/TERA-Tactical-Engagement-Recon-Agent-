# Workflow - macOS SSH access

1. `mdns_discover` or `net_scan` to confirm 22/tcp.
2. `cred_test(target, service="ssh")` with the short-name list.
3. On success: `validate_access(vector="ssh", ...)`.
4. `privesc_scan(target, platform="macos")` for what the account can become.
