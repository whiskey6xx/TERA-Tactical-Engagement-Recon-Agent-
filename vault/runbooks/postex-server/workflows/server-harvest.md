# Workflow - server harvest

1. `privesc_scan(target)` - sudo, SUID, groups (docker/lxd), cron, writable paths.
2. `remote_exec` to read app configs: .env, docker-compose.yml, config/*.yml.
3. `vault_write` each config as evidence before extracting secrets.
4. Credentials found feed `cred_test` on other hosts and `validate_access`.
