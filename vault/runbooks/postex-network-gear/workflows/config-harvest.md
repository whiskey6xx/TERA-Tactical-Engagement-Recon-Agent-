# Workflow - config harvest

1. `remote_exec(target, "show running-config")` (Cisco) or the vendor equivalent.
2. `vault_write` the output as evidence before analysing it.
3. Extract every credential-bearing line and record each as a finding.
4. Feed those credentials into `cred_test` on the rest of the scope.
