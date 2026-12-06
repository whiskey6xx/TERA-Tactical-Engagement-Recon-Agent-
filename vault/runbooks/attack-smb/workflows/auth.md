# Workflow — SMB authentication

1. You need a credential from `cred_test`, `web_login` or the vault.
2. `validate_access(vector="smb", username=..., password=...)`.
3. On success, record the credential as verified with its scope.
4. Do not try the same credential on every host in a loop; the plan asks for one.
