# Workflow - prove Windows access

1. `cred_test(target, service="smb")` - short ordered list.
2. On success: `validate_access(vector="smb", ...)` stores the credential.
3. `win_exec(target, "whoami /priv", protocol="winrm")` - the proof.
4. `privesc_scan(target, platform="windows")` - what the account can become.
