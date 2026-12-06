# Workflow — router admin access

1. `web_crack(target, url="https://TARGET", max_attempts=3)` — it tries vendor
   defaults first, then the serial number it reads from the device.
2. If the serial was not extracted, take it from the `device:serial` fact and
   try it once by hand through `cred_test`/`web_login`.
3. On success: `validate_access(vector="web", ...)`. The credential is the
   finding; stop.
4. On three failures: record each attempt, note lockout risk, and move to the
   CVE path. Do not retry in a later pass in the same engagement.
