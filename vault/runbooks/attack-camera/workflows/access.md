# Workflow — camera access

1. `http_probe` the web UI; note the vendor login page.
2. `web_crack(target, max_attempts=3)` — documented vendor defaults only.
3. ONVIF: retry `GetDeviceInformation`, then `GetUsers` with a
   UsernameToken if a credential is in hand.
4. On success: `validate_access(vector="web", ...)`, record `access:admin`.
5. RTSP: `DESCRIBE` once. One frame only with operator approval, then stop.
