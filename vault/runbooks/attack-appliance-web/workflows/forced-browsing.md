# Workflow - forced browsing

1. From `content_discovery` or the JS bundle, list candidate admin paths.
2. `http_probe` each one directly, no cookie.
3. Read the BODY. A login redirect that still returns device data is a finding.
4. Confirm by requesting the same page with a bogus cookie - if it still leaks,
   authentication is not enforced.
