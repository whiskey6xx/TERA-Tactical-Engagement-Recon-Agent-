# Workflow - serial as password

The cheapest real win on consumer network gear.

1. `http_probe("https://TARGET/")` - unauthenticated status page.
2. `http_probe` the JS bundle; serials and models sit in config blobs.
3. `web_crack(target)` - it extracts the serial and tries it as the password.
4. On success the credential is verified and stored; the device is yours.
