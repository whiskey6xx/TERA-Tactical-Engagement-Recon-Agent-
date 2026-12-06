# Workflow — SSH and HTTP management surface

1. `net_scan(target, depth="services", ports="22,23,80,443,830,4786")` — the
   open/closed list is the finding before any login.
2. Banner and auth methods without logging in:
   `nmap -sT -Pn -p22,23 -T4 --script ssh-auth-methods,banner TARGET`
   (a `run_script` step or `run_command`, one binary, no pipes).
3. `http_probe("https://TARGET/")` — status, server header, title, certificate.
   `tls:selfsigned` plus a model in the subject usually means an unprovisioned
   appliance on its default certificate.
4. Plain HTTP: `http_probe("http://TARGET/")`. A 200 with a login form and no
   redirect is cleartext admin — record it, do not submit credentials.
5. `web_surface("https://TARGET/")` — for JavaScript UIs, the library endpoints
   (`/api`, `/rest`, `/cgi-bin`) and login route. `browse` when the form is
   rendered client-side.
6. NETCONF 830 / NX-API / RESTCONF 443: record as an additional configuration
   channel; reading requires credentials we usually lack.
7. Capped defaults only:
   `cred_test(target, service="ssh", username="admin", max_attempts=3)` and
   `web_crack(target, max_attempts=3)`, in that order. Account names differ by
   vendor: `super` on RUCKUS ICX, `root` on Junos, `ubnt` on factory Ubiquiti.
8. Never authenticate over telnet or plain HTTP, never change management
   protocol settings, never disable or enable a service to "test" it.
