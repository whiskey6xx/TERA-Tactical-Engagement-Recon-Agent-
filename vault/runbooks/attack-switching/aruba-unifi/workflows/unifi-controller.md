# Workflow — UniFi console and adopted switches

1. `net_scan(target, depth="services", ports="22,80,443,8080,8443")` — 8443 is
   the console GUI/API, 8080 is the inform port devices use to find a
   controller. A bare switch answers 22 and sometimes 80; a console answers 8443.
2. `http_probe("https://TARGET:8443/")` — UniFi Network title and redirect
   behaviour. `http_probe("https://TARGET/")` for UniFi OS consoles.
3. `web_surface("https://TARGET:8443/")` — the login is a JavaScript app; the
   API prefix (`/api/...`) and version come from the bundles. `browse` if the
   form is rendered client-side.
4. `snmp_probe(target, depth="identity")` — UniFi switches often have SNMP
   enabled by the installer. A readable community gives ports, VLANs and the MAC
   table even when the controller is on another host.
5. Identify the console as the finding: it holds every adopted device's
   credentials and every site's configuration. Record where it is reachable from.
6. Defaults: factory `ubnt`/`ubnt` only on an unadopted device; adopted devices
   use controller-issued credentials, so a default attempt there is noise.
   `web_crack` capped at three, then stop.
7. No `forget`, `adopt`, `restart`, firmware update or site change from the
   console — each orphans hardware or interrupts a site.
