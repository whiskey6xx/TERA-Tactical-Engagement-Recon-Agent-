# Workflow — IoT discovery

1. `upnp_probe(target)` — description, model, serial, control URL.
2. `http_probe("http://TARGET/")` — title, `Server`, any version string.
3. `content_discovery(target, wordlist="common")` — `/cgi-bin/`, `/api/`,
   `/debug`, `/config`, `/firmware.bin`, `/update`.
4. Fetch the JS bundle and grep it for endpoints and versions.
5. Record `device:model`, `device:firmware`, `upnp:exposed`. Do not fetch the
   firmware yet.
