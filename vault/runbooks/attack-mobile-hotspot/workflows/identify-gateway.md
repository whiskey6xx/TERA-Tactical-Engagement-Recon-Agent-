# Workflow — prove the gateway is a phone

1. Read `net:hotspot` from the run facts; if absent, check the local subnet and
   SSID yourself.
2. Match the gateway against the table (172.20.10.1 iPhone, 192.168.43.1
   Android, and the /24 variants).
3. `http_probe("http://GATEWAY/")` — on a phone this normally fails or returns
   nothing. Record that, it is evidence of absence.
4. `upnp_probe(GATEWAY)` — expect no answer; if it answers, it is a device
   behind the phone, not the phone.
5. mDNS/DNS: `avahi-browse -art` and a reverse lookup on the gateway; record
   any `_airplay`/`_companion-link` model strings.
6. `vault_write` the finding: gateway is device X, no admin surface.
