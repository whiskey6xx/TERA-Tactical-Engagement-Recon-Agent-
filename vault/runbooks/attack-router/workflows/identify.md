# Workflow — identify the router

1. `http_probe("http://TARGET/")` and `https://` — title, `Server` header, TLS
   subject, redirect target.
2. `upnp_probe(target)` — SSDP, description fetch, `device:model`,
   `device:serial`, `device:vendor`, `device:firmware` facts.
3. Read-only SOAP: `GetExternalIPAddress`, `GetStatusInfo`, then
   `GetGenericPortMappingEntry` for index 0 upward until it errors.
4. `content_discovery` for `/cgi-bin/` paths only if the UI is not obvious.
5. Record the model and firmware before any credential attempt — that pair is
   what `vuln_scan` needs.
