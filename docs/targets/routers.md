# Target class: consumer routers

Home and small-office routers, mesh nodes, ISP gateways.

## How it identifies itself

| signal | meaning |
|---|---|
| 80/443 answering with a redirect to HTTPS and a self-signed cert | appliance web UI |
| `Server: lighttpd` or `mini_httpd` | typical embedded server |
| port 1900/udp answering SSDP | UPnP is on |
| `/login.cgi`, `/loginStatus.cgi`, `/cgi-bin/*.cgi` | vendor CGI front end |

## Tools

| tool | use |
|---|---|
| `net_scan` | ports on the focused host only |
| `http_probe` | forced browsing, login replay, CGI parameter tests |
| `web_scan` | fingerprint model and firmware version |
| `content_discovery` | paths, with soft-404 calibration |
| `web_crack` | vendor defaults, then the device's own serial number |
| `upnp_probe` | SSDP, external IP, port mappings, `AddPortMapping` exposure |
| `vuln_scan` / `exploit_search` | model → CVE |
| `web_login` | one credential attempt, judged from observable state |

## Templates

Templates live in `vault/templates/` (seeded from the package on first run); the ids below are entries in that library.

| template | stage | what it does |
|---|---|---|
| `appliance-web` | identify | UPnP model and serial, web fingerprint, hidden paths, TLS certificate |
| `soho-router-access` | access | CGI endpoint sweep, vendor defaults and the serial, unauthenticated exposure |
| `appliance-login` | access | serial and vendor defaults, then how the login endpoint actually behaves |

Picked automatically when the target classifies as `web-appliance` or
`network-device`. If the first does not succeed the next fitting one runs.


## The two things that actually work

1. **The serial number is the password.** Verizon Fios units ship with the admin
   password set to the serial, and the unauthenticated status page prints that
   serial. `web_crack` reads it and tries it. This is not guessing.
2. **Unauthenticated UPnP `AddPortMapping`.** Anyone on the LAN can open a hole
   through the firewall. It is reported, never exercised — it changes the
   router's configuration.

## Boundaries

- Credential attempts are capped at three: appliance UIs lock out.
- `upnp_probe` never writes; it only reports capability.
- Factory reset is destructive and is never proposed.
- Firmware update endpoints are off limits — a bad flash bricks the device.

## How an iteration reaches this class

The workflow classifies the target from facts, reads the matching runbook
(`attack-router`), then picks the generic template whose signature matches — for this
class: `appliance-web`, `soho-router-access`, `appliance-login`, `upnp-audit`. It renders that into a full bash script for this session,
runs it as a background job in the Kali container and checks it with timed
`job_status` calls. If the script fails, the session's `tasks/` records what was
tried, so the next pass refines the script or picks the next fitting template
instead of repeating the same reconnaissance.

Facts that would unlock another template for this class: a readable SNMP community (`service:snmp`), SMB on a gateway, or RTSP (`port:554`).
