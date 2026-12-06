---
name: attack-appliance-web
phase: attack
description: get into an appliance web GUI when credentials and CVEs come up empty
requires: []
tools: [http_probe, web_surface, content_discovery, web_crack, vuln_scan, exploit_run, upnp_probe]
noise: medium
blast_radius: low
---

# Attack - appliance web GUI

# Attack

> **How attack mode works now.** You do not choose the commands. Recon
> establishes facts; the planner picks an attack-plan template that fits those
> facts; the Kali container runs the whole plan; the result is reviewed and the
> next template is tried if it did not succeed. Your job is to read the brief,
> run the one call it names, and record what came back.
>
> These pages are the reasoning behind the templates: what to look for and what
> it means. They are worth reading before you write notes, not instead of
> executing the plan.


Routers, printers, cameras and NAS boxes are the most common web app you will
meet on a LAN, and they are weak in consistent ways. Work the list; do not
invent.

## Order of attack

```
0. UPnP / SSDP            -> upnp_probe    (find the model, the serial, the maps)
1. vendor defaults        -> web_crack
2. the device's own serial -> web_crack reads it from the status page
3. forced browsing        -> http_probe the admin pages directly
4. firmware CVE           -> vuln_scan, exploit_run
5. CGI parameter injection -> http_probe with crafted data
```

## 0. UPnP first - it is free and it identifies the box

`upnp_probe(target)` speaks SSDP to port 1900, fetches the device
description, and lists the router's port mappings. Three reasons to run it
before anything else:

- It returns **modelName and serialNumber** - the two things you need for CVE
  lookup and for the serial-as-password trick.
- It lists **every forwarded port**, which is the router's actual WAN exposure.
- If `AddPortMapping` is advertised unauthenticated, **anyone on the LAN can
  punch a hole through the firewall** without a password. That is a finding on
  its own - record it, do not exercise it.

TR-069 is worth one probe too: port **7547/tcp** (CWMP) is the ISP management
channel, and a reachable ACS endpoint is a classic consumer-router weakness.

## 1. Defaults, then the serial

`web_crack` tries the appliance defaults and then reads the serial number out
of the device's own unauthenticated pages and JavaScript. This matters: Verizon
Fios units ship with the admin password set to the **serial number**, and the
status page prints that serial to anyone who asks. It is not guessing if the
device tells you.

Stop at three attempts. Appliance logins lock out and a lockout ends the test.

## 2. Forced browsing - the login page is not the app

An appliance often checks authentication on the login page and forgets to check
it on the pages behind it. Request them directly:

```
http_probe("https://TARGET/admin")
http_probe("https://TARGET/status.cgi")
http_probe("https://TARGET/cgi-bin/system.cgi")
```

**Judge by the body, not the status code.** A `302` to `/login` whose body still
carries interface names, MACs or firmware versions is an access-control finding,
not a redirect. Record it.

Also try path tricks: `/admin`, `/admin/`, `/./admin`, `/%2e/admin`,
`/cgi-bin/../cgi-bin/`.

## 3. Hidden endpoints live in the JavaScript

The UI is a single-page app; every API path it uses is in the bundle.

```
http_probe("https://TARGET/js/app.js")
```

Grep the JS for `/api/`, `/cgi-bin/`, `.cgi`, `fetch(`, `XMLHttpRequest`. Those
are your real endpoints, and they are usually less guarded than the HTML pages.

## 4. Firmware CVE

Fingerprint the model and firmware exactly (status page, `/version`, server
header, HTML comment). Then `vuln_scan` and `exploit_search` on the model
string. Appliance CVEs are overwhelmingly unauthenticated command injection in
`/cgi-bin/*.cgi`, evaluated through `system()` or `popen()`.

If `exploit_run` finds a module, use it. If not, the injection point is still
worth a manual test:

```
http_probe("https://TARGET/cgi-bin/x.cgi?cmd=id", method="GET")
```

## 5. Injection points

Appliance CGIs take parameters straight from the request. Test with a marker
that proves execution without harming anything:

- `;id`
- `|id`
- `$(id)`
- backtick id

A response containing `uid=` is command execution as the web user - usually
root, because appliance daemons run as root.

## Rules

- Three credential attempts, never a loop. Lockout is the enemy.
- Low and slow: these boxes have tiny CPUs and you are on your own LAN.
- Record every attempt, including the failures. The report needs them.
- Do not touch firmware update endpoints unless the operator asks - a bad flash
  bricks the device.
