# Workflow — ArubaOS-CX / ProCurve, read-only

1. `snmp_probe(target, depth="identity")` — `ArubaOS-CX 10.xx.yyyy` or
   `ProCurve` plus model. Record the full sysDescr; AOS-CX advisories are
   version-range specific.
2. `snmp_probe(target, depth="interfaces")` — ports, states, uplinks.
3. `snmp_probe(target, depth="vlan")` — VLAN names; note any management VLAN.
4. `snmp_probe(target, depth="neighbours")` — LLDP; AOS-CX is a good LLDP
   citizen and gives switch-to-switch and switch-to-AP edges.
5. `net_scan(target, depth="services", ports="22,23,80,443")` — SSH, telnet,
   HTTPS, and the REST API on 443.
6. `http_probe("https://TARGET/")` — title, certificate, whether the REST root
   (`/rest/v10.09/system`) answers unauthenticated (a 401 is expected; a 200 is
   a finding).
7. `web_surface("https://TARGET/")` — the UI is JavaScript; endpoints come from
   the bundles. `browse` if the login form never appears in the HTML.
8. Findings: telnet enabled, HTTP-only admin, unauthenticated REST methods,
   readable SNMP, VLAN 1 on every access port, management VLAN reachable from a
   user segment.
9. Do not log in with guesses beyond one capped attempt; do not change VLAN,
   firmware, or admin state.
