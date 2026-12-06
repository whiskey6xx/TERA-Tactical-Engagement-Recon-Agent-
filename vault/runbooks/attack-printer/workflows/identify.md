# Workflow — printer identification

1. `net_scan(target, depth="ports")` — 631, 9100, 515, 161, 80, 443.
2. If 9100 is open: send `@PJL INFO ID` and `@PJL INFO STATUS` through
   `run_command` (`printf '@PJL INFO ID\r\n' | nc -w3 TARGET 9100`). Read-only.
3. If 631 is open: `ipptool` Get-Printer-Attributes and Get-Jobs. Record queue
   length and job owners as a privacy finding, not job contents.
4. `snmp_probe(target)` for model, serial, contact and location.
5. `http_probe("https://TARGET/")` for the admin UI title — it names the family.
