# Workflow — the decision tree, with stop conditions

```
1. net_scan(depth="services", ports="22,23,80,443,830,4786,8291,8728")
   -> what answers at all. 161/623/5246 are UDP and never appear here.
2. snmp_probe(depth="identity")
   -> success (vendor/model/version): keep going. failure: SNMP off or filtered,
      go to step 4.
3. snmp_probe(interfaces) -> (vlan) -> (neighbours)
   -> success: port map, VLAN names, neighbours. Then MAC/ARP walks via
      run_command, one table per call. Stop when the map is complete.
4. http_probe(https://TARGET/) -> web_surface if the UI is JS
   -> title names the platform; certificate often names the model.
5. net_scan banner / ssh-auth-methods for SSH generation and auth methods.
6. Capped defaults: cred_test(ssh, admin, 3) and web_crack(3).
   -> stop after the cap; a lockout is an outage.
7. content_discovery + known backup names -> config exposure.
8. Fingerprint -> research_device / cve_lookup -> advisory match -> finding.
```

Stop conditions, in order of importance:

- The device stops answering SNMP or SSH: stop, do not retry harder. The
  management CPU is small and shared with forwarding.
- A credential attempt is rejected twice: stop. AAA logged it.
- A config backup is readable: stop looking for a login; the config is the
  finding.
- The version matches a KEV listing: stop and report urgently; do not exploit.

Record after every step: what answered, the exact version string, the port
state, and the evidence line you will cite in the report.
