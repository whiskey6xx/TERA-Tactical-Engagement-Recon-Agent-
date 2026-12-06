# Workflow — protocol support

1. `openssl s_client -connect TARGET:443 -tls1_1` and `-tls1` — do they
   complete? Each is a finding.
2. `-cipher '3DES:@SECLEVEL=0'` and a NULL-cipher probe — record what completes.
3. `vuln_scan` for the named TLS CVEs; check-only, no exploitation.
4. Record the protocol matrix per host: TLS1.0/1.1/1.2/1.3.
5. Stop. No downgrade attack, no listener disruption.
