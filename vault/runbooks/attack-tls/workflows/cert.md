# Workflow — read the certificate

1. `openssl s_client -connect TARGET:443 -servername TARGET </dev/null` and
   capture the subject, issuer, SAN, dates and chain.
2. Note `self-signed` if subject equals issuer; record `tls:selfsigned`.
3. Extract every hostname from the SAN and the CN into the vault.
4. Try up to five known internal names as SNI and record each distinct cert.
5. Save the PEM to the vault as evidence before analysing.
