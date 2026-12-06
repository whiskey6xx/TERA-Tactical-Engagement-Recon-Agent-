---
name: attack-tls
phase: attack
description: read TLS certificates and legacy protocol support for free intel
requires: [web:ui]
tools: [http_probe, web_scan, run_command, vuln_scan]
noise: low
blast_radius: low
---

# Attack — TLS and certificates

A certificate is a free identity document. It names the host, sometimes the
model, often the internal domain, and it tells you whether anyone validates
anything. A self-signed cert on an admin panel is the most common finding on a
LAN and the reason every user clicks through a browser warning.

## What the handshake tells you

```
openssl s_client -connect TARGET:443 -servername TARGET </dev/null
```

Read:

- **subject** — CN and O often name the vendor or the model (`CN=SVN100`,
  `O=Ubiquiti Inc.`).
- **issuer** — self-signed means `subject == issuer`. That is `tls:selfsigned`,
  and it means the device was never provisioned with a real cert.
- **SAN** — every name the cert claims. Internal hostnames leak here:
  `*.corp.example`, `printer-3f`, `nas.admin`, `vpn.internal`. That is free
  reconnaissance for the rest of the engagement.
- **validity** — expired certs mean nobody validates; a 10-year cert means the
  same.
- **key** — RSA 1024/DSA/SHA-1 are findings, not just weaknesses.
- **chain** — a missing intermediate is a misconfiguration; a root-signed leaf
  is a self-signed.

## SNI: name-based routing leaks vhosts

```
openssl s_client -connect TARGET:443 -servername internal.example </dev/null
```

A different certificate for a different SNI name proves a virtual server exists
behind the same IP. Cycle through candidate names you already know from the
engagement (`mail.`, `vpn.`, `admin.`, `intranet.`) and record each distinct
cert. This is read-only, one handshake per name.

## Protocol and cipher checks

```
openssl s_client -connect TARGET:443 -tls1_1 </dev/null     # legacy TLS 1.1
openssl s_client -connect TARGET:443 -tls1 </dev/null       # TLS 1.0
openssl s_client -connect TARGET:443 -cipher '3DES:@SECLEVEL=0' </dev/null
```

One handshake each. TLS 1.0/1.1, 3DES, RC4, NULL ciphers, and anonymous DH are
findings. Do not run a downgrade attack, do not MITM, do not replace a
certificate. `vuln_scan` covers the known named bugs (Heartbleed, CCS
injection, Sweet32-class) — let it, rather than hand-crafting a heartbeat.

## The appliance pattern

Self-signed cert + `Server: lighttpd` + a login page is a router/printer/camera
fingerprint, not a web app. The cert CN often *is* the model. Feed it into the
relevant runbook (`attack-router`, `attack-printer`, `attack-camera`) and keep
the cert as the evidence for identification.

## Success facts

`tls:selfsigned`, `device:model` (from cert CN), `web:ui`, and a list of leaked
hostnames. A leaked internal name is a finding on its own: it is the starting
point for the next target.

## From certificate to the next target

A leaked internal hostname is a lead, not just a finding. Take the SANs and CNs
from every cert you read, resolve them through the engagement's DNS or the
targets file, and add any that answer to the scope as new assets. A cert for
`vpn.corp.example` on a printer's IP means the certificate store was copied from
a real server, or the printer is proxying for one — both are worth a note. Check
the same names as SNI on every other TLS endpoint you find: shared certificates
mean shared infrastructure.

## What TLS findings are worth

Rank them, because the report needs a priority, not a list:

1. **Internal hostnames in a SAN.** The best find on this page: it names hosts
   you did not know existed and gives the next target.
2. **Self-signed or expired cert on an admin panel.** Real risk because staff
   click through the warning every day and nothing enforces validation.
3. **Legacy protocol support (TLS 1.0/1.1, 3DES, NULL ciphers).** A compliance
   finding; low direct impact inside a LAN.
4. **Weak key or SHA-1 signature.** Report it; it is not an entry point.

Record the PEM and a per-host matrix (protocol -> supported, subject, issuer,
expiry, SANs). "Old TLS" is not evidence; the matrix is.

## Rules

- Read-only handshakes only. One per protocol or name; no reconnect loops.
- Never MITM, never replace or install a certificate, never change TLS settings.
- Do not run a downgrade or padding-oracle attack against a production service;
  it can drop the listener.
- No brute force of names, no mass SNI enumeration of the internet.
- Credentials, if you use one, come from the vault or the operator — never from
  a cert.

## Workflows

- `cert` — subject, issuer, SAN, validity, chain
- `protocols` — legacy protocol and cipher support, check-only
