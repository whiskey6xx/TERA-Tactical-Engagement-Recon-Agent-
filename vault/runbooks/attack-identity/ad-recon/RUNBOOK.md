---
name: attack-identity-ad-recon
phase: attack
description: map an AD domain from anonymous DNS/LDAP/SMB to one proven credential, then rank roast, ACL and ADCS paths
requires: []
tools: [net_scan, smb_enum, service_probe, ad_enum, hash_crack, validate_access]
noise: low
blast_radius: low
---

# AD recon

The objective is a **named principal with a proven edge**, not a list of open
ports. Work anonymous first, then use one credential. Never spray: lockout is a
domain outage and a report problem.

## Decision tree

```
Do you know the domain name?
├── no  -> SMB negotiate (445), LDAP rootDSE (389), DNS SRV if a domain is hinted
└── yes
    ├── no credential
    │   ├── anonymous LDAP / null RPC answers -> user list, policy, naming context
    │   ├── AS-REP roastable users + names   -> request AS-REP, crack offline
    │   └── nothing                          -> stop; look for a credential elsewhere
    └── one valid domain user
        ├── read password/lockout policy BEFORE any auth attempt
        ├── ad_enum(mode="bloodhound") -> ACL, delegation, sessions, GPO, LAPS
        ├── ad_enum(mode="adcs")       -> templates and CA flags
        ├── Kerberoast SPN accounts    -> TGS, crack offline
        └── validate_access one edge   -> proof, then the next edge
```

## Steps

1. **Identity surface.** `identity-surface-identify` or
   `net_scan(depth="services", ports="53,88,135,389,445,464,636,3268,3269")`.
   Record which of DNS, Kerberos, LDAP, SMB, GC answer.
2. **Domain name and signing.** `smb_enum(target, mode="quick")` and
   `nxc smb <dc>`. The `(domain:...)` and `signing:` fields decide the next
   branch. `service_probe(target, port=389)` confirms anonymous LDAP.
3. **Anonymous directory.** `rpcclient -U '' -N <dc> -c enumdomusers` and
   `nxc ldap <dc>`. If denied, record it; do not RID-sweep a production DC.
4. **Policy before credentials.** `nxc smb <dc> -u '' -p '' --pass-pol` and
   `rpcclient ... getdompwinfo`. `lockoutThreshold` below 10 means one wrong
   guess per account per window, at most.
5. **One credential, one map.** With a valid user:
   `ad_enum(domain=..., dc=..., username=..., password=..., mode="bloodhound")`.
   Read the graph, not the zip. Rank: ADCS > Kerberoast > ACL/delegation >
   classic CVE.
6. **Roast, do not spray.** AS-REP needs a user list and no password:
   `impacket-GetNPUsers <domain>/ -dc-ip <dc> -usersfile users.txt -no-pass -request`.
   Kerberoast needs a credential:
   `impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> -request`.
   Crack offline with `hash_crack` (18200 AS-REP, 13100 TGS-RC4).
7. **ADCS.** `ad_enum(..., mode="adcs")` (read-only `certipy find`). Name the
   template, CA and ESC condition. Do not request a certificate unless the
   engagement explicitly authorises it.
8. **Proof.** `validate_access(host=..., principal=..., secret=..., vector="smb"
   or "ldap", domain=...)`. One host, one vector, one attempt.

## Success signals

- A domain name and at least one DC role confirmed from service output.
- A password/lockout policy read (or a documented refusal).
- A roast hash cracked to a password, validated on one host.
- A named ACL/delegation/ADCS edge with the source object and target object.
- A certificate template condition (ESC number) with template and CA names.

## Boundaries

- `ad_enum` and `cred_test` are high-blast and gated; confirm before use.
- No password spraying, no RID sweep beyond a lab, no lockout.
- No DCSync, certificate request, SPN write or `userAccountControl` change
  without explicit authorisation and a revert plan.
- No classic CVE fired as a "check": Zerologon/noPac/PrintNightmare change state
  or destabilise services. Report version and patch level instead.
- Do not leave BloodHound zips, hashes or tickets on the target.

## References

- AD attack paths — `vault/kb/enterprise-identity/ad-attack-paths.md`
- Kerberos roasting — `vault/kb/enterprise-identity/kerberos-roasting.md`
- ADCS — `vault/kb/enterprise-identity/adcs.md`
- Microsoft Kerberos overview —
  https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview
- MITRE T1558, Steal or Forge Kerberos Tickets —
  https://attack.mitre.org/techniques/T1558/
