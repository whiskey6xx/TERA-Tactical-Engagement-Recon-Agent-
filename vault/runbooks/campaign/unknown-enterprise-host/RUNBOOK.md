---
name: unknown-enterprise-host
phase: attack
description: turn an unidentified enterprise host into a ranked, evidence-backed way in
requires: []
tools: [net_scan, http_probe, upnp_probe, mdns_discover, snmp_probe, smb_enum, web_surface, content_discovery, web_crack, vuln_scan, exploit_search, research_device, validate_access]
noise: medium
blast_radius: high
---

# Campaign — unknown enterprise host

Use this when a host is in scope, responds, and the dossier still says `kind:
unknown` or has a vendor with no model. The failure this prevents: firing a
template at a host you have not identified, then reporting "no way in" from a
hypothesis that never applied.

The whole runbook is a gate sequence. Each gate can stop the run with a *useful*
answer — "not identified yet" is a result, not a failure.

## The tree

```
host responds
├── NO  → reachability check (TCP connect to a proven port, then ICMP)
│         └── still no → record "gone", stop. Do not scan the /24 again.
└── YES
    ├── 161/udp answers?
    │   └── YES → snmp_probe identity → vendor+model+firmware in one read → GATE B
    └── NO
        ├── 80/443?  → http_probe: cert CN + title + cookies          → GATE A
        ├── 22?      → banner string verbatim                          → GATE A
        ├── 445?     → smb_enum: NetBIOS name, dialect, signing        → GATE A
        ├── 631/9100/554/623? → class table (appliance-classes.md)     → GATE B
        └── nothing? → mdns_discover, then upnp_probe                  → GATE A
```

**GATE A — identity.** Do two independent families agree on vendor?
- Yes → **GATE B**.
- No → the next probe is chosen by what is missing, never by what is
  interesting. Generic title (`Login`, `Authentication`) is not identity.

**GATE B — model and version.** Model known? Firmware known or not needed?
- Model only → class defaults and class CVEs are usable; version CVEs are not.
- Model + version → `vuln_scan` check-only is usable.
- Neither → `research_device` on the vendor string (it is enough to search).

**GATE C — the way in.** Rank the hypotheses by *cost × noise × evidence*:

| rank | hypothesis | preconditions | proof |
|---|---|---|---|
| 1 | unauth config/backup endpoint | a `/backup`-class path answers 200 with config | config fragment |
| 2 | class default credential | model known | protected page with data |
| 3 | known CVE, check-only | model + version | check output + benign read |
| 4 | auth bypass class | login page mapped | protected page without session |
| 5 | template / broad scan | nothing specific fits | last resort, cost 5 |
| 6 | research | identity known, queue empty | a new candidate list |

## Stage 1 — identify (spend probes, not guesses)

1. `net_scan depth=services` once. Record ports as facts.
2. If 161/udp: `snmp_probe depth=identity` **before** web work. Stop when
   `sysDescr` gives vendor + model.
3. If 80/443: `http_probe`; read status, `Server`, title, `Set-Cookie`, cert CN
   together. If the title is generic or missing → `upnp_probe`, then
   `mdns_discover`.
4. If 22: record the banner exactly (`SSH-2.0-Cisco-1.25` is evidence).
5. If 445: `smb_enum`; domain/workgroup and signing are identity and posture.
6. Write facts: `device:vendor=`, `device:model=`, `device:firmware=`,
   `device:serial=`, `web:title=`.

Stop here if the class is clear and the class's first door does not depend on
version (printer, camera, NAS). Do not spend probes for their own sake.

## Stage 2 — hypothesise (write it before testing it)

For each candidate, state three things:

```
vector:     what you will do
evidence:   the fact that makes it plausible ("sysDescr says FortiGate-60F
            v7.0.12" — not "it looks like a firewall")
expected:   the observation that would prove it worked
cost/noise: attempts and disruption
```

Reject any hypothesis whose evidence is "it usually works". Reject any whose
expected proof is a status code.

Then order by the rank table. A specific door (a nameable credential, a
nameable CVE) always beats a broad template.

## Stage 3 — attempt (one at a time)

- One hypothesis per pass. The campaign serialises them; do the same in notes.
- Credentials: ≤3 attempts, ordered per `default-credential-discovery.md`.
- CVE: check-only first; fire only through the gates in
  `exploit-follow-up.md`.
- Scans: quiet profile; `vuln_scan` tags `default-login,misconfig,exposure`,
  severity high/critical.
- After each attempt, write the outcome and its falsifier.

## Stage 4 — learn (this is where the run is won)

After every attempt, answer:

1. Did it add a fact, a coverage cell, or a hypothesis? (If no → stall.)
2. Did it falsify the vector, or just fail? (Different states.)
3. What is now *cheaper* to test because of it?

If the answer to 1 is no, the next action must be a *different* branch —
research, another host, another vector class — not a variation.

## Rules

- Never fire an exploit against an unidentified host.
- Never spend more than three credential attempts on one account.
- Never use `--script vuln`, brute scripts, or DoS-shaped templates on network
  gear (a crash is a site outage).
- Never change configuration to "prove" access.
- Never re-scan a host that has an unchanged asset revision.
- Record the falsifier for every failure; a repeat without new information is a
  bug in the plan.

## Exit conditions

| outcome | state | report line |
|---|---|---|
| access verified | `active` | "I held X on Y; it let me do Z." |
| all doors falsified with evidence | `exhausted` | vectors tested + falsifiers |
| no identity after the full ladder | `unknown` | "not identified; class unknown" |
| identity, no applicable vector | `parked` | "identified as X; no tested path in budget" |
| target stopped answering | `gone` | reachability evidence, then stop |

## Do this next (short form)

1. SNMP if present; else web + UPnP + mDNS.
2. Two families or it is not identified.
3. Write the hypothesis with evidence and expected proof.
4. Test one, cheapest and quietest first.
5. Research after two failures of the same class.
6. Park or exhaust with a falsifier — never "try harder".

## Related

- `vault/kb/techniques/host-identification-ladder.md`
- `vault/kb/techniques/default-credential-discovery.md`
- `vault/kb/techniques/exploit-follow-up.md`
- `vault/kb/techniques/loop-prevention-coverage.md`
- `vault/runbooks/attack-network-gear/RUNBOOK.md` (class rules)
- `vault/runbooks/campaign/stalled-engagement/RUNBOOK.md` (when every gate fails)
