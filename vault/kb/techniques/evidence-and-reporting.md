---
type: kb
title: Evidence and reporting — what proves access, what is only observed
tags: [reporting, evidence, confidence, findings, honesty]
created: 2026-12-06T00:36:55-0500
---

# Evidence and reporting

The report is the only artifact that survives the engagement. Everything else —
sessions, scans, shells — is temporary. So the question that governs every
finding is: **what would a skeptical reviewer accept as proof?**

An unproven claim is not a finding. It is a hypothesis with good manners.

## 1. The evidence hierarchy

| level | definition | example | may appear as |
|---|---|---|---|
| **proven access** | a credential or session used to do something only an authorised party can do | `id` output with hostname; config file content; authenticated settings page | "access achieved" |
| **confirmed finding** | two independent observations agree, or one reproduction | version from SNMP + About page; a reproduced nuclei hit | "finding" |
| **observed** | one raw observation, unreproduced | `Server: nginx`, an open port, a banner | "observation" |
| **inferred** | reasoned from shape, not evidence | "probably a FortiGate from the login layout" | "hypothesis" — never a finding |
| **negative** | tested and did not reproduce | 401 on all attempts, no lockout | "tested, not vulnerable" |

The vault's asset confidence already encodes half of this: raw output is
`observed`, and only a plan's success condition upgrades it to `confirmed`
(`terranova/tree.py::confirm_assets`). The report should read the same way.

## 2. What proves access, by vector

| vector | sufficient proof | insufficient |
|---|---|---|
| web admin | authenticated page showing device data (serial, config field) | HTTP 200, a redirect, a cookie |
| SSH / telnet | `id` / `whoami` plus `hostname` | "session opened" |
| SMB | share listing + one file's first bytes | share names from a null session |
| SNMP | config OID value read with a community that also accepts writes | community guessed from `public` |
| VPN | internal IP assigned + one reachable internal host | portal login page |
| BMC | power state + serial read | login page |
| hypervisor | VM inventory or host summary | login redirect |
| credential reuse | the credential validated on a *second* service | one success on one form |

Notice the pattern: **proof is always an action whose output could not have been
produced without access.** Status codes and cookies fail that test constantly.

## 3. The lies that look like evidence

| looks like | actually | why it fools |
|---|---|---|
| HTTP 200 on a login POST | form re-rendered with an error | status code is not semantics |
| `Set-Cookie: session=...` | CSRF token cookie | LuCI sets one on every visit |
| redirect to `/dashboard` | generic landing page | many appliances redirect everyone |
| "Welcome, admin" in HTML | static string | templates |
| nmap script `VULNERABLE` | version match or a weak check | NSE vuln scripts are optimistic |
| CVE version match | a candidate | backports, build suffixes |
| screenshot of a login page | a page exists | proves nothing about auth |
| "session opened" in MSF output | a socket | no command executed |

Rule: if the proof can be produced by an unauthenticated stranger, it is not
proof of access.

## 4. Recording evidence so it survives

Each finding needs five fields, all cheap:

```
claim       what is true
evidence    the exact artefact: URL, command + args, output excerpt
source      tool output, vendor advisory URL, NVD/CVE link
time        when it was observed (the engagement clock)
confidence  proven | confirmed | observed | inferred
```

Store secrets carefully: record that a credential is valid
(`credential:verified`) and where it came from. Do not paste a working password
into a note that will be shared. Hashes and tickets: keep the type and the
source, not the full material.

Evidence excerpts should be **≤5 lines**. A report is not a log dump; the job
log already has the raw output.

## 5. Report structure that answers the real questions

1. **Objective and scope** — what was asked, what was in scope, what was
   excluded. The scope is also the legal boundary; state it.
2. **Access achieved** — host, method, credential class, privilege, reach
   (what the access lets you touch).
3. **Findings** — severity, evidence, impact, remediation. One per row.
4. **Segmentation and architecture findings** — flat network, management UI on
   a user VLAN, config exposure without auth. These are often the most valuable
   and the least "exploity".
5. **Not tested** — hosts, ports, and vectors that time or scope excluded. This
   section is mandatory. Silence reads as "tested and clean".
6. **Confidence statement** — what is proven vs observed, in one paragraph.

The 0.1 report runbook (`vault/runbooks/report/RUNBOOK.md`) already sets the
tone: *"Does every finding have evidence? No → downgrade it or drop it."*

## 6. Severity, honestly

Use CVSS as a *starting* score, then adjust for what you proved:

- a critical CVE on a host you could not reach is not critical *for this
  engagement* — it is a version observation;
- an exposed config backup with RADIUS secrets is critical regardless of CVSS;
- a default credential on a guest-Wi-Fi printer is lower than the same
  credential on a core switch;
- a flat network is a finding even with no exploit, because it converts every
  single-host compromise into a domain one.

Do not inflate: a report that calls an open port "critical" trains the reader to
ignore the report.

## 7. Honesty rules

| rule | reason |
|---|---|
| never report a hypothesis as a finding | the next run will chase it |
| negative results are results | "tested, not vulnerable" is hardening value |
| every CVE needs an applicability argument | version match alone is a candidate |
| every credential needs a use | a hash is not access |
| every "access" needs an output | a socket is not a shell |
| say what was not tested | the reader assumes coverage you did not have |
| cite the source for external claims | no fabricated CVEs, no invented advisories |

The last rule matters most for a small model: a plausible-sounding CVE ID that
does not exist is worse than "no CVE found". The research subsystem writes
sources into every dossier for exactly this reason — use them, and if a claim
has no source, downgrade it.

## 8. Do this next

1. For each claim, write the evidence line first. If you cannot, drop the claim.
2. Classify: proven / confirmed / observed / inferred.
3. Demote everything without a second observation to `observed`.
4. List untested surfaces — from the coverage grid, not from memory.
5. Write the access statement as: *"I held X on Y, which let me do Z."*
6. Add the one-paragraph confidence statement.
7. Re-read: does any sentence claim more than its evidence line supports?

## 9. The one-sentence test

> Could a reviewer reproduce this from the report alone, without asking me a
> question?

If no, the evidence is incomplete — not the finding.

## Sources

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment — https://csrc.nist.gov/pubs/sp/800/115/final
- PTES, Reporting — http://www.pentest-standard.org/index.php/Reporting
- FIRST CVSS v3.1 specification (severity, vector) — https://www.first.org/cvss/v3.1/specification-document
- CISA KEV (for "exploited in the wild" claims) — https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- OWASP WSTG, Reporting — https://owasp.org/www-project-web-security-testing-guide/latest/5-Reporting/
- Local: `terranova/tree.py` (`observed` → `confirmed`), `vault/runbooks/report/RUNBOOK.md`, `terranova/milestones.py` (M1–M11 as the impact scale)
