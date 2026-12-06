---
type: kb
title: Loop prevention and coverage — fingerprints, novelty, dead ends, safe scanning
tags: [campaign, coverage, loop-prevention, scanning, dedupe]
created: 2026-12-06T00:36:55-0500
---

# Loop prevention and coverage

The failure mode of every autonomous pentest agent is the same: it keeps doing
something that feels productive and changes nothing. The research note in this
repo lists it plainly — "no dead-end detection: keeps hammering one unproductive
command" (`docs/RESEARCH-AGENTS-AND-HACKS.md`).

Loop prevention is not a personality trait. It is **bookkeeping**: what has been
tried, what it proved, and whether the last attempt added anything.

## 1. The fingerprint

An attempt is identified by a hash of what it *is*, not when it ran:

```
fingerprint = sha1([host, action, sorted(args)])
```

That is the campaign's actual implementation (`campaign.py::_fingerprint`). Note
what it deliberately excludes: **the fact set**. The comment in the code is the
whole lesson:

> a scan that adds one banner would otherwise make the same failed login look
> like a new idea and the campaign would retry it forever.

So: new evidence creates new hypotheses; it does not re-open old ones.

What must be in the arguments, or the dedupe is wrong:

| attempt | must include | otherwise |
|---|---|---|
| `web_login` | URL, principal, secret | two different credentials collapse into one |
| `web_crack` | target and attempt budget | the wide pass looks like the narrow one |
| `cred_test` | target, service | SSH and FTP attempts collapse |
| `content_discovery` | URL and wordlist | a second wordlist looks like a repeat |
| `vuln_scan` | target, tags, severity | a narrower scan is treated as done |
| `exploit_run` | target, module, `check` | the check and the fire are the same attempt |
| `net_scan` | target, depth | discover vs services collapse |

Cached outcome, not cached output: a repeat returns what happened, so the plan
sees "already failed, here's why" instead of a silent no-op.

## 2. Coverage: what counts as progress

Coverage is a grid, not a counter. A cell is
`(host, port, service, endpoint, auth surface)`; a new cell is progress.

| event | progress? |
|---|---|
| new live host | yes |
| new open port | yes |
| new service version | yes |
| new endpoint path | yes |
| new auth surface tested (form, JSON, SNMP community, SMB share) | yes |
| new fact (vendor, model, serial, CVE candidate) | yes |
| new hypothesis queued | yes |
| a re-scan that returns the same ports | **no** |
| the same template on the same host | **no** |
| the same credential against the same form | **no** |
| a longer delay on a timeout | **no** |
| a screenshot of the same page | **no** |

The distinction matters because the stall counter is driven by
`asset_revision` and fact/hypothesis change (`campaign.py::run`), not by effort.
A busy pass that only repeats itself increments the streak, exactly as it
should.

## 3. The stall ladder

| streak | action | why |
|---|---|---|
| 4 | **research** (web, cached dossier, vendor docs, CVEs) | new information is the only legitimate way to break a tie |
| 8 | **park the host**, move to another | the branch is unproductive; a different host may be easier |
| 14 | **stop and report** | the engagement has no path within budget |

Constants: `STALL_RESEARCH = 4`, `STALL_BACKTRACK = 8`, `STALL_STOP = 14`
(`campaign.py`).

Before 14, the campaign also re-profiles, deep-probes (mDNS, TLS, web scan,
nuclei) and reopens parked hosts if research has arrived since they were parked.
That is the intended shape: escalate the *method* before escalating the *effort*.

## 4. A dead end is not a stall

| | stall | dead end |
|---|---|---|
| definition | attempts repeat with no new facts | a vector is falsified by evidence |
| example | third login with the same three credentials | 401 on all three, lockout banner shown, no other form |
| correct response | change method (research, other host, other vector) | mark exhausted, record the falsifier, move on |
| wrong response | "try harder", new wordlist | re-testing it later without new information |

A dead end needs a **falsifier**: a specific observation that rules the vector
out. "It didn't work" is a stall. "The form returns 401 for every candidate and
the lockout counter is at 3" is a dead end.

Checklist for calling a host exhausted:

1. identity confirmed (you know what it is);
2. every open port's service has been identified;
3. every plausible door for the class has been tested once;
4. the failures have recorded falsifiers;
5. research found nothing new for the model/firmware;
6. no untested auth surface remains (form, API, SNMP, SMB, SSH).

Five of six is not exhausted. It is "parked" — and parked is a different state
with a different (reopenable) meaning.

## 5. Safe scanning

Scans are not free. On embedded devices a malformed packet is a crash, and on
production networks a fast scan is an alert or a dropped link.

| action | safe default | never |
|---|---|---|
| port scan | `-T4` LAN discovery, `-T2/-T3` services, top 1000 | `--flood`, full 65k on many hosts, `-T5` against gear |
| version detect | `-sV` default intensity | `--version-all` on fragile devices |
| UDP | targeted (161, 123, 500) | full UDP sweep of a /24 |
| NSE | identity scripts (`snmp-info`, `http-title`) | `--script vuln`, `brute`, `dos` against production |
| nuclei | tags `default-login,misconfig,exposure`, severity high/critical | `-dast` fuzzing, DoS templates, `fuzz-all` |
| ffuf | small calibrated wordlist, rate-limited | recursive fuzzing, huge lists, no delay |
| web login | ≤3 attempts | rotating source IPs to dodge lockout |
| any scan | one pass, cached | re-scan "to be sure" |

Timing is availability. A `/24` at `-T2` can exceed the scan timeout, and the
workflow compensates with `-T4 --max-retries 1 --host-timeout 30s` for
discovery only (`docs/ATTACK-FLOW.md`). Do not "fix" a slow scan by raising
timing on an embedded target.

### The scan that is an attack

Some scripts are exploits with a nicer name: `http-form-brute` is a credential
attack, `snmp-brute` is a community brute force, `http-sql-injection` sends
payloads. Treat any script with a `brute` or `exploit` category as a
high-blast action needing the same gates as an exploit.

## 6. Repetition disguises

The ways a loop hides from its own bookkeeping:

| disguise | why it looks new | fix |
|---|---|---|
| new target, same command | fingerprint includes host | correct — it *is* new |
| same host, new port | fingerprint includes args | correct |
| same command, new day | the run restarted | attempts persist in `campaign.json` |
| same template, renamed | template ID changed | dedupe by action + args, not by label |
| same credential, new URL path | different arg | fine, but do not re-test the same form |
| "verify" pass after a failure | feels diligent | the outcome is already known |

## 7. Do this next

1. Before any action, ask: is this fingerprint in the ledger?
2. If yes, read the cached outcome; do not re-run.
3. If the last three attempts added no fact, coverage or hypothesis → change
   method now, not after three more.
4. If a vector failed, write the falsifier down.
5. If a host has five of six exhaustion criteria, park it, don't delete it.
6. Before a scan, choose the quiet profile and the smallest wordlist that can
   answer the question.

## Sources

- MITRE ATT&CK T1595, Active Scanning (detection and impact) — https://attack.mitre.org/techniques/T1595/
- Nmap timing and performance (`-T0`–`-T5`, `--max-retries`, `--host-timeout`) — https://nmap.org/book/man-performance.html
- Nmap NSE script categories (`brute`, `dos`, `exploit`, `safe`) — https://nmap.org/book/nse-usage.html
- Nuclei templates and tags — https://docs.projectdiscovery.io/templates/protocols/http/basic-http
- OWASP, Denial of Service from scanning fragile devices — https://owasp.org/www-community/attacks/Denial_of_Service
- Local: `terranova/campaign.py` (`STALL_RESEARCH/BACKTRACK/STOP`, `_fingerprint`, `_new_coverage`), `docs/PLAN-0.2.md` §4 (loop prevention that is measurable), `docs/ATTACK-FLOW.md` ("when the network blocks you")
