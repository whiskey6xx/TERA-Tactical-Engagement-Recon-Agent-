# Architecture

TERA-NOVA is a local Python agent over a markdown vault. A small model reasons;
Python owns state, scope, budgets and evidence.

## The one rule

**The vault is the state; the model is a guest.**

Nothing important lives only in the model's context. A run can be killed,
resumed, or handed to a different model because every fact, attempt and proof is
in the session workspace.

## Flow

```
                 ┌────────────────────────────────────────────┐
                 │                  vault/                     │
                 │ templates · runbooks · skills · kb          │
                 │ sessions/<id>/{journal,trace,assets,tasks}  │
                 └────────────────────────────────────────────┘
                                   ▲
  prompt_toolkit TUI               │ markdown + FTS5
  (output | thinking | tools)      │
        │                          │
        ▼                          │
  commands.py ──► runner.py ──► mode (utility/attack/thinking/dream)
                       │              │
                       │              ├─ brief.py (deterministic prompt)
                       │              ├─ campaign.py (attack)
                       │              │    ├─ dossier.py
                       │              │    ├─ planner.py
                       │              │    ├─ research.py / web.py
                       │              │    └─ strategist.py
                       │              ├─ tools.py (45 tools)
                       │              │    ├─ policy.py (scope/allowlist)
                       │              │    ├─ approval.py (blast gate)
                       │              │    └─ sandbox.py (host/container)
                       │              └─ percept.py (output → facts)
                       │
                       └─ verdict + evidence ──► report.py
```

## The loop

1. **Survey** — `net_scan` the scope, excluding explicitly excluded hosts, then
   write one host asset per live address.
2. **Profile** — targeted probes (`http_probe`, `web_surface`, `upnp_probe`,
   `mdns_discover`, TLS, SNMP) become host facts.
3. **Hypothesise** — the campaign builds a ranked queue from facts:
   - fitting templates,
   - credential tests (budgeted),
   - research-derived CVE checks,
   - Metasploit check-only modules.
4. **Attempt** — exactly one hypothesis per pass. The approval gate classifies
   blast radius. A high-blast action without `/auto` is **deferred**, not left
   hanging for five minutes.
5. **Learn** — perceptor extracts facts; the attempt gets a stable fingerprint
   (host + action + args + facts). A repeated failure is not retried.
6. **Research** — when facts improve or the queue empties, build a dossier:
   public web, NVD, Exploit-DB, MSF index. Cached under `vault/kb/research/`.
7. **Strategist** — only when the deterministic queue is empty, one bounded
   model call proposes JSON hypotheses. It **cannot execute**. A timeout falls
   back to the 4B model and then to deterministic probes.
8. **Advance/backtrack** — a no-progress guard stops a genuinely quiet graph;
   new facts reopen a host.

## Attack campaign state

`vault/sessions/<id>/tasks/campaign.json` holds:

- `HostState` — kind, facts, probes, access, `access_evidence`, credential
  budget, research subject.
- `Hypothesis` — vector, action, args, evidence, cost, state.
- `attempts` — fingerprint → outcome/detail, so dead ends survive restarts.
- `sweep`, `phase`, `stop_reason`.

`access_evidence` is the proof gate: tool, args, command, output, timestamp,
session and a confirmation hint. `_proof()` requires it; `_proof_evidence()`
renders it into the TUI, `/evidence` and the report.

## Evidence chain

```
tool output
   → percept facts (typed, host-scoped)
   → hypothesis validated only on a positive parser
   → host.access + access_evidence
   → campaign proof
   → Verdict.evidence
   → TUI PROOF block / report Proof chain / /evidence
```

A claim without evidence is retracted. Credentials are only promoted when the
tool authenticated; `web_crack`/`web_login` store the credential note with
verbatim evidence.

## Modules

| Module | Responsibility |
|---|---|
| `tui.py` | Prompt UI, panes, command dispatch, live feed, proof block |
| `commands.py` | Single canonical registry, aliases, palette, help |
| `runner.py` | Worker thread, iteration bounds, cancellation, verdicts |
| `campaign.py` | Attack state machine, dossier, hypotheses, proof |
| `workflow.py` | Legacy pass engine (fallback via `TERANOVA_CAMPAIGN=0`) |
| `planner.py` | Template schema, fact matching, rendering, composition |
| `executor.py` | Renders and runs a plan, jobs, perceptor hook |
| `brief.py` | Hard-budget prompt assembly; never dumps the vault |
| `context.py` | Run state, host-scoped facts, event callbacks |
| `tools.py` | 45 typed tools; one catalog for schema and dispatch |
| `policy.py` | Scope, command allowlist, output truncation |
| `approval.py` | Blast classification, waiters, `/auto`, audit |
| `access.py` | SMB/SSH/LDAP/HTTP login primitives, promotion |
| `percept.py` | Output → facts, with negative-phrase guards |
| `research.py` | Dossier, credentials, Exploit-DB, MSF lookup |
| `web.py` | Cached search/fetch, NVD CVE lookup |
| `strategist.py` | One bounded JSON-proposal call |
| `dossier.py` | Per-host context renderer |
| `vault.py` | Markdown front-matter, atomic writes, FTS5 index |
| `tree.py` | Asset graph |
| `graph.py` | Exploration graph, debounce/bounce |
| `jobs.py` | Detached container jobs, logs, cancellation |
| `workspace.py` | Per-session folders |
| `sessions.py` | Session registry and human rendering |
| `report.py` | Report, access proof chain, retractions |
| `fresh.py` | Archive-and-reseed `/fresh` |
| `config.py` | Paths, model fleet, budgets, env routes |

## Extension points

- **Template** — `vault/templates/<class>/<id>.yaml`; declarative steps over
  `tools.CATALOG`, never arbitrary writes.
- **KB** — `vault/kb/<class>/<topic>.md`; sources and a "never do this" section.
- **Runbook** — `vault/runbooks/attack-<class>/<name>/RUNBOOK.md`; decision tree
  + workflows.
- **Tool** — add to `tools.py`, the catalog, policy classification and tests.
- **Mode** — `terranova/modes/`; a policy preset over the same runner.
- **Model** — `config.FLEET`; anything tools-capable via Ollama or
  `TERANOVA_LLM_BASE`.

## Limits

The model is a 7–9B on 16 GB. Context is a budget, not a dumping ground:
dossier + three KB excerpts + tool schema. The campaign exists so the model
does not have to remember the engagement; it only has to choose the next move.
