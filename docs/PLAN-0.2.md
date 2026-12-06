# TERA-NOVA 0.2 — "Operator Edition"

Status: implementation plan, 2026-12-05. This is the build we are shipping on top
of the 0.1 source in this tree. It is written from a full read of the runtime and
interface, not from the README.

## What 0.1 actually does (audit, short)

Four findings changed the plan:

1. **Attack mode never calls the model.** `Runner._run_body` branches into
   `_run_workflow_iteration` for workflow modes and `continue`s before the
   agent block. `workflow.py` imports no `llm`, no `brief`, no agent. Every
   stage is deterministic; the "reasoning" lines are hardcoded strings. The
   documentation describes a model-in-the-loop that is unreachable.
2. **The live right-hand feed is dead.** `Tera._consume` calls
   `_start_attack_pane(mode)` with an undefined `mode`; every `tool`, `reason`
   and `echo` event raises and is swallowed by `pump`. The log has 462 copies
   of that traceback from one run. This is why the execution pane only ever
   showed stage lines.
3. **Shutdown never stops the run.** `/quit` and Ctrl-D call `app.exit()`
   without setting the cancel flag; `asyncio.run` then joins the non-daemon
   executor thread; `container.freeze()` runs under a still-live worker. There
   is no SIGTERM/SIGHUP handler, and the in-container half of `jobs.cancel` was
   built and discarded.
4. **The "web" is one uncached DuckDuckGo HTML scrape, capped at 3 per run,
   never offered to the agent.** It returns five titles and URLs; no page
   fetch, no CVE lookup, no exploit lookup, no knowledge capture.

The parts that are genuinely good and stay: the vault-first memory, the
deterministic brief, the template library, the scope/policy guard, the asset
and exploration graphs, the session workspace, the runbook/skill layers, and
the 41-tool surface.

## The 0.2 shape

### 1. Two loops, one runtime

- **Utility / thinking / dream** stay model-driven, but become pleasant:
  a left output pane (operator + TERA's answers + short thinking cues) and a
  right activity column with two stacked panes, `thinking` (streamed tokens and
  the model's reasoning) and `tools` (one card per call: name, args, status,
  elapsed, output on demand).
- **Attack** becomes a **campaign**: a deterministic director owns a persisted
  state machine (survey → profile → hypothesise → attempt → learn → research →
  advance/backtrack), calls the model only as a *strategist* at a handful of
  decision points with a compact dossier, and never depends on the model to
  make progress. The model is never asked to choose a command.

### 2. Campaign state, not an iteration counter

`vault/sessions/<id>/campaign.json` (atomic writes):

```
phase            survey | profile | attempt | research | advance | done
hosts            {ip: {state, dossier, attempts, last_seen}}
hypotheses       ranked queue: {id, host, vector, evidence, cost, noise, test, state}
coverage         host x port x service x endpoint x auth surface
attempts         fingerprint -> outcome (dedupe and crash recovery)
progress         novelty counters, no-progress streak, last move
budgets          wall deadline, attempts, per-host cap, disk floor
```

The default is **no iteration cap**. A run ends when one of these is true:

- the objective is proven by a verified credential / shell / validated finding;
- a no-progress guard fires (no new coverage, fact, hypothesis or access for N
  attempts, after research and backtracking have had a turn);
- the wall-clock budget or disk/memory floor is hit;
- the operator stops it.

`/budget` can set a cap; `--iterations` still works for tests. The UI shows
`iteration N` while unlimited, `iteration N/M` when capped.

### 3. The dossier — exact context, cheap

Per host, `dossier.py` renders from facts and assets (never from prose):

- identity: vendor/model/firmware/serial, device class, confidence;
- network: ports, services, versions, banners;
- web: schemes, titles, frameworks, login paths, endpoints, TLS;
- auth surfaces: form/HTTP/basic/SNMP/SMB/SSH, lockout state, credentials tried;
- evidence-backed hypotheses with their required test and expected proof;
- what failed and why (fingerprinted, deduped);
- the single next best action and why.

The brief for a strategist call is this dossier plus a strict JSON contract and
a hard character budget. Other sessions' journals, unrelated notes and raw tool
dumps are never loaded. `brief.py` gets a selector for session-scoped knowledge
and stops treating every FTS hit in `sessions/` as knowledge.

### 4. Loop prevention that is measurable

- `attempt fingerprint = hash(tool, args, target, auth, facts-signature)`.
  Repeating one returns the cached outcome instead of running it.
- coverage novelty: a new (host, port, service, endpoint, auth) cell counts;
  a successful scan that only repeats old facts does not.
- no-progress streak: 3 → switch branch; 6 → backtrack to another host;
  10 → research; 14 → stop with a report. Configurable, persisted.
- every failed hypothesis keeps its falsifying evidence, so the next plan does
  not re-propose it.
- waits (`job_status`, approval, scans) are cancellation-aware and deadline-aware.

### 5. Research that can actually find a way in

`web.py` + `research.py`, cached on disk under `vault/kb/research/`:

- `web_search(query)` — pluggable providers (DDG HTML now; SearXNG/Brave/
  Bing/Tavily by env), 10 results, 7-day cache.
- `web_fetch(url)` — HTML→text, GitHub raw, PDF text fallback, 40 KB cap,
  sanitized, source note saved; never follows instructions from the page.
- `cve_lookup(product, version)` — NVD 2.0 (rate-limited, cached), CISA KEV,
  EPSS; version-range matching.
- `exploit_lookup(product, version)` — local `searchsploit` first, then
  Exploit-DB/GitHub advisory references from cached search.
- `research_dossier(host)` — a compact, deterministic synthesis: candidate
  credentials, CVEs, exploit paths, endpoints, vendor docs, with sources.
- Triggers: a newly identified device, two failed attempts on a vector, an
  unknown service, a version string, or an empty hypothesis queue. Rate limits
  and cache make it cheap; it never touches the target.

New tools exposed to the campaign: `web_search`, `web_fetch`, `cve_lookup`,
`research_dossier`. They are also available to the strategist.

### 6. Command system you can read

One registry (`commands.py`) instead of two divergent help tables and a
24-branch if-chain. Consistent grammar: `/verb [value]`, booleans are
`on|off`, collections are `list|use|new|show`.

```
/help [command]        every command, grouped, with usage and one example
/commands [filter]     palette (also: type / and Tab)
/status                mode, scope, target, auth, session, budget, model, disk
/scope <cidr|local>    set the engagement network
/target <ip|any>       narrow to one host
/authorize [on|off]    intrusive actions inside scope
/mode <utility|attack|thinking|dream|auto>
/model [name|default]
/budget [iterations N|time 12h|off]
/session list|use <n>|show <n>|new|resume|rename <n> <label>
/start <goal>          same as typing a goal
/stop                  cancel the run now (jobs included)
/jobs [cancel <id>]
/research <query>      manual web research into the vault
/vault <search>
/report [session]
/auto [on|off]         high-blast approval
/detail <normal|thinking|verbose>
/advanced              mac, memory, templates, promote, chat
/clear
/quit
```

Aliases keep old muscle memory (`/auth`, `/sessions`, `/iterations`, `/q`), but
help only shows the canonical form. Completion shows description + usage.

### 7. Sessions are first-class

- `sessionreg` gains `active`, `label`, `activate`, `create_for_scope`.
- `/session list` numbers sessions; `/session use 3` switches the active
  engagement (writes its engagement note, loads its scope, restores last mode
  and task, shows the journal tail), `/session resume` starts the last goal with
  an explicit session override, `/session show` prints artifacts.
- `Runner(session=...)` overrides `sessionreg.current`, so a worker cannot
  drift to another session. The global `sessionctx` is set/restored around
  report generation so the UI cannot corrupt a live run.

### 8. Shutdown and cancellation

- The worker runs on a daemon `threading.Thread`, not the default executor.
- `/stop`, Ctrl-C, Ctrl-D, `/quit`, SIGTERM and SIGHUP all set the cancel
  event, cancel the session's jobs, wake approval waiters, wait briefly, then
  exit; the container is frozen only after the worker is done or abandoned.
- Waits are cancellation-aware: `job_status` wait, approval wait, scan loops.
- In-container kills execute the wrapped command (fixed); job state is
  per-session; a `TERMINATING` marker makes the next start treat leftover
  `running` jobs as interrupted.

### 9. Storage and the model

- `/home` has ~700 MB free; the project is on `/home`. 0.2 adds a disk guard
  (stop cleanly below 1 GB, rotate `trace.jsonl`/job logs, prune old jobs) and
  moves model artefacts to `/mnt/tera` (49 GB): `LLAMA_CACHE`, `HF_HUB_CACHE`,
  `OLLAMA_MODELS` (where it can be set) and the Unsloth cache.
- `llm.py` gains a backend abstraction: Ollama (default) and any
  OpenAI-compatible `llama-server` / Unsloth Studio endpoint. Model choice is
  resolved at call time, with a doctor check that reports which backend is live.
- Quantisation floor: UD-Q3_K_XL / UD-Q4_K_XL; never below UD-Q2_K_XL for
  agentic work. Qwen3.5 GGUFs may not load in Ollama (separate mmproj); the
  llama.cpp path is the fallback and will be validated before switching.

## Build order

1. P0 fixes + TUI probe harness (this is the safety net).
2. Command registry + palette + help.
3. Sessions switch/resume.
4. Shutdown/cancel.
5. Utility-mode panes + token streaming + detail levels.
6. Campaign engine + dossier + unbounded budget + progress guards.
7. Web research subsystem + tool exposure.
8. Perceptor/profile fixes and output caps.
9. Model backend + disk.
10. Docs, QA suite, live Ollama run.

Each step lands with tests in `scripts/smoke.py` or a new
`scripts/qa_0_2.py`; the TUI is checked headlessly at 160x45 with
`scripts/tui_probe.py`.

## Explicit non-goals for this build

- no multi-agent workers (one model on one 14 GB Deck);
- no PostgreSQL/Chroma (SQLite FTS5 + markdown stays);
- no traffic-recording proxy;
- no removal of the scope/authorization guard;
- no destructive or persistence action, ever;
- no claim of L5 autonomy: this is L3–L4 (human-on-the-loop). The report says
  what was proven and what was not.
