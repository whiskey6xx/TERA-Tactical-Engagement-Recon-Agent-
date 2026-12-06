# How TERA-NOVA attacks a target

> **0.2:** attack mode is now the campaign engine (`terranova/campaign.py`).
> The eight-pass description below is the 0.1 fallback (`TERANOVA_CAMPAIGN=0`).
> For the current flow read [PLAN-0.2.md](PLAN-0.2.md).

This is the 0.1 flow. The model is not asked to choose commands. Code picks a
generic template, reads the recon facts, the relevant internal skill and the
matching runbook, writes a full bash automation script **for this session**, and
runs it as a background job in the Kali container. The perceptor turns output into facts; the next pass reads
the facts and the session workspace and decides what is next.

The knowledge and execution layers that are easy to confuse:

| thing | what it is | where it lives | who writes it |
|---|---|---|---|
| **internal skill** | how TERA herself works: tools and when to use them, the pass, workspace, template authorship, approvals/blast radius, container, graphs, sessions, safety | `vault/skills/<skill>/SKILL.md` | `scripts/seed-skills.py` via `terranova/seedskills_internal.py`; read with `skill_list` / `skill_read` |
| **runbook** | the attack scenario: what to do against a device class or scenario (decision trees, workflows, rules) | `vault/runbooks/<name>/` | operator / `scripts/seed-runbooks.py` / thinking mode; read with `runbook_list` / `runbook_read` |
| **kb** | general background reference: guides, application/vendor docs, articles, technique notes | `vault/kb/` | operator / offline modes |
| **template** | a generic automation pattern: metadata plus, optionally, a `script:` bash body | `vault/templates/{devices,network,scenarios,wireless}/*.yaml` | the seeded live library, you, or `/promote` |
| **session script** | the concrete, rendered automation for one target in one session | `vault/sessions/<id>/scripts/` | TERA, at pick time |

The three knowledge layers are **not interchangeable**: read a skill before a
complex action, read the runbook when planning a class, check kb for background.
A template is never copied per target. The library stays generic forever; the
session gets a rendered script.

Current internal skills: `tera-workflow`, `tera-workspace`, `tera-templates`, `tera-jobs`, `tera-approvals`, `tera-container`, `tera-graphs`, `tera-sessions`, `tera-safety`.

---

## The loop

One iteration is one full pass, not one decision:

```
   explore  read the asset graph and the session's working state
      |
   recon    gather only what is missing - a later pass does not re-scan
      |
   overview read coverage: what is known, tested, or still untested
      |
   pick     choose the generic template that fits the facts, skipping tried ones
      |
   script   render this target into it, guided by the class's runbook;
            optionally look things up on the web; write a full bash script
      |
   execute  start that script as a background job in the Kali container
      |
   monitor  timed checks: job_status every N seconds; a long job keeps running
      |
   review   facts, milestones, the saved plan instance, the job log
      |
   improve  record why; refine the script for the next pass if it half-worked
      |
   bounce   a confirmed hypothesis is promoted into the asset graph
      |
   completion  prove_goal?
      |
   debounce    compare asset revision + exploration node count with the pass
               start: changed -> next pass, quiet -> end the run
```

The run stops for exactly three reasons: **the objective is proven**, **a pass
leaves both graphs unchanged (debounced)**, or **the iteration budget is gone**.
A model claiming success is none of them. Every ending - proven, debounced,
budget-stopped - writes the engagement report, including what was not achieved.

The key change from a one-command-per-step agent: **execution is a script, not a
tool call.** A pass starts the script and moves on; monitoring is a timed
`job_status` check, so the interface and the model never block on a five-minute
sweep.

### Bounce and debounce — how the loop really ends

The two graphs are linked by anchors, but being linked is not the mechanism; the
mechanism is the transaction between them:

1. **Bounce.** A pass runs a plan. If its success condition holds, the fact node
   it produced is *confirmed*: the node's meta is set `confirmed: true`, its
   anchor assets are upgraded from `confidence: observed` to
   `confidence: confirmed` (`terranova/tree.py::confirm_assets`, which also bumps
   the monotonic asset revision), and a `confirms` edge node is appended to the
   exploration graph (`terranova/graph.py::bounce_confirmed`). Failed attempts
   stay in the exploration graph as hints but are never bounced.
2. **Debounce.** At the start of a pass the workflow records the asset revision
   and the exploration node count; at the end it compares them
   (`terranova/workflow.py::run`). A pass that changed either graph continues the
   loop. A pass that changed neither means there is no uncovered direction left:
   the runner reports **"Debounced"**, stops, and writes the report
   (`terranova/runner.py`). The 800 ms write debounce in `debounce.py` is a
   different, smaller thing: it coalesces the several writes of one tool call so
   planning happens on a settled graph, not a half-written one.
3. **Focus.** The exploration graph is not a diary: pending frontier intents are
   read as the focus list (`graph.focus_assets`), the pass targets their anchored
   host before anything else, and a pending intent's template is resumed before a
   new one is chosen. Untested assets from the coverage map fill the focus list
   when no intent is pending.

```
pass N: asset rev 12 -> 15, exploration 8 -> 11   => graph moved, continue
pass N+1: asset rev 15 -> 15, exploration 11 -> 11 => quiet, debounced, report
```

This is ARTEX's `graph-change debounce` with its event loop flattened into our
synchronous pass: same two graphs, same anchors, same "no new direction means
done" stop condition, without the planner-wake daemon.

### When both graphs go quiet

The debounce still notices a quiet pass, but it no longer ends the run on its
own. Before stopping, Tera reviews the goal: it re-sweeps the network for
newly-joined devices, port-scans hosts that have no services yet, runs nuclei
against the first web target, and takes one extra rotated recon probe. If that
turns up a new direction the run continues; after two fruitless reviews it
stops with a report saying the objective was not proven.

Nuclei findings are not trusted on first sight: the exact template is re-run
against the matched URL. Reproduced findings are saved as `confirmed` with the
matching evidence; unreproduced ones stay `observed`. Both are recorded in the
asset tree with template, severity and matched URL.

### When the target goes away

A wireless AP can drop mid-engagement; the target that answered on port 80 is
suddenly a black hole. Every pass starts with a cheap reachability check against
ports this session already proved open (TCP connect, then ICMP). If none answer:

- the pass reports `reach target: 192.168.x.1 stopped answering ...`;
- the monitor stage names the failed step and its first output line (so the
  journal shows *why*, not just that it failed);
- no graph writes happen, so the loop's debounce ends the run immediately
  instead of spending three passes on timeouts, and the report is written.

That is the intended behaviour when the link is gone: stop, report, and let the
operator bring the AP back. `/stop` at the keyboard also records an explicit
"cancelled by operator before the objective was proven" in the journal.

### Watching a pass

Each stage reports as it finishes, so the execution pane shows the loop while it
runs rather than after the fact:

```
── iteration 2/8 ──────────────────
 ✓ explore     5 attempt(s), 2 fact(s), 1 plan(s) tried
 ✓ recon       nothing missing (9 fact(s) held)
 ✓ overview    coverage 33% · 2 fact(s) · 0 pending intent(s)
 ✓ pick        appliance-login (access)
   · web-appliance from 9 facts; appliance-login is the best fit not yet tried
   · runbook attack-router read; 2 candidate credential paths
 ✓ script      vault/sessions/00001/scripts/143012-a1b2.sh (38 lines)
 ✓ execute     job 143012-a1b2 started in tera-kali
 · monitor     job running (12s) - no success fact yet
 ✓ focus       pending: host-192.0.2.10
 ✓ improve     next pass: refine the login step and re-check the job
 ✓ bounce      confirmed 2 fact(s), 1 asset(s)
 ✓ debounce    asset rev 14 -> 16, exploration 9 -> 12
```

`·` lines carry the reasoning: why this template, what the recon found, what the
runbook suggested, what the last attempt taught it. A sandboxed job keeps its
full log; click a line or press **Ctrl-E** to expand the exact command and the
first lines of output.

---

## Pick → script → execute → monitor

### 1. Pick — the template, the facts, the runbook

The pick stage is deterministic and costs zero tokens:

0. before a complex action, read the relevant internal skill with
   `skill_list` / `skill_read` (e.g. `tera-jobs` before automating, `tera-approvals`
   before a high-blast step);
1. classify the target from the facts (`terranova/profile.py`);
2. ask `terranova/planner.py` for the best-fitting template not yet tried in
   this session (`requires` all hold, `signature` matches, stage order, noise);
3. read the **runbook** for that class with `runbook_read` — the `class:` / kind
   of the template names it, e.g. routers → `attack-router`, Windows →
   `attack-windows`, servers → `attack-server`. Runbooks are scenario notes, not
   commands: they tell TERA which paths are worth trying and what the success
   signal is. They are not the internal skills (those teach the tooling);
4. if the target is identified and this is not the first pass, optionally look
   things up on the public web (capped, never touching the target);
5. hand the result to the script stage.

If no template fits, the pass gathers the facts a template needs (rotating
probes) instead of inventing commands. A generic template may be created, but
only as a reusable one — see [ADD-A-TEMPLATE.md](ADD-A-TEMPLATE.md).

### 2. Script — a full automation for this one session

The script stage renders the template's `script:` body (or its structured steps)
against this target and the facts it has proved. Placeholders are the only things
that vary:

| placeholder | becomes |
|---|---|
| `{target}` | the host being attacked |
| `{url}` | `https://<target>/` |
| `{net}` | the engagement network, e.g. `192.168.1.0/24` |

The result is a complete bash script written to
`vault/sessions/<id>/scripts/<job>.sh`, with a header naming the template, the
target, the runbook and the facts it was rendered from:

```bash
#!/bin/bash
# TERA automation - template appliance-login
# target 192.168.1.1 | runbook attack-router
# facts device:model=CR1000B, web:ui, upnp:exposed
# generated for this session; the library template stays generic
...
```

The session script may be refined on the next pass: if it produced facts but not
access, the next version keeps the steps that worked and makes the failures
non-blocking. That new version is still a script for **this** session. It never
becomes a library template on its own — `/promote` is the only path back, and it
restores placeholders and strips every session value first.

### 3. Execute — a background job in the Kali container

Execution starts the script as a job. The tools are the same ones the model can
see; a template script and the model both go through them:

| tool | what it does |
|---|---|
| `run_script(script, purpose)` | write and start a bash automation script; returns a job id immediately (blast radius: high — approval-gated unless `/auto on`) |
| `job_status(job_id, lines)` | status and the tail of a job's log; an empty id lists every running job |
| `job_cancel(job_id)` | stop a job: the host process group **and** the script inside the container |

The script runs in `tera-kali` through the same sandbox as every other tool.
Jobs are recorded in `vault/sessions/_system/jobs.json`, so a restarted interface can still
tail or cancel one.

### 4. Monitor — timed checks, not a blocking wait

Monitoring is a loop of timed checks: `job_status` every N seconds. It reports
one of `running | done | failed | lost | cancelled` and the last lines of the
log, so a megabyte of scan output never lands in the model's context.

- a **quick** job settles during the pass and the pass reviews it normally;
- a **long** job stays running. The pass does not block on it: it records the job
  id, reports `job running`, and the **next pass re-checks the same job** before
  starting anything new. That is what lets a slow nmap or nuclei batch survive
  the iteration boundary;
- a job that stops producing progress is cancelled (`job_cancel`), and a timed
  command always has a hard timeout — a wait is not a hang.

The script and its log stay in the session workspace, so the exact automation a
target received is auditable after the run.

---

## The session workspace

A session is one engagement (one network), numbered `00001`, `00002`, ... Every
run on that network appends to the same session. Everything created for or
during the session lives in one folder:

```
vault/sessions/00001/
  journal.md      session diary: one dated entry per session, first person - what
                  was found, tried and changed each iteration, and the decision
  trace.jsonl     machine trace (prompts, decisions)
  events.jsonl    every tool call, timestamped
  report.md       the engagement report
  scratch/        throwaway working files for this session
  plans/          rendered plan instances, one file per executed plan (audit)
  tasks/          todolist, facts, tried templates - the working memory
  scripts/        generated automation scripts and their *.log job logs
  graphs/         this session's graph - never shared with another session
  notes/          findings, ideas and improvements for this session
  assets/         this session's asset graph: hosts/, services/, findings/,
                  credentials/
```

All of these are created with the session. `vault/sessions/_system/` holds the
machine's own files, not user content:
`index.sqlite`, `state.json`, `sessions.json`, `jobs.json`, `outcomes.jsonl`,
locks, logs and the engagement note. Graphs and assets are per session.

The journal is a **diary**, not a run log dump. One entry per session, written in
first person and dated, describing what happened each iteration:

```markdown
## 2026-12-04 11:00 — first look

I swept the /28 and found the gateway and two clients. The gateway answers on
443 with a self-signed cert and a login form, so I read `attack-router` and
picked `appliance-login`. The script is running; I am checking it every 20s.
The serial-as-password path looks promising, but I don't want to burn three
attempts on a guess. Mood: curious, careful.
```

The workspace is the thing you read back, archive, or delete as a unit. The
vault root stays small and timeless: Tera's personal journal (`vault/journal/`),
`kb/`, `templates/`, `runbooks/`, `sessions/` (see the table at the top).

---

## A network engagement is a sweep, then a series of hosts

When the scope is a network and no host is named, the run does not have a target
yet. It has a network:

```
sweep    net_scan on the CIDR -> live hosts + their open ports in the asset graph
target   the host with services and no attempt yet (never the network address)
plan     the usual pick -> script -> execute cycle, one host at a time
```

The sweep happens once. A second pass sees the hosts already known and does not
re-scan the subnet. Each attempt is recorded against the host, so the next pass
moves on instead of repeating the first machine.

### When the network blocks you

A sweep of a whole subnet has three failure modes that look identical from the
outside — nothing found — and need different answers:

- **Too slow.** `/24` at the quiet profile's `-T2` runs past the scan timeout.
  Network discovery therefore gets `-T4 --max-retries 1 --host-timeout 30s`, and
  a bound sweep takes about 20 seconds on a normal LAN.
- **A refusal is an answer.** A hardened host that RSTs every port is alive, so
  discovery keeps hosts that refuse. It does **not** pass `--open`: nmap omits
  hosts with no open ports entirely from the XML, so the refusal never reaches
  the parser.
- **Everything refuses.** If every address in the range refuses and none exposes
  a service, that is not 255 machines — it is client isolation or a device
  blocklist (guest Wi-Fi, a router that blacklisted this machine). The scan says
  so and saves nothing.

When isolation is detected the pass does not stall immediately: it records the
fact `net:isolated` and runs one workaround template per pass — MAC rotation,
alternate gateway paths, a spare radio brought up as a second client, or a
passive monitor capture. Those templates live in `vault/templates/wireless/`
with `requires: [net:isolated]`, so the ladder can be extended without touching
the workflow. See [WIRELESS.md](WIRELESS.md).

A timed-out scan also cleans up after itself: killing the `distrobox` wrapper
does not stop the nmap inside the container, so the timeout runs `podman exec
pkill` for that binary and target. Without it a "finished" run could leave scans
sweeping the LAN half an hour later.

Every pass ends with a **recap**: one deterministic paragraph naming the device,
its open services, what the script did and what is newly interesting, shown in
the console and written into the session journal. The operator should not have
to read the execution pane to understand what happened.

---

## Appliance logins: a form, or a session cookie

SOHO appliances answer on 80/443 but many of them — OpenWrt/LuCI and the ISP
firmware built on it — have **no password field to fill**. The page is a
JavaScript application that authenticates with a form or JSON POST and answers
with a session cookie. `x-luci-login-required` is the tell.

`web_login` therefore has two paths:

| path | when | how success is judged |
|---|---|---|
| browser form fill | a password field exists on the page | session cookie appears and the page changes |
| HTTP login (`access.http_login`) | no form on the page | a session cookie is set **and** a protected page answers without the login form |

**One device needs its own protocol.** The Verizon CR1000B's login page is a Vue
application with no usable form, and its auth is not stock LuCI either. The flow
was recovered from the firmware's own bundle:

```
GET  /loginStatus.cgi   ->  {"loginToken": "<32 hex>", "islogin": "0", ...}
POST /login.cgi         ->  luci_username = SHA512(MD5_hex(username))
                            luci_password = SHA512(loginToken + MD5_hex(password))
                            luci_token, luci_view, luci_keep_login
```

A 403 whose body carries `timeout` means the UI has **locked out**; that ends the
credential work for the run rather than extending the lock. `web_login` detects
this firmware from `/loginStatus.cgi` before any browser is launched.

For other LuCI-family firmware the HTTP path tries the shapes it uses, most
specific first: JSON-RPC (`/cgi-bin/luci/;stok=/login?form=login`), the classic
form (`/cgi-bin/luci`), newer LuCI (`/cgi-bin/luci/`), and the ISP skin
(`/login.cgi`). A cookie alone is not accepted as success — some firmware sets
one on every visit.

---

## Web research, but only when stuck

After two failed passes the workflow may look something up:

1. `web_research` — public web search, capped at **3 per run**, never touching
   the target;
2. `explore_search` — the local Exploit-DB mirror, offline.

Both are capped and neither is in the model's tool surface. The result is
written into the session's `notes/` and `tasks/`, so the next script reads it.
The web is the operator's connection and it is slow; it is a last resort, not a
planning step.

---

## What is deterministic and what is not

| decision | made by |
|---|---|
| what to attack next | code (the workflow + the asset graph) |
| whether to keep going | code (prove_goal or the budget) |
| which template fits | code (`planner.choose`) |
| which runbook is read | code (the template's target class) |
| what the session script contains | code (render + runbook + facts) |
| whether a job succeeded | code (exit code + facts) |
| whether the goal is proven | code (`_proof`: a verified credential, or a finding whose text is *strongly* about access — and never a negated one like `unauthenticated`) |
| the summary, the notes, the steer | the model |

The model reads a brief that names one step and one exact call. If it spends the
iteration on bookkeeping, the runner performs the dispatched action itself and
says `auto:` in the console. Nothing in the attack path depends on the model
choosing correctly.

---

## Safety rails (enforced in code)

- **Scope and focus**: every target normalised and checked before a tool runs;
  `run_command` honours the focus too, so the guard cannot be shelled around.
- **Authorization**: attack mode refuses to start at all without `/auth`.
- **Approval**: credential attempts, `engage`, exploits, uploads and
  `run_script` are high blast; they stop and ask. The step waits for
  `/confirm <token>`; a confirmed call runs in place, an unanswered one is
  refused. The agent never approves itself.
- **Attempt caps**: appliance logins lock out, so `web_crack` stops at three.
- **Idempotence**: a read-only scan is never repeated within a run.
- **Memory**: the loop stops cleanly before the kernel OOM-kills the process,
  which on a 14 GB Deck with a 9B resident is a real risk.
- **No persistence, no evasion, no anti-forensics, no destructive commands** —
  refused, with tests proving the refusal.

---

## Container lifecycle

`./tera` thaws the Kali container before the interface starts (`podman unpause`
if paused, `podman start` if stopped). `/exit` (or ctrl-D, or closing the window)
cancels running jobs, kills orphan scanner processes inside the container, and
freezes it (`podman pause` — CPU stopped, memory kept, resume is instant). An
abandoned run can leave `nmap`, `nuclei` or `ffuf` running inside; the freeze
cleans those up so a "closed" interface cannot keep scanning.

`TERANOVA_FREEZE_CONTAINER=0` disables freezing (the container then stays
running between sessions, as it did before).

---

## Where things live

```
terranova/
  template_seed       seeds vault/templates/ on first run
  planner.py          choose and render a template; render the script
  executor.py         run a rendered plan and review the result
  jobs.py             background scripts in the container
  workspace.py        the session workspace layout
  container.py        thaw / orphan cleanup / freeze the Kali container
  profile.py          classify a target from facts
  percept.py          tool output -> facts
  milestones.py       M1-M11 scoring
  tools.py            the 41 tools a template script or the model can call
  workflow.py         one attack iteration: the whole pass
  runner.py           the loop (decision loop, or iteration workflow)
  skills.py           loads the internal skills in vault/skills/
  runbooks.py        loads the scenario runbooks in vault/runbooks/
vault/
  journal/            Tera's personal diary (global, not per session)
  kb/                 general reference knowledge (guides, docs, articles)
  runbooks/           scenario runbooks (seeded by scripts/seed-runbooks.py)
  sessions/<id>/      one workspace per engagement (tree above)
  sessions/_system/   index, state, registry, jobs, outcomes, locks, logs,
                      engagement note
  skills/<skill>/SKILL.md   internal operational skills (skill_list / skill_read),
                      seeded via terranova/seedskills_internal.py
  templates/          the live template library (seeded from the package)
    devices/          per-device-class templates
    network/          network-sweep templates
    scenarios/        composite/campaign templates
    wireless/         radio, MAC-rotation and isolation workarounds
```

Runbooks and internal skills are seeded with
`./venv/bin/python scripts/seed-skills.py` (internal skills via
`terranova/seedskills_internal.py`). The vault template library is reloaded on
mtime, so editing a template applies without a restart.
