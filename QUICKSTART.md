# QUICKSTART

Everything below assumes the code lives in the folder that also has the venv.
Install it first with `./install.sh` (see README.md).

## 0. Where everything lives

One folder, one venv, nothing to merge:

```
TERA-Tactical-Engagement-Recon-Agent-/
  tn                wrapper: always runs the venv python
  tera              wrapper: the interface, and the container lifecycle
  main.py           CLI
  terranova/        the package (seeds vault/templates/ on first run)
  scripts/          smoke test, benchmark, GPU tuner, runbook seeder, detectors
  docs/             architecture + how to add your own template/tool
  vault/            your data: journal, kb, runbooks, sessions, skills, templates
  venv/             the python env everything runs in
```

```bash
cd TERA-Tactical-Engagement-Recon-Agent-
./tn --doctor
```

`./tn` is a two-line wrapper that calls `venv/bin/python main.py "$@"`. Use it
and the shell's active environment stops mattering. The equivalent explicit
form is `./venv/bin/python main.py ...`.

Everything below is run from that folder.

### The vault — six folders

```
vault/
  journal/     Tera's personal diary (global, not about one session)
  kb/          general reference: guides, application/vendor docs, articles,
               technique notes
  runbooks/    scenario runbooks: what an attacker does against a device class
               or scenario (.md: decision trees, workflows, rules)
  sessions/    one workspace per engagement (journal.md, trace.jsonl,
               events.jsonl, report.md, scratch/, plans/, tasks/, scripts/,
               graphs/, notes/, assets/), plus sessions/_system/
  skills/      internal operational skills: how TERA herself works; read with
               skill_list / skill_read
  templates/   generic Kali automation templates (YAML; placeholders only)
```

`scripts/seed-runbooks.py` seeds `vault/runbooks/`; `scripts/seed-skills.py`
seeds `vault/skills/` (internal
skills via `terranova/seedskills_internal.py`); templates are seeded into
`vault/templates/` from the package on first run.

### Three knowledge layers — not interchangeable

| layer | what it teaches | where | read it with |
|---|---|---|---|
| **internal skills** | how TERA works: tools, the pass, workspace, template authorship, approvals, container, graphs, sessions, safety | `vault/skills/<skill>/SKILL.md` | `skill_list`, `skill_read` (always available) |
| **runbooks** | the attack scenario: what succeeds against routers, Windows, printers, NAS, IoT, hotspots, TLS, Wi-Fi clients; credential/spray/AD/CVE tactics | `vault/runbooks/<name>/` | `runbook_list`, `runbook_read` |
| **kb** | background reference: guides, app/vendor docs, hacking articles, technique notes | `vault/kb/` | `vault_search`, `vault_read` |

Read a skill before a complex action (`skill_read tera-jobs` before running
automation, `tera-approvals` before a high-blast step). Read the runbook when
planning a class (`runbook_read attack-router`). Check kb for background when a
device or protocol is unfamiliar.

Current internal skills: `tera-workflow`, `tera-workspace`, `tera-templates`, `tera-jobs`, `tera-approvals`, `tera-container`, `tera-graphs`, `tera-sessions`, `tera-safety`.

### Runbook vs template vs script

These three are the execution layers, and they are not the same as the
knowledge layers above:

| layer | what it is | where |
|---|---|---|
| **runbook** | the scenario: steps, decision trees, success signals, boundaries | `vault/runbooks/<name>/` |
| **template** | generic automation: `class`/`category`/`stage` metadata, placeholders, optional `script:` body | `vault/templates/{devices,network,scenarios,wireless}/` |
| **session script** | the full bash automation TERA writes for one target in one session | `vault/sessions/<id>/scripts/` |

A template is never copied per target or per session: TERA renders it, plus the
recon facts and the class runbook, into a session script and runs that as a
background job. The live library is `vault/templates/` — seeded from the package
on first run, then editable by you; auto-created generic templates land there
too. `/promote` is the only path from a successful session plan back into it, and
it keeps only placeholders.

One pass through the loop, with the tools involved:

```
skill_read (what you need about your own tooling) -> pick template
     -> read class runbook -> write session script
     -> run_script (starts the job, returns a job id immediately)
     -> job_status every N seconds (a long job keeps running; the next pass
        re-checks it) -> job_cancel if it is going nowhere
```

---

## 1. Turn the GPU on — do this first

Without it, Ollama drops the Van Gogh iGPU and runs on CPU at ~18 tok/s
prefill versus ~707 available. Every step is ~40x slower than it needs to be.

```bash
sudo ./scripts/ollama-tune.sh
./venv/bin/python scripts/bench.py    # measure it
ollama ps                         # PROCESSOR must say 100% GPU
```

If `ollama ps` still says `100% CPU`, the drop-in did not take:

```bash
systemctl cat ollama | grep IGPU     # should show OLLAMA_IGPU_ENABLE=1
journalctl -u ollama -n 40 | grep -i "dropping integrated"
```

---

## 2. Verify the install

```bash
./venv/bin/python scripts/smoke.py   # temp vault, never touches yours
./tn --doctor
./tn --list-models
```

`smoke.py` must pass. It never touches your real vault.

---

## 3. First real run (utility)

The 2b is too weak to be useful — it loops. Use `9b`, and `4b` if you need
speed.

```bash
# simplest possible
./tn --mode utility \
    --model 9b --goal "check what is listening on this host"

# with a machine-checkable stop condition: the run is only accepted if this exits 0
./tn --mode utility --model 9b \
    --goal "bring up the report server" \
    --verify "curl -sf http://127.0.0.1:8080/health"
```

Every run writes into its **session workspace** (`vault/sessions/<id>/`, one
session per network, numbered `00001`, `00002`, ...). All the subfolders are
created with the session:

```
vault/sessions/00001/
  journal.md      the session diary: one dated entry per session, first person
  trace.jsonl     prompt + answer + decision trace
  events.jsonl    every tool call, timestamped
  report.md       the engagement report
  scratch/        throwaway working files for this session
  plans/          rendered plan instances (audit)
  tasks/          todolist, facts, tried templates (working memory)
  scripts/        generated automation scripts and their *.log job logs
  graphs/         this session's graph
  notes/          findings and ideas for this session
  assets/         this session's asset graph (hosts, services, findings,
                  credentials)

vault/sessions/_system/   machine files: index.sqlite, state.json,
                          sessions.json, jobs.json, outcomes.jsonl, locks,
                          logs, engagement note
```

The session journal is what you read later; `trace.jsonl` and `events.jsonl` are
the machine record. Graphs and assets are per session — nothing from one
engagement bleeds into another. Tera's own personal journal is separate, at
`vault/journal/`, and is global across engagements.

---

## 4. Attack mode

Scope and authorization are required for intrusive actions.

```bash
./tn --mode attack \
    --scope 192.168.50.0/24 \
    --objective "domain admin" \
    --authorized \
    --goal "map the lab and find a path to the domain controller"
```

What each flag does:

| flag | effect |
|---|---|
| `--scope` | writes the engagement note under `vault/sessions/_system/`; every command must fall inside it |
| `--objective` | the planning goal; seeds the session's todolist |
| `--authorized` | permits intrusive actions (`ssh`, `smbclient`, `nc`, `curl`, credential validation) |

**One session per network.** The first run on a scope becomes session `00001`;
every later run on the same network appends to it. Interrupting a run loses
nothing: run the same scope again and TERA picks up the session's state
(`vault/sessions/00001/tasks/`) instead of starting over.

Inspect and deliver:

```bash
./tn --sessions                  # every session, one per network
./tn --session 1                 # one session (00001), with its artifacts
./tn --attackpath                # where you are on the privilege rungs
cat vault/sessions/00001/journal.md     # the diary for this engagement
```

In the interface, `/report` writes `vault/sessions/<id>/report.md`.

---

## 5. Offline modes

No network. Cheap and safe to run any time.

```bash
./tn --mode thinking    # turns past runs into kb/ technique notes
./tn --mode dream       # consolidates, dedupes, promotes knowledge notes
```

---

## 6. The interface — `./tera`

```bash
./tera
```

Boots straight into a chat. No flags, no mode names — say what you want and
TERA picks the mode.

`./tera` also **thaws the Kali workbench** before the interface starts
(`podman unpause` if paused, `podman start` if stopped). On exit (`/exit`,
ctrl-D, or closing the window) it cancels running jobs, kills orphan scanner
processes inside the container, and **freezes** it (`podman pause`). That keeps
an idle container from waking the Deck for every log line.
`TERANOVA_FREEZE_CONTAINER=0` disables freezing.

**One click:** it is in your application menu. Search "TERA" in the KDE launcher
(entry: `~/.local/share/applications/tera-nova.desktop`, runs in konsole).

**One command, anywhere:** `./tn` with no arguments also boots the interface.

- if the target stops answering on every port it previously had open, the pass
  stops early (debounced) with a reason and writes the report, instead of
  burning iterations on timeouts;

## State you can trust

The model never decides what is true by itself:

- tool output is parsed in Python into typed facts (ports, services, devices,
  credentials) and into the asset/exploration graphs;
- a finding or credential written *by the model* needs a verbatim quote from
  this run's tool output (`asset_upsert` refuses otherwise);
- each brief carries a computed `TARGETS / CREDS / PROVEN / DEAD ENDS` block;
- the model-driven modes finish with one JSON object (`status`, `summary`,
  `evidence`, `next`) and get one repair turn if they answer in prose.

### Slash commands

One grammar: `/verb [value]`, booleans are `on|off`, collections are
`list|use|show|new`. Type `/` and press Tab for a filtered palette; every name
below has an old alias that still works (`/auth`, `/sessions`, `/iterations`,
`/q`). `/help <command>` shows usage and examples.

| command | effect |
|---|---|
| `/start <goal>` | start a task (typing a goal does the same) |
| `/stop` | cancel the run and its jobs |
| `/status` | mode, scope, target, auth, session, model, limits, disk |
| `/mode utility\|attack\|thinking\|dream\|auto` | force a mode |
| `/model [name\|default]` | list or switch model (`deephat`, `9b`, `4b`, `2b`) |
| `/budget [iterations N\|time 8h\|off]` | limits; attack is unlimited by default |
| `/jobs [cancel <id>]` | background jobs |
| `/approve [token\|all]` | approve the pending high-blast action |
| `/scope <cidr\|local>` | set the engagement network |
| `/target <ip\|any>` | narrow to one host |
| `/authorize on\|off` | allow intrusive actions inside scope |
| `/exclude <ip\|none>` | never touch a host (e.g. TERA's own machine) |
| `/noise quiet\|balanced\|aggressive` | scan pacing |
| `/breadth on\|off` | recon across the whole scope |
| `/auto on\|off` | run high-blast actions without asking |
| `/session list\|use <n>\|show <n>\|new\|resume\|rename <n> <label>` | switch, inspect, resume |
| `/research <query>` | search the public web, save a dossier |
| `/vault <query>` | search the vault |
| `/report [session]` | write the engagement report |
| `/help [command]` | grouped help, or one command in detail |
| `/detail normal\|thinking\|verbose` | how much activity the right column shows |
| `/advanced` | operator tools (mac, memory, templates, chat) |
| `/fresh` | archive the vault and rebuild a fresh install (`/fresh confirm`) |
| `/clear` · `/quit` | clear panes · exit (stops jobs, freezes workbench) |

The left pane is **output**: what you asked, what TERA concluded, and short
thinking cues. The right column is **thinking** over **tools**: streamed model
reasoning and live tool cards (name, arguments, status, output on Ctrl-E).

### The workbench (Kali tooling)

The scanners do not run on the host. They run in a Kali container kept on the
SD card, so the immutable OS is never touched:

```bash
sudo ./scripts/format-sdcard.sh        # ext4 workbench at /mnt/tera
sudo ./scripts/tera-workbench.sh       # podman storage + distrobox
distrobox create --name tera-kali \
    --image docker.io/kalilinux/kali-rolling \
    --home /mnt/tera/homes/tera-kali
./scripts/kali-bootstrap.sh            # nmap, nuclei, sqlmap, hydra, nxc, ...
```

Check it:

```bash
./tn --doctor          # shows the sandbox backend and container binaries
./scripts/kali-bootstrap.sh --check
```

The workbench is frozen between sessions; `./tera` thaws it. If a run is
abandoned, the freeze step kills whatever scanner it left running inside the
container, so a closed interface cannot keep scanning.

If the container is missing, `vuln_scan` and `content_discovery` refuse rather
than silently falling back to host binaries — you will see a clear error.

### A real session

```
./tera
◢ tera ❯ /scope 192.168.1.0/24
◢ tera   Scope locked to 192.168.1.0/24.
◢ tera ❯ /auth
◢ tera   Authorization on — I can test credentials and connect now.
◢ tera ❯ scan the router and tell me what's exposed
◢ attack  scan the router and tell me what's exposed
   ◢ sweeping → nmap -sn 192.168.1.0/24
   ◢ knocking → http://192.168.1.1/
   ...
```

Small talk is answered instantly without touching the model ("hey", "who are
you", "thanks"), so the interface stays responsive between runs.

### How the mode is chosen

Deterministic, costs no tokens:

| you say | mode |
|---|---|
| scan / exploit / root / lateral / a CIDR | attack |
| review / technique / learn from | thinking |
| consolidate / dream / clean up memory | dream |
| anything else | utility (or the last mode) |

Override with `/mode` whenever the guess is wrong.

---

## Sanity check without a model

`--dry-run` exercises the whole pipeline with no LLM call — the fastest way to
confirm plumbing, gating and artifact generation:

```bash
./tn --mode attack \
    --scope 10.0.0.0/24 --authorized --dry-run --iterations 1 --goal "map"
```

A dry attack run still walks the iteration workflow - recon, planning, the
script and job plumbing - but the tools are not executed, so it ends when the
iterations run out rather than claiming the objective. Expect `status=turn-limit`
(or `complete` only if a proof already exists in the vault) plus a populated
session workspace `vault/sessions/<id>/tasks/` with the todolist, facts and
tried templates.

---

## Bring your own tooling

`docs/ADD-A-TOOL.md` has the contract. Short version — subclass
`smolagents.Tool`, register one line, add the name to a mode:

```python
from terranova import tools
tools.CATALOG["my_tool"] = MyTool
```

Your tool gets `ctx.scope`, `ctx.authorized`, `ctx.events` and `ctx.log()`
automatically, and inherits the scope gate if you call
`policy.evaluate(...)`.

---

## Wireless

A spare radio (USB adapter) becomes the attack link: its own MAC and lease, and
the local subnet prefers it, so scans do not touch the connection you are typing
on. `/mac` shows the radios, rotates the attack MAC when a network blocks it, and
`/mac auto off` disables automatic rotation. Isolated networks get a workaround
ladder of templates rather than a stall. Full detail: [docs/WIRELESS.md](docs/WIRELESS.md).

---

## The camera box

Next to the wordmark is a framed feed: TERA's portrait, filtered so it looks
like a camera on a CRT - dithered to the interface palette, scanlined, with a
little bloom and a live REC clock. The face changes with what she is doing:

| state | expression |
|---|---|
| idle | content, occasionally glancing away |
| working | talking |
| thinking | smug |
| done | cheering |
| blocked | sad, facepalm, angry |
| alert | surprised, wide-eyed |

It needs a terminal that draws pictures (Konsole 22.04+, kitty, wezterm,
ghostty). Text-only terminals automatically get the braille version of the same
portraits instead, in the same banner.

If the box is drawn but empty, check the terminal itself:

```
./venv/bin/python scripts/avatar_probe.py    # prints one sixel, one kitty test picture
TERANOVA_AVATAR=braille ./tera               # force the text portrait
```

A failed paint now leaves a breadcrumb in `vault/sessions/_system/tui.log` instead of
disabling pictures silently.

```
TERANOVA_AVATAR=braille   # force the text portrait
TERANOVA_AVATAR_GAP=0     # box hugs the wordmark instead of aligning to the divider
TERANOVA_AVATAR_PROTOCOL=kitty   # try kitty graphics instead of sixel
```

---

## Talking to her

You do not need a command to say hello:

```
▸ you    hey
◢ tera   Terminal's warm, Operator. What are we hitting?
```

Enter runs exactly what you typed, and `/help` prints the command list in
groups with descriptions. Small talk is
answered from a fixed set of in-character lines, so it costs no model call and
never starts a run. Without `/mode`, every request is classified:
an attack word or a CIDR starts an attack run, a review or consolidation request
runs `thinking`/`dream`, and anything else is `utility` - it does not stay in
the last mode.

For a real conversation rather than a canned line:

```
/chat what should I try on a locked-out router?
```

That is one model turn with a short persona brief and the current scope. It runs
no tools, writes nothing and is not recorded as a session. If you want her to
*do* something, ask for it as a request, not in `/chat`.

Starting an attack, either way:

```
/mode attack          # says what it still needs: scope, /auth
give me root on 192.168.1.1
```

```
/attack give me root on 192.168.1.1     # or both in one line
```

If anything is missing you get a warning, not silence:

```
◢ tera   nothing started: attack mode needs /auth
           type /auth, then send the goal again.
```

Mode selection, for reference:

| how you start it | what runs |
|---|---|
| no `/mode` | the request decides; non-work requests are `utility` |
| `/mode utility` | utility, regardless of the words in the request |
| `/mode auto` | back to request-based selection |
| `/mode attack` etc. | that mode, until you change it |

---

## How a run ends

The loop is graph-driven, not chat-driven. Each pass ends by comparing the asset
graph revision and the exploration node count with the pass start:

- a confirmed hypothesis is **bounced** into the asset graph (facts become
  `confidence: confirmed`, a `confirms` edge is added to the exploration graph);
- if either graph changed, the next pass runs;
- if neither changed, the graphs are **debounced** and the run stops;
- the objective being proven still ends the run immediately.

Every ending - proven, debounced, or out of budget - writes
`vault/sessions/<id>/report.md` saying what was and was not achieved.

## What an iteration tells you

Each iteration ends with one or two plain sentences in the console - what the
device is, what was found, and whether the plan worked:

```
◢ 192.0.2.10 - an example gateway with 21/ftp, 53/domain, a web
  interface open. New this pass: a web interface. Tried soho-router-access; it
  did not land.
```

It is deterministic (no model call, no waiting), it names the device and its
services, and it is written into the session's diary
(`vault/sessions/<id>/journal.md`) so you can read the history later.

## Approvals and auto mode

A high-blast action (credential tests, logins) asks first. The prompt is short
enough to answer without typing an id:

```
◢ approval needed: web_crack 192.0.2.10:password-only
  /confirm K7QF   — or just /confirm   (token K7QF)   300s left
  /auto on stops asking for the rest of the session
```

- a bare `/confirm` approves the newest request; `/confirm <token>` a specific
  one; `/confirm all` clears the queue
- the gate waits **5 minutes**, then refuses and lets the run continue
- `/auto on` disables the gate for the session (every grant is still logged);
  `/auto off` restores it, and the footer shows `auto-approve` while it is on

---

## Sessions

Every engagement keeps everything it creates under one session id: the diary,
the machine trace, the generated scripts and job logs, the rendered plans, the
working state and the report.

**One session per network.** Start a run on a network and it becomes session
`00001`; every later run on the same network appends to that session, and moving
to a new network allocates `00002`, `00003`, ... Numbers are chronological and
short enough to keep in your head.

```
vault/sessions/00001/
  journal.md      the session diary: one dated entry per session, first person
  trace.jsonl     machine trace
  events.jsonl    per-tool event stream
  report.md       the engagement report
  scratch/        throwaway working files for this session
  plans/          rendered plan instances (audit)
  tasks/          todolist, facts, tried templates (working memory)
  scripts/        generated automation scripts + *.log job logs
  graphs/         this session's graph
  notes/          findings, ideas, improvements for this session
  assets/         this session's asset graph (hosts, services, findings,
                  credentials)

vault/sessions/_system/   index.sqlite, state.json, sessions.json, jobs.json,
                          outcomes.jsonl, locks, logs, engagement note
```

```
/sessions
  sessions (2):
    00002   192.0.2.0/28
      attack · exhausted · 3m ago · 11 iter
      “scan the gateway for vulns”
    00001   10.9.0.0/24
      attack · complete · 1h ago · 8 iter
      “get root on the gateway”
```

`/sessions 00002` shows that session's artifacts; `/report 00002` writes its
report. The footer shows the current (or last) session number where the model
residency used to be, so you always know which one you are in.

The journal is a **diary, not a log dump** — one dated entry per session,
written in first person, describing what was found, tried and changed each
iteration:

```markdown
## 2026-12-04 11:00 — first look

I swept the /28 and found the gateway and two clients. The gateway answers on
443 with a self-signed cert and a login form, so I read `attack-router` and
picked `appliance-login`. The script is running; I am checking it every 20s.
The serial-as-password path looks promising, but I don't want to burn three
attempts on a guess. Mood: curious, careful.
```

From a shell:

```bash
./tn --sessions          # the same list
./tn --session 2         # one session (00002)
cat vault/sessions/00002/journal.md
cat vault/sessions/00002/tasks/      # todolist, facts, tried templates
```

A run whose interface was killed is shown as **interrupted**, not running -
the status is checked against live TERA processes, so it will not claim a dead
session is still going.

---

## Reading a run

An attack run owns the right-hand pane:

```
── iteration 1/8 ──────────────────

 ✓ explore     2 attempt(s), 4 fact(s), 1 plan(s) tried
 ✓ recon       http_probe 207b
 ✓ overview    coverage 33% · 2 fact(s) · 0 pending intent(s)
   · web-appliance classified from 9 facts; appliance-web fits
   · runbook attack-router read; 2 candidate credential paths
 ✓ pick        appliance-web (identify)
 ✓ script      vault/sessions/00001/scripts/143012-a1b2.sh (24 lines)
 ✓ execute     job 143012-a1b2 started in tera-kali
 ✗ monitor     job running (12s) - no success condition met
 ✓ improve     next pass: refine the login step and re-check the job
```

- `✓` / `✗` is the stage outcome, not the model's opinion.
- `·` lines are the reasoning behind the current pass.
- `script` and `execute` name the exact file and job id. The job keeps running
  after the pass ends; the next pass checks it with `job_status` before starting
  anything new.
- Look for `web · …` lines after a device is identified: that is the research,
  and the credentials it finds are fed to the login step.
- **`nothing reachable on the engagement network`** is a real answer, not a
  crash: the sweep found only refusals, which means this machine is isolated or
  blocked (guest Wi-Fi, client isolation, a device blocklist). Check the Wi-Fi
  and the router's client list before blaming the agent.
- Long lines **wrap** in both panes with a hanging indent, so a session id, a
  command or a reasoning line is never cut off.
- `skipped (unchanged)` means the loop refused to repeat an identical plan.
- On a LuCI-style device `web_crack` reports the pairs it tried and the reason
  (`no form; HTTP login rejected: …`), so you can tell a wrong password from a
  login the driver could not speak.
- On the Fios CR1000B the device protocol is used directly: a rejection reads
  `fios protocol: login.cgi HTTP 403 (flag 1)`. If the body carries a timeout
  the run says **LOCKED OUT** and stops guessing, because more attempts only
  extend the lock.
- **Click a line with a command to expand it**, or press **Ctrl-E** to expand the
  most recent one. The detail shows the exact command and the first lines of its
  output.
- The pane title is the iteration counter; a stopped run keeps its last count.

The footer shows the scope in force. It keeps the scope the run started with
even if the engagement note is rewritten mid-run.

---

## Troubleshooting

| symptom | cause | fix |
|---|---|---|
| `status=turn-limit` in attack mode | all iterations used without proving the objective | raise `--iterations`, or check `/templates` for which plan kept failing |
| `waiting: <tool> 40s` on the execution pane | a container job is still running - this is normal | nothing; it stops at the tool's timeout |
| `stopped` with `memory` as the status | the run stopped itself before the kernel OOM-killed it | free RAM with `/memory`, or `/model 4b` |
| `status=refused` | model declined the task | `--model` with an uncensored/abliterated build |
| `BLOCKED: ... outside scope` | target not in the engagement | widen `--scope` or fix the target |
| `BLOCKED: needs a declared engagement scope` | no `--scope` passed | add `--scope` |
| `Connection refused` from Ollama mid-run | two models resident on 14 GB | `export OLLAMA_MAX_LOADED_MODELS=1` |
| `model 'x' is not installed` | wrong model name | `python main.py --list-models` |
| `does not advertise the 'tools' capability` | model can't call tools | pick another model |
| steps take minutes | iGPU disabled | step 1 |
| `ModuleNotFoundError: smolagents` | running system python, not the venv | use `./tn`, or `whereis python` after activate — a moved venv has a stale `activate`; fix with `/usr/bin/python3 -m venv venv` |

---

## Speed reference (this hardware)

Measured on this Deck, 9b Q6_K, 2,187-token prompt, ctx 8192:

| backend | prefill | decode | per iteration |
|---|---|---|---|
| CPU only | ~16 tok/s | ~2.9 tok/s | ~4–5 min |
| **Vulkan iGPU** | **~91 tok/s** | **~7.4 tok/s** | **~1–1.5 min** |

The 4b on the iGPU does ~116 tok/s prefill and ~13.5 tok/s decode — often the
better choice for many short tool calls. Try `--model 4b`.

Decode is bandwidth-bound, so **output length** sets wall-clock time: that is
why `num_predict` is 400 and `max_steps` is 3-5.

Note: model load is 10–36 s, and switching models forces a reload because
`OLLAMA_MAX_LOADED_MODELS=1`. Stay on one model for an engagement.
