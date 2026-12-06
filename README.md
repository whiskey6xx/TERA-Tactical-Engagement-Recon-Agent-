# TERA-NOVA

**Tactical Engagement & Reconnaissance Agent — an open, local, evidence-first
network pentesting agent for ordinary hardware.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: 0.2 alpha](https://img.shields.io/badge/status-0.2%20alpha-orange.svg)](docs/ROADMAP.md)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Local models only](https://img.shields.io/badge/models-local%20only-2ea043.svg)](#models)

<img src="docs/assets/social-card.svg" alt="TERA-NOVA: local-first, MIT, evidence-gated pentest agent. Authorized testing only." width="100%">

> **Strictly for legal, authorized purposes only.** Use TERA-NOVA only on
> systems you own or have explicit written permission to test. Read
> [LEGAL.md](LEGAL.md) before your first run. Unauthorized access is illegal in
> most jurisdictions.

---

## Mission

**Put a capable, local, open-source penetration-testing agent in the hands of
every working-class person who wants to understand and secure their own
network — without a subscription, a cloud account, or a vendor deciding what
they are allowed to know.**

At **1.0**, TERA should be a **single-click install** on a Steam Deck, a
refurbished laptop, a Raspberry Pi or a small home lab. It should profile a
network, explain what it found, and prove access with reproducible evidence —
not just a model's claim.

Read the full [mission and ethos](MISSION.md).

## The ethos

Hacking power is concentrated in expensive platforms, closed appliances and
invitation-only communities. That decides who gets to ask questions about a
network, whose findings are believed, and which research becomes a product.

TERA-NOVA moves that power into the open:

- **Local first.** Your vault stays on your disk. No telemetry, no cloud
  dependency, no vendor lock-in.
- **Auditable.** The planner, policy guard, perceptor, campaign and proof gate
  are ordinary Python you can read and change.
- **Small-model friendly.** A 9B model on a 16 GB machine should be enough with
  a good harness. Scale should not be the entry fee.
- **Evidence over vibes.** `/evidence` shows the command, output, timestamp and
  confirmation steps. No evidence means no access.
- **Community-owned direction.** Fork it, add your router, translate the docs,
  challenge the roadmap. The people who use the technology should democratically
  decide where it goes.
- **Safety is structural.** Scope, authorization, approvals, credential budgets
  and each class's "never do this" live in code and documentation.

**Use wisely, safely, and legally.**

---

## Why now

Safety is priced as a subscription. Surveillance is the default. People are
being snatched off the street by immigration enforcement and dying in detention
while data brokers sell the map. The network is the infrastructure that makes
the violence scalable. If you cannot pay for the dashboard, you are told you do
not deserve to understand the network you already own.

We refuse. This is a tool for the people who were expected to accept the black
box: tenants, workers, cooperatives, clinics, community networks, small
businesses, households. It is local, MIT, and runs on hardware that costs less
than a phone. At 1.0 it should install in one click.

It is **not** a call to attack people or institutions. It is a call to
understand and defend your own network, with written permission, and to build
the local crews that can teach each other how.

Read the full [call to action](outreach/CALL-TO-ACTION.md). Then fork it, run it
on your own network, and teach one person.

---

## What it is

TERA-NOVA is a full-screen terminal agent with four modes over one local vault:

| Mode | What it does |
|---|---|
| **utility** | Conversational answers plus tool calls: inspect this machine, check a host, read the vault. |
| **attack** | A persisted campaign: survey → profile → hypothesise → attempt → research → learn, until access is proven or the progress guard stops it. |
| **thinking** | Structured research and note-writing without touching a target. |
| **dream** | Consolidate the vault: connect notes, skills and runbooks. |

The design was built for a Steam Deck (8 threads, 16 GB shared RAM, a small
local model), but it runs on any Linux machine with Python 3.10+ and enough
RAM for the model you choose.

### Utility mode

- Left pane: what you asked, what TERA concluded, short thinking cues.
- Right column: streamed **thinking** over live **tools** (name, arguments,
  status, output on demand).
- `/detail normal|thinking|verbose` controls the density.

### Attack mode is a campaign, not a counter

```
survey → profile → hypothesise → attempt → learn
       → research → advance/backtrack → repeat
```

- Per-host dossier built only from proven facts.
- Ranked hypothesis queue: templates, credential tests, CVEs, research.
- Stable attempt fingerprints, so a failed action is not retried after a banner
  changes.
- Public-web research: search, page fetch, NVD (including SonicOS), Exploit-DB,
  Metasploit module index. All cached under `vault/kb/research`.
- A small **strategist** model call only when the deterministic queue is empty;
  it cannot run anything. A timeout falls back to the 4B model and then to
  deterministic probes.
- **No iteration cap by default.** It ends on proof, a no-progress guard, a wall
  clock you set, or `/stop`.

### The vault is the memory

```
vault/
  templates/        generic attack plans, selected by facts
  runbooks/         scenario decision trees
  skills/           how TERA herself works
  kb/               device and technique knowledge
  sessions/<id>/    journal, trace, assets, plans, scripts, report
  journal/          Tera's first-person diary
```

Everything is markdown + SQLite FTS5. There is no Chroma, no vector database,
no external memory service. A session survives a restart; `/session resume`
continues it.

### Proof, not claims

Every access statement must carry:

- the tool and exact arguments,
- the command that ran,
- the observed output,
- the timestamp and session,
- a manual step to reproduce it.

`/evidence` prints that chain. `/report` includes a **Proof chain** section, and
a claim without evidence is marked **retracted**, not counted as a win. This was
built after a real false positive: an `exploit_run` that returned
`inconclusive` was once read as a session because the word `session` was in the
negative message. That can no longer happen.

---

## Install

### Requirements

- Linux (the reference is Nobara on a Steam Deck; macOS/WSL are community
  targets).
- Python 3.10+ and `venv`.
- [Ollama](https://ollama.com/) for model-driven modes, **or** any
  OpenAI-compatible local server (`llama.cpp`, Unsloth Studio, vLLM).
- Optional: a Kali Linux distrobox/podman container for the full scanner set.
  Without it, TERA still runs host-side recon and many HTTP tools.
- 8–16 GB RAM depending on the model; a GPU/iGPU helps but is not required.

### From source

```bash
git clone https://github.com/whiskey6xx/TERA-Tactical-Engagement-Recon-Agent-.git
cd TERA-Tactical-Engagement-Recon-Agent-
./install.sh
```

`install.sh` creates `venv/`, installs the pinned dependencies, makes `./tera`
and `./tn` executable, and prints the model/container next steps. It does not
download multi-gigabyte model weights or install system packages without you.

Then pull a tool-capable model (any Ollama model with `tools` capability):

```bash
ollama pull qwen2.5-coder:7b     # example; use what fits your RAM
./tera
```

Optional, for the full toolset:

```bash
distrobox create -n tera-kali -i docker.io/kalilinux/kali-rolling:latest
distrobox enter tera-kali
# inside the container:
sudo apt update && sudo apt install -y nmap nuclei ffuf nikto smbclient whatweb
```

`scripts/tera-workbench.sh` and `scripts/format-sdcard.sh` document the
Steam Deck SD-card workbench. Read them before running anything that formats a
device.

### Single-click at 1.0

The 1.0 milestone packages the app, a model runtime and the container as one
installer per platform. See [ROADMAP.md](docs/ROADMAP.md). Until then,
`install.sh` is the supported path.

---

## Quick start

```bash
./tera
```

```text
/scope local                 # adopt this machine's network
/authorize on                # allow intrusive actions inside scope
/auto on                     # optional: run high-blast actions without asking
/mode attack
get user access on the gateway and prove it with evidence
```

Every command has help and examples:

```text
/help
/help session
/                         # filtered command palette (Tab to complete)
```

### Commands

| Command | Effect |
|---|---|
| `/start <goal>` | start a task (typing a goal does the same) |
| `/stop` | cancel the run and its jobs |
| `/status` | mode, scope, target, auth, session, model, limits, disk |
| `/mode utility\|attack\|thinking\|dream\|auto` | choose a mode |
| `/model [name\|default]` | list/switch model |
| `/budget [iterations N\|time 8h\|off]` | limits; attack is unlimited by default |
| `/jobs [cancel <id>]` | background jobs |
| `/approve [token\|all]` | approve a high-blast action |
| `/scope <cidr\|local>` | set the engagement network |
| `/target <ip\|any>` | narrow to one host |
| `/exclude <ip\|none>` | never touch a host (e.g. your own machine) |
| `/authorize on\|off` | allow intrusive actions inside scope |
| `/noise quiet\|balanced\|aggressive` | scan pacing |
| `/breadth on\|off` | recon across the whole scope |
| `/auto on\|off` | run high-blast actions without asking |
| `/session list\|use <n>\|show <n>\|new\|resume\|rename <n> <label>` | switch/inspect/resume |
| `/evidence [session]` | exact proof behind an access claim |
| `/research <query>` | public-web research into the vault |
| `/vault <query>` | search the vault |
| `/report [session]` | write the engagement report |
| `/fresh` | archive the vault and rebuild a fresh install (`/fresh confirm`) |
| `/detail normal\|thinking\|verbose` | activity density |
| `/advanced` | operator tools (mac, memory, templates, chat) |
| `/clear` · `/quit` | clear panes · exit |

Old aliases (`/auth`, `/sessions`, `/iterations`, `/q`) still work; `/help`
shows the canonical form.

---

## The library

TERA ships a class-based knowledge library, not a pile of hard-coded commands:

- **98 templates** in `vault/templates/` — enterprise firewalls, switching,
  consumer routers, appliances, identity/servers, plus the original base plans.
- **41 curated KB notes** in `vault/kb/` — identification ladders, default-credential
  policy and lockout math, vendor interfaces, CVE families, exploit follow-up,
  evidence and loop prevention.
- **54 runbooks** in `vault/runbooks/` — scenario decision trees, including
  SonicWall, FortiGate, PAN-OS, Cisco/Aruba/UniFi/MikroTik switches, ISP
  gateways, mesh systems, printers, cameras, NAS, BMC/hypervisors, AD and
  Linux servers.
- **9 internal skills** in `vault/skills/` — how to use the vault, jobs,
  graphs, templates, approvals, the container and safety rails.

The planner chooses by facts (`device:vendor`, `device:family`, ports, services,
web surface), never by memorised commands. Validate the library with:

```bash
./venv/bin/python scripts/qa_library.py
```

See [docs/LIBRARY.md](docs/LIBRARY.md) for the map and contribution rules.

## Models

TERA is model-agnostic. The fleet is defined in `terranova/config.py`; select
with `/model`:

- `9b`, `4b`, `2b` — Qwen-family tool-calling models.
- `deephat` — WhiteRabbitNeo/DeepHat 7B for security reasoning and tool calls.
- Any tools-capable Ollama name, or an OpenAI-compatible endpoint via
  `TERANOVA_LLM_BASE`.

The campaign strategist uses `TERANOVA_STRATEGIST_MODEL` (default `deephat`) and
falls back to `4b` on timeout. Models and KV cache are the dominant RAM cost;
8–16k context is the practical window on a 16 GB Deck.

DeepHat V2 is not public (Kindo-gated); the open DeepHat V1-7B is supported.
See [docs/MODELS.md](docs/MODELS.md) for weights, quantisation, Unsloth and
SD-card storage.

---

## Architecture

```
terranova/
  tui.py          full-screen prompt_toolkit UI; left output, right activity
  commands.py     one command registry + palette
  runner.py       bounded mode loop; cancellation, budgets, verdicts
  campaign.py     attack campaign: dossier, hypotheses, attempts, proof
  workflow.py     0.1 fallback pass engine (TERANOVA_CAMPAIGN=0)
  planner.py      template schema, selection, rendering, composition
  executor.py     runs a rendered plan; jobs and perceptor
  brief.py        deterministic prompt assembly with a hard character budget
  context.py      per-run state, host-scoped facts, events
  tools.py        the 45-tool catalog bound to a session
  policy.py       command allowlist, scope guard, truncation
  approval.py     high-blast gate (token or /auto)
  access.py       SMB/SSH/LDAP/HTTP login primitives
  percept.py      tool output → facts (ports, services, auth, CVEs)
  research.py     web/NVD/Exploit-DB/MSF dossiers
  web.py          cached search + fetch + NVD
  strategist.py   one bounded model call when rules run out
  dossier.py      the exact per-host context for planning
  vault.py        markdown notes, front-matter, atomic writes, FTS index
  tree.py         asset graph
  graph.py        exploration graph + debounce/bounce
  jobs.py         detached container jobs and logs
  workspace.py    per-session folders
  sessions.py     session registry and rendering
  report.py       engagement report + proof chain
  fresh.py        /fresh archive-and-reseed
  config.py       paths, model fleet, budgets
```

Key rules:

- **The vault is state; the model is not.** Python assembles the brief.
- **Every target is scoped.** Excluded hosts are refused and omitted from
  sweeps.
- **High-blast actions are gated.** `/auto on` is an explicit operator choice.
- **Credential attempts are budgeted.** A lockout ends the attempt, not the
  engagement.
- **No persistence or evasion.** Those contributions are rejected.
- **Proof is mandatory.** `/evidence` or it did not happen.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the detailed flow and
extension points.

---

## Testing

```bash
./venv/bin/python scripts/smoke.py       # 208 core checks, temp vault
./venv/bin/python scripts/qa_0_2.py      # campaign/proof/sessions/fresh
./venv/bin/python scripts/qa_library.py  # every template/tool/KB/runbook
./venv/bin/python scripts/tui_probe.py --wait 14 --send "/status"
```

The tests use a temporary vault and documentation ranges; they never scan a
real network. See [docs/DEV.md](docs/DEV.md).

## Contributing and forking

Fork it. Add your router, your runbook, your language, your local legal note.
Read [CONTRIBUTING.md](CONTRIBUTING.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). A good first contribution is a device
class with a template, a KB note and a runbook, validated by
`scripts/qa_library.py`.

If you find a security issue in TERA itself, use GitHub's private vulnerability
reporting; see [SECURITY.md](SECURITY.md).

Want to help it reach people? The [outreach kit](outreach/README.md) has
venue-specific copy, rules and a sequenced launch plan — no spam, one honest
post per community.

## Status and roadmap

**0.2 alpha** — campaign, proof gate, sessions, research, 98-template library,
DeepHat/Unsloth model routes, TUI streaming. Not yet a 1.0 product.

1.0 goals: single-click install, first-run wizard, model auto-fit, packaged
container, signed releases, a larger validated device library and a
community-reviewed template process. Details: [docs/ROADMAP.md](docs/ROADMAP.md).

## License

MIT. See [LICENSE](LICENSE). Portrait art is CC0; see [art/LICENSE](art/LICENSE).
Third-party notices are in [NOTICE.md](NOTICE.md).

## Acknowledgments

Built on the shoulders of the open security community: ARTEX (conceptual
dual-graph inspiration), the smolagents and LiteLLM projects, Kali Linux,
Ollama, Exploit-DB, NVD/CISA, and every researcher who publishes their work so
others can learn. Sources are cited in the KB and docs.

**Use wisely, safely, and legally.**
