# History and provenance

> **HISTORICAL.** This page is the only place the documentation keeps superseded
> designs. Everything in it is labelled by the stage of the project it belongs
> to; none of it describes the current build. For the current architecture read
> [ATTACK-FLOW.md](ATTACK-FLOW.md), [ADD-A-TEMPLATE.md](ADD-A-TEMPLATE.md) and the
> [README](../README.md).

The planning documents that used to live here (`REFACTOR-PLAN.md`,
`ROADMAP.md`, `ARTEX-TO-TERANOVA.md`) described stages that have since shipped or
been superseded. They were merged into this page so only the provenance worth
keeping remains.

---

## Timeline

| stage | what it was | what survived |
|---|---|---|
| **prototype** | `main.py`, `agents.py`, `modes.py`, ~150 lines; an LLM asked to choose commands over a growing conversation | the diagnosis in the README ("Why the original draft did not work") |
| **v3 refactor** | five-phase plan (Recon → Plan → Attack → Post-Ex → Report), scenario runbooks kept in the vault (later split into runbooks + internal skills), Kali distrobox, scope + noise control, approval gate | runbooks, the asset graph, the policy allowlist, the approval gate, the Kali container |
| **ARTEX loop** | dual graph joined by anchors, a persisted todolist with prerequisites, a debounced planning wake, `prove_goal`, an intent frontier | the idea that state lives on disk and completion is a graph property; the todolist and prove-gate mechanics |
| **current** | vault-held generic template library (seeded from the package), per-session workspace with per-session graphs/assets, pick → create script → execute → timed monitor | the architecture described in the pages above |

The through-line never changed: **the model is small and slow, so code owns the
plan and the model reads and writes.** Each stage moved more of the decision out
of the prompt and into deterministic code, and moved the run's memory out of the
conversation and onto disk.

---

## What ARTEX contributed

[ARTEX](https://github.com/BaaRai/ARTEX) is an open, documented LLM pentest
platform. The design note that used to be in this folder reconstructed it and
recorded what was adopted. The useful part:

| idea | how it shaped TERA-NOVA |
|---|---|
| the planner is the only source of intent | code — not the model — chooses what runs next |
| a todolist with prerequisites, persisted per engagement | state survives a restart; a pass resumes from the frontier instead of from memory |
| a debounced wake on graph change | one planning pass per burst of writes, not four |
| `prove_goal` closes the task | completion is a graph property, not a model claim |
| anchors join what is true to what was tried | coverage replaces "I ran out of ideas" |

Not adopted: parallel workers (one model on one 14 GB Deck), PostgreSQL
(markdown + SQLite FTS5 here), a traffic-recording proxy (needs root, a CA and
disk), and an LLM judge in the approval gate (the gate is deterministic).
ARTEX is also a flagged threat tool; the scope guard is what separates this
build's use from that one.

---

## Historical (removed) mechanisms

These existed in earlier builds and are documented here only so old notes make
sense. **They are not current behaviour.** The current layout is the minimal one
described in the README: exactly six folders — `vault/journal/`, `vault/kb/`,
`vault/runbooks/`, `vault/sessions/`, `vault/skills/` and `vault/templates/`.

### Two superseded vault layouts

**Layout A — global folders, before sessions.** Everything was a top-level vault
directory, even when it belonged to one engagement:

- `vault/journal/` — one note per run (not today's personal journal);
- `vault/tasks/`, `vault/plans/`, `vault/reports/`, `vault/scripts/`,
  `vault/exploration/`, `vault/scratch/` — global per-run artifacts;
- `vault/templates/` — operator/learned templates that **overrode** a shipped
  library by id (not today's base library).

**Layout B — session workspace, still a global brain.** Sessions moved under
`vault/sessions/`, but the shared state was still global:

- scenario runbooks lived in the old skill directory; they are now in
  `vault/runbooks/`, while `vault/skills/` holds internal operational skills;
- `vault/targets/` — one shared asset graph (now per session,
  `sessions/<id>/assets/`);
- `vault/_meta/` — index, state, locks, jobs and the session registry (now
  `sessions/_system/`);
- `vault/_templates/` — note scaffolding (gone);
- `vault/journal/` — session journals (now `sessions/<id>/journal.md`);
- `terranova/templates/` — the shipped template library (now seeded into
  `vault/templates/`, which is the live library);
- per-session `state/` — the working memory (now `sessions/<id>/tasks/`).

**Names that were reused with new meanings.** `vault/journal/` today is
**Tera's personal journal**, global across engagements — not the old per-run
notes. `vault/templates/` today is the **base library** seeded from the package,
not an override layer. `vault/skills/` today is **internal operational skills**
(how TERA works, read with `skill_list` / `skill_read`), not the old scenario
runbooks — those moved to `vault/runbooks/`.

### Other removed mechanisms

- **Per-target template copies.** An earlier build copied a template per host
  (`-edited` copies and `composed-<kind>-<host>` plans) into task folders and, at
  one point, into the template library. The library filled with per-address ids
  like `composed-server--192-168-1-0`, so no two sessions could share a plan.
  Removed: the library is generic-only and every session renders its own script.
- **The exploration tree as a vault tree.** Its function — what was tried, what
  was learned, what is untested — now lives in the session's `tasks/`, `graphs/`
  and `trace.jsonl`; reusable conclusions become `vault/kb/` notes.
- **The LLM dispatching one command per step.** Superseded by a generated bash
  script per session, run as a background job and polled with `job_status`.

---

## Roadmap, in one line

The current build is the shipped generic library plus the session workspace. The
open work is: end-to-end validation against each target class in
[DEVICE-RUNBOOKS.md](DEVICE-RUNBOOKS.md), new generic templates where a class
has none, and the wireless/MitM templates called out in
[WIRELESS.md](WIRELESS.md). Research that informed the design is kept in
[RESEARCH-AGENTS-AND-HACKS.md](RESEARCH-AGENTS-AND-HACKS.md).
