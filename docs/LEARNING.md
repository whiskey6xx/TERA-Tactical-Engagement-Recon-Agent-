# How TERA learns from its own runs

There is no training step and no model change. Learning here means several
different memories, and keeping them separate is what stops the library from
turning into a pile of per-host files:

| memory | what it holds | scope | written by |
|---|---|---|---|
| **session workspace** | scripts, job logs, plan instances, todolist, facts, tried templates, journal diary, notes | one engagement | TERA as it runs |
| **internal skills** (`vault/skills/`) | how TERA herself works: tools, the pass, workspace, template authorship, approvals, container, graphs, sessions, safety | permanent, all sessions | `scripts/seed-skills.py` via `terranova/seedskills_internal.py`; edited by you |
| **scenario runbooks** (`vault/runbooks/`) | what to do against a device class or scenario: decision trees, workflows, rules | permanent, all sessions | `scripts/seed-runbooks.py` / the operator |
| **knowledge notes** (`vault/kb/`) | background reference: guides, application/vendor docs, articles, technique notes | permanent, all sessions | the operator / offline modes |
| **template library** (`vault/templates/`) | generic automation, placeholders only | permanent, all sessions | the package seed, you, or `/promote` |

```
   pick + run ──▶ session script + job log     (this session only)
                     │
                     ├──▶ plan instance         (audit, this session)
                     ├──▶ facts / tried         (session tasks/, next pass)
                     └──▶ diary + notes         (this session, for a human)

   session note ──▶ vault/kb/ note             (a reusable lesson)
   successful plan ──▶ /promote ──▶ generic template (placeholders only)
   operating lesson ──▶ vault/skills/ (internal skill) or
                        vault/runbooks/ (scenario) — different layers
```

---

## 1. The session is the working memory

Before a script is chosen, the pass reads the session's `tasks/`: which templates
have been tried, which steps failed, which facts are proven, what the last job
returned. That is what stops iteration 3 repeating iteration 1. Nothing about a
session is global — another engagement starts clean: its graph and assets live in
the same folder and never bleed into another session.

What is kept, per pass:

| path | content |
|---|---|
| `vault/sessions/<id>/scripts/<job>.sh` | the exact automation that ran |
| `vault/sessions/<id>/scripts/<job>.log` | its output, tailed by `job_status` |
| `vault/sessions/<id>/plans/<time>_<id>.yaml` | the rendered plan instance (audit) |
| `vault/sessions/<id>/tasks/` | todolist, facts, tried templates |
| `vault/sessions/<id>/journal.md` | the diary entry: what happened, in order |
| `vault/sessions/<id>/notes/` | findings, ideas and improvements for this session |

The **journal is a diary, not a log dump**. One dated entry per session, first
person: what was found, what was tried, what changed, and the mood/decision in a
line. The machine record is `trace.jsonl` and `events.jsonl`; the diary is for
the operator returning to the engagement tomorrow. Tera's own personal journal,
`vault/journal/`, is global and separate from any session's diary.

---

## 2. A half-working script is refined for that session

A script that produced facts but not access is not discarded. The next pass
writes a **new version** of the session script: the steps that worked are kept,
the ones that failed are made non-blocking, and the confirmed endpoint is
substituted. The next pass runs the refined script.

That refinement is **session state, not library state**. It is tied to one target
in one engagement, so it lives in `vault/sessions/<id>/scripts/` and never enters
`vault/templates/`. This is the difference between retrying a template and
retrying a *refined* template — without the old build's per-host copies polluting
the library.

This is why the template library can stay generic: the concrete, improving
version of a plan is always the session script.

---

## 3. Promotion — a session plan becomes a reusable template

```
/promote vault/sessions/00001/plans/2026-12-03_10-55-12_appliance-web.yaml
```

Reads the saved instance, puts the placeholders back (`192.168.1.1` →
`{target}`, `https://192.168.1.1/` → `{url}`), copies the template metadata, and
writes a generic file into `vault/templates/<category>/`. It loads
immediately.

Promotion is deliberate and manual, and it is the **only** way a session's work
re-enters the library:

- only placeholders survive; a host, IP, session id or device fact is restored
  to a placeholder or dropped;
- the promoted file is a starting point for other targets, not a record of this
  one;
- review it before relying on it — a plan that worked once is a hypothesis, not
  a guarantee.

---

## 4. Knowledge notes — what outlives a session

`vault/kb/` holds the notes that are true beyond one engagement: what a device
model does, which login flow a firmware family uses, a technique worth reusing.
A session's `notes/` is where the observation lands first; a note worth keeping
is moved into `vault/kb/` (or written by the `thinking` mode from recent
session journals).

The point is that reusable knowledge is **reference, not planning input the model
can hallucinate**. A device note is evidence to read, not a fact to trust: the
same IP can be a different device next week.

---

## 5. Three reference layers, not one

The vault keeps three different kinds of reference knowledge, and they are not
interchangeable:

- **Internal skills** (`vault/skills/<skill>/SKILL.md`) — how TERA herself
  works: tools and when to use them, the pass (pick → write session script → run
  as job → timed monitor), workspace conventions, template authorship,
  approvals/blast radius, container lifecycle, graphs, sessions, safety. Seeded
  via `terranova/seedskills_internal.py` and read with `skill_list` / `skill_read`
  (always available). Read one **before a complex action**.
- **Scenario runbooks** (`vault/runbooks/<name>/`) — what an attacker actually
  does against routers, switches, Windows, macOS, servers, printers, cameras,
  NAS, IoT, hotspots, UPnP, TLS, Wi-Fi clients; credential/spray/AD/CVE tactics.
  Seeded by `scripts/seed-runbooks.py` and read with `runbook_list` /
  `runbook_read`. Read one **when planning a class**.
- **Knowledge notes** (`vault/kb/`) — background reference: guides,
  application/vendor docs, hacking articles, technique notes. Read with
  `vault_search` / `vault_read`. **Check kb for background**, not for procedure.

Internal skills are not attack runbooks, and runbooks are not the whole
reference layer. A template names the class, TERA reads the matching runbook
when it writes the session script, and it reads the internal skill that explains
the tooling it is about to use.

---

## Files, at a glance

| path | what it is | safe to delete? |
|---|---|---|
| `vault/sessions/<id>/scripts/*.sh` | the automation that ran | yes — loses the audit trail |
| `vault/sessions/<id>/scripts/*.log` | job output | yes |
| `vault/sessions/<id>/plans/*.yaml` | rendered instances | yes — loses the audit trail |
| `vault/sessions/<id>/tasks/` | the session's working memory | yes — loses resume/continuity |
| `vault/sessions/<id>/journal.md` | the diary | yes — loses the human record |
| `vault/sessions/<id>/notes/` | findings, ideas, improvements | yes |
| `vault/sessions/<id>/assets/` | this engagement's hosts/services/findings/credentials | yes — loses the engagement record |
| `vault/sessions/<id>/graphs/` | this engagement's graph | yes |
| `vault/templates/{devices,network,scenarios,wireless}/*.yaml` | the library | **no** — this is the library |
| `vault/kb/*.md` | background reference knowledge | **no** — this is the second brain |
| `vault/skills/<skill>/SKILL.md` | internal operational skills | **no** — this is how TERA works |
| `vault/runbooks/<runbook>/` | scenario runbooks | **no** |
| `vault/journal/` | Tera's personal journal | **no** — it is hers, across engagements |

---

## What this is not

It is not reinforcement learning, it does not touch the model, and it does not
keep per-target template copies. It is a record of what worked, used to refine
the next script and — when the operator decides it is generic — to grow the
library. On hardware that cannot afford many attempts, that is most of the value.
