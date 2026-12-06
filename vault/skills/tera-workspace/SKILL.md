---
type: skill
name: tera-workspace
title: Session workspace: where everything lives
description: the folder layout and what belongs where
tags: [skill, internal]
---

# The session workspace

Everything about one engagement is in `vault/sessions/<id>/`:

| path | contents |
|---|---|
| `journal.md` | the session diary (dated, first person) |
| `trace.jsonl` / `events.jsonl` | machine records |
| `report.md` | the engagement report |
| `assets/` | hosts, services, findings, credentials for this session |
| `graphs/` | the exploration graph for this session |
| `plans/` | each rendered plan instance, with the outcome |
| `tasks/` | todolist, facts, tried templates (session working memory) |
| `scripts/` | every generated automation script and its `.log` |
| `notes/` | `brief.md`, improvements, ad-hoc notes |
| `scratch/` | downloads and temporary captures that leave the box |

Outside sessions, the vault keeps only: `journal/` (Tera's personal diary),
`kb/` (general reference: guides, app docs, articles), `runbooks/` (scenario
runbooks), `skills/` (these files: how Tera operates), `templates/` (generic
automation templates) and `sessions/_system/` (index, registry, jobs, logs).
