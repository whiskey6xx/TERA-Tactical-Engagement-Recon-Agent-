---
type: skill
name: tera-workflow
title: How an attack pass runs
description: pick -> write a session script -> run it as a job -> timed monitor
tags: [skill, internal]
---

# How a pass runs

1. **Explore.** Read the session workspace (`notes/brief.md`, `tasks/`), the
   asset tree (`assets/`) and the exploration graph (`graphs/`).
2. **Pick.** `planner.choose` picks a generic template by device class. Read the
   matching runbook in `vault/runbooks/` for the scenario, and `skill_read` what
   you need about your own tooling.
3. **Write the script.** Compose the concrete bash automation for THIS session
   (see `tera-templates`). Never bake this target into the library template.
4. **Run it.** `run_script` starts it as a background job in the Kali container;
   the script/log land in `sessions/<id>/scripts/`.
5. **Monitor with timed checks.** Poll `job_status` every 20-60 seconds; do not
   block inside one step. If a job is still running when the pass ends, note it
   and check again next pass. `job_cancel` stops one.
6. **Recap and improve.** The recap tells the operator what was found. If the
   pass failed, write the next idea in `sessions/<id>/notes/improvements.md`;
   the next pick reads it.

Rules: one job per idea; never re-run an identical script; the library template
stays generic, the session script may be refined each pass.
