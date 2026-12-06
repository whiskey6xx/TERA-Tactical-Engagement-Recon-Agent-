---
type: skill
name: tera-jobs
title: Running and monitoring background jobs
description: run_script / job_status / job_cancel, timed checks, long runs
tags: [skill, internal]
---

# Background jobs

Long work must not block the pass or flood the model with output.

- `run_script(script, purpose)` writes the script to
  `sessions/<id>/scripts/`, starts it in the Kali container and returns a job id.
- `job_status(job_id)` returns the status and last lines; with no id it lists
  running jobs.
- `job_cancel(job_id)` stops a job (host process group + the script inside the
  container).
- Jobs are recorded in `sessions/_system/jobs.json`, so an interface restart can
  still find one.

Timed checks: poll every 20-60s while doing other useful work; never sleep in a
loop inside one tool call. A pass that ends while a job is running leaves it
running; the next pass checks it again and reads the log tail into facts.
Only the tail (a few KB) is read back - never paste whole logs into context.
