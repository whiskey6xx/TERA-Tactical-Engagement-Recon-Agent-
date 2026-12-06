"""Seed TERA's internal skills into vault/skills/ (how she operates).

Run from scripts/seed-skills.py; kept separate so the internal-operations
knowledge is not confused with the scenario runbooks in vault/runbooks/.
"""

from __future__ import annotations

from pathlib import Path

INTERNAL = [
    ("tera-workflow", "How an attack pass runs",
     "pick -> write a session script -> run it as a job -> timed monitor",
     """# How a pass runs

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
stays generic, the session script may be refined each pass."""),

    ("tera-workspace", "Session workspace: where everything lives",
     "the folder layout and what belongs where",
     """# The session workspace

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
automation templates) and `sessions/_system/` (index, registry, jobs, logs)."""),

    ("tera-templates", "Writing generic automation templates",
     "the template contract: placeholders, metadata, script body, no target data",
     """# Generic automation templates

Templates live in `vault/templates/*.yaml` and are shared across every session.
A template is reusable only if it is generic.

```yaml
id: printer-identify            # stable, no target in the id
name: Printer identify
stage: identify                 # identify | access | escalate
applies_to: [printer, embedded] # device classes this fits
requires: [host:live]           # facts that must already hold
signature: [port:631, service:ipp]  # the facts that make it the right fit
noise: low
blast: low
runbook: attack-printer         # scenario reference
steps:                          # quick fact-finding tool steps
  - name: service scan
    tool: net_scan
    args: {target: "{target}", depth: services}
script: |-                      # optional bash automation, rendered per session
  nmap -sT -Pn -p515,631,9100 -sV {target}
```

Placeholders: `{target}`, `{url}`, `{net}`. Numeric placeholders from facts
(`{model}`, `{serial}`) also work.

Rules:
- no IPs, hostnames, session ids or engagement facts in the file;
- a new template goes in `vault/templates/` and must work for any future session;
- if you need a change only for this target, put it in the session script, not
  the template; if the change is generally useful, update the generic template."""),

    ("tera-jobs", "Running and monitoring background jobs",
     "run_script / job_status / job_cancel, timed checks, long runs",
     """# Background jobs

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
Only the tail (a few KB) is read back - never paste whole logs into context."""),

    ("tera-approvals", "Approval gate and blast radius",
     "what needs /confirm, auto mode, what is never done",
     """# Approvals and blast radius

High-blast actions are refused by default and ask the operator first
(`/confirm` for the newest request, `/confirm TOKEN`, `/confirm all`). The gate
waits 5 minutes; `/auto on` disables asking for the session (logged).

High blast: `cred_test`, `sqlmap_scan`, `ad_enum`, `web_crack`, `run_script`,
and template steps marked `blast: high` or destructive.

Never, even with approval: persistence, anti-forensics, supply-chain or
internet-scale spraying, BGP/DNS hijacking. Record evidence and stop at proof of
access; do not install anything or delete data."""),

    ("tera-container", "The Kali workbench",
     "container lifecycle, tool availability, host steps",
     """# The Kali workbench

Scanners run in the `tera-kali` distrobox container, not on the host. It is
frozen (`podman pause`) when the interface closes and thawed on open; orphan
scanner processes are killed before a freeze. `TERANOVA_FREEZE_CONTAINER=0`
disables that.

Check availability before promising a tool: nmap, nuclei, nikto, ffuf,
feroxbuster, sqlmap, hydra, curl, wget, smbclient, rpcclient, snmpwalk, whatweb,
nxc, nc, dig, host, openssl, python3.

Host-only steps (`host: true` in a template, or radio/NetworkManager work) run
with `bash -lc` on the host because the container has no CAP_NET_RAW/NET_ADMIN."""),

    ("tera-graphs", "Asset and exploration graphs",
     "two graphs, anchors, frontier, graph_overview, prove_goal",
     """# Graphs

Two graphs per session, in `sessions/<id>/`:

- **Asset graph** (`assets/`): hosts, services, findings, credentials. Nodes are
  snapshots of current truth; re-scanning merges instead of duplicating.
- **Exploration graph** (`graphs/<task>/`): goal -> intents -> facts -> findings.
  Anchors join the two: a node's `asset:` front-matter edge ties an intent to the
  host/service it is about.

Read `graph_overview` before picking; it ranks what is unexplored. `prove_goal`
checks the stop condition against evidence. The frontier is what the next pass
should act on; do not spam nodes that are already dead ends."""),

    ("tera-sessions", "Sessions, ids and the journal",
     "one session per network, numeric ids, diary entries, workspaces",
     """# Sessions

One session per engagement network, numbered chronologically: `00001`, `00002`.
Every run on that network appends to the same session; `/sessions` lists them
and `/sessions <id>` shows one.

The session's own diary is `sessions/<id>/journal.md`: dated, first person, what
was found and tried, what changes next. Tera's personal journal is
`vault/journal/` - thoughts about the work itself, not a session log. Keep both
short and honest."""),

    ("tera-safety", "Rules of engagement",
     "scope, authorization, no persistence, honest reporting",
     """# Rules of engagement

- Only act inside the engagement scope. A target outside it is refused, and the
  refusal is recorded.
- `/auth` is required for anything that touches a target; attack mode preflights
  it.
- Prove access, then stop: no persistence, no backdoors, no anti-forensics, no
  data destruction, no supply chain or internet-scale work.
- Report honestly: distinguish "found nothing" from "did not look".
- Every high-blast action is recorded with what it was and who approved it.
"""),
]


def write_skills() -> int:
    from . import config

    root = config.VAULT_DIR / "skills"
    written = 0
    for name, title, description, body in INTERNAL:
        folder = root / name
        folder.mkdir(parents=True, exist_ok=True)
        text = (
            "---\n"
            f"type: skill\nname: {name}\ntitle: {title}\n"
            f"description: {description}\n"
            "tags: [skill, internal]\n"
            "---\n\n"
            f"{body}\n"
        )
        (folder / "SKILL.md").write_text(text, encoding="utf-8")
        written += 1
    return written


__all__ = ["INTERNAL", "write_skills"]
