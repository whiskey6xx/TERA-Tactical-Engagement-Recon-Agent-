---
type: skill
name: tera-sessions
title: Sessions, ids and the journal
description: one session per network, numeric ids, diary entries, workspaces
tags: [skill, internal]
---

# Sessions

One session per engagement network, numbered chronologically: `00001`, `00002`.
Every run on that network appends to the same session; `/sessions` lists them
and `/sessions <id>` shows one.

The session's own diary is `sessions/<id>/journal.md`: dated, first person, what
was found and tried, what changes next. Tera's personal journal is
`vault/journal/` - thoughts about the work itself, not a session log. Keep both
short and honest.
