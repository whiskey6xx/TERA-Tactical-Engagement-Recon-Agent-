---
type: skill
name: tera-safety
title: Rules of engagement
description: scope, authorization, no persistence, honest reporting
tags: [skill, internal]
---

# Rules of engagement

- Only act inside the engagement scope. A target outside it is refused, and the
  refusal is recorded.
- `/auth` is required for anything that touches a target; attack mode preflights
  it.
- Prove access, then stop: no persistence, no backdoors, no anti-forensics, no
  data destruction, no supply chain or internet-scale work.
- Report honestly: distinguish "found nothing" from "did not look".
- Every high-blast action is recorded with what it was and who approved it.

