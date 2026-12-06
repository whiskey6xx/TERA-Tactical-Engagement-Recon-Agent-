---
type: skill
name: tera-graphs
title: Asset and exploration graphs
description: two graphs, anchors, frontier, graph_overview, prove_goal
tags: [skill, internal]
---

# Graphs

Two graphs per session, in `sessions/<id>/`:

- **Asset graph** (`assets/`): hosts, services, findings, credentials. Nodes are
  snapshots of current truth; re-scanning merges instead of duplicating.
- **Exploration graph** (`graphs/<task>/`): goal -> intents -> facts -> findings.
  Anchors join the two: a node's `asset:` front-matter edge ties an intent to the
  host/service it is about.

Read `graph_overview` before picking; it ranks what is unexplored. `prove_goal`
checks the stop condition against evidence. The frontier is what the next pass
should act on; do not spam nodes that are already dead ends.
