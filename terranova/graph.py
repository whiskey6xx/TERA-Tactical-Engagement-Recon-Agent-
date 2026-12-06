"""Typed exploration graph — ARTEX's model, scaled to one agent.

ARTEX's README describes a dual graph. This module is the exploration half:

    node types : goal | intent | fact | finding | hint
    edges      : spawns | derived_from | yields | proves
    anchors    : every node lists the assets it touched

The asset half lives in `tree.py` (`sessions/<id>/assets/`). The two are joined by
anchors: a node's frontmatter carries `assets: ["[[host-1.2.3.4]]"]`, so from
a host you can see what tested it, and from an intent you can see what it hit.
That join is what produces the coverage map, and coverage is what makes an
agent *determined* rather than exploratory: it can tell the difference
between "I found nothing here" and "I have not looked here yet".

Everything is markdown in the vault, so the graph stays browsable in Obsidian.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import vault

NODE_TYPES = ("goal", "intent", "fact", "finding", "hint")
EDGES = ("spawns", "derived_from", "yields", "proves", "confirms")


def task_dir(task: str) -> str:
    from . import sessionctx

    return f"{sessionctx.session_root()}/graphs/{vault.slug(task)}"


def link(note_rel_or_stem: str) -> str:
    return f"[[{Path(note_rel_or_stem).stem}]]"


def _seq(directory: str) -> int:
    highest = 0
    try:
        for note in vault.iter_notes(directory):
            head = note.path.stem.split("-", 1)[0]
            if head.isdigit():
                highest = max(highest, int(head))
    except (ValueError, OSError):
        return 1
    return highest + 1


@dataclass
class Node:
    note: vault.Note
    node_type: str
    parents: list[str]
    edge: str
    assets: list[str]

    @property
    def stem(self) -> str:
        return self.note.path.stem

    @property
    def title(self) -> str:
        return self.note.title

    @property
    def rel(self) -> str:
        return self.note.rel

    @property
    def meta(self) -> dict:
        """Drop-in for vault.Note so brief/history code can treat these alike."""
        return self.note.meta

    @property
    def path(self) -> Path:
        return self.note.path

    def summary_lines(self, limit: int = 3) -> list[str]:
        return self.note.summary_lines(limit)


def _parse(note: vault.Note) -> Node:
    meta = note.meta
    parents = [_stem_of(value) for value in meta.get("parents", []) or []]
    assets = [_stem_of(value) for value in meta.get("assets", []) or []]
    return Node(
        note=note,
        node_type=str(meta.get("node_type", "fact")),
        parents=[p for p in parents if p],
        edge=str(meta.get("edge", "derived_from")),
        assets=[a for a in assets if a],
    )


def _stem_of(value) -> str:
    text = str(value).strip()
    if text.startswith("[["):
        text = text[2:]
    if text.endswith("]]"):
        text = text[:-2]
    return text.strip()


def add_node(
    task: str,
    node_type: str,
    title: str,
    body: str = "",
    *,
    parents: list[str] | None = None,
    edge: str = "derived_from",
    assets: list[str] | None = None,
    extra: dict | None = None,
) -> Node:
    """Append a typed node to the exploration graph for `task`."""
    node_type = node_type.strip().lower()
    if node_type not in NODE_TYPES:
        raise ValueError(f"node_type must be one of {NODE_TYPES}")
    if edge not in EDGES:
        edge = "derived_from"

    directory = task_dir(task)
    seq = _seq(directory)
    rel = f"{directory}/{seq:03d}-{node_type}-{vault.slug(title, 38)}.md"

    meta = {
        "type": "exploration_node",
        "node_type": node_type,
        "task": vault.slug(task),
        "title": title,
        "created": vault.now_iso(),
        "edge": edge,
        "tags": ["exploration", node_type],
    }
    if parents:
        meta["parents"] = [link(parent) for parent in parents]
    if assets:
        meta["assets"] = [f"[[{asset}]]" for asset in assets]
    if extra:
        meta.update({k: v for k, v in extra.items() if v is not None})

    text = f"# {title}\n\n## Summary\n\n{body.strip() or '- recorded'}\n"
    if parents:
        text += "\n## Derived from\n\n" + "\n".join(f"- {link(p)}" for p in parents) + "\n"
    if assets:
        text += "\n## Anchors\n\n" + "\n".join(f"- [[{a}]]" for a in assets) + "\n"
    return _parse(vault.write(rel, meta, text))


def nodes(task: str, node_type: str | None = None) -> list[Node]:
    out: list[Node] = []
    try:
        for note in vault.iter_notes(task_dir(task)):
            if note.kind != "exploration_node":
                continue
            parsed = _parse(note)
            if node_type and parsed.node_type != node_type:
                continue
            out.append(parsed)
    except (ValueError, OSError):
        return []
    return out


def add_goal(task: str, title: str, body: str = "", assets: list[str] | None = None) -> Node:
    return add_node(task, "goal", title, body, edge="spawns", assets=assets)


def add_intent(
    task: str,
    title: str,
    body: str = "",
    *,
    parents: list[str] | None = None,
    assets: list[str] | None = None,
    verdict: str = "info",
    action: str = "",
) -> Node:
    extra = {"verdict": verdict}
    if action:
        extra["action"] = action
    text = body
    if action:
        text += f"\n\n```\n{action}\n```"
    return add_node(task, "intent", title, text, parents=parents, edge="spawns", assets=assets, extra=extra)


def add_fact(task: str, title: str, body: str = "", *, parents=None, assets=None) -> Node:
    return add_node(task, "fact", title, body, parents=parents, edge="yields", assets=assets)


def add_finding(
    task: str, title: str, body: str = "", *, parents=None, assets=None, severity: str = "unknown"
) -> Node:
    return add_node(
        task,
        "finding",
        title,
        body,
        parents=parents,
        edge="proves",
        assets=assets,
        extra={"severity": severity},
    )


def add_hint(task: str, title: str, body: str = "", *, parents=None, assets=None) -> Node:
    return add_node(task, "hint", title, body, parents=parents, edge="derived_from", assets=assets)


def size(task: str) -> int:
    """Node count: a monotonic read of how much the graph has grown."""
    return len(nodes(task))


def evidence_size(task: str) -> int:
    """Count of fact + finding nodes: the graph's *knowledge*, not its bookkeeping.

    Every attempt appends intent/outcome nodes, so total size always moves.
    Debounce must compare knowledge: a pass that learned nothing is quiet even
    though it wrote its own bookkeeping.
    """
    return sum(1 for node in nodes(task) if node.node_type in ("fact", "finding"))


def next_intent(task: str) -> Node | None:
    """The oldest pending intent - the direction the loop should resume."""
    pending = frontier(task)
    return pending[0] if pending else None


def focus_assets(task: str) -> list[str]:
    """Anchors the exploration graph says to work on next, in order."""
    seen: list[str] = []
    for node in frontier(task):
        for asset in node.assets:
            if asset not in seen:
                seen.append(asset)
    return seen


def _confirmed(node: Node) -> Node:
    """Flip a node's own record to confirmed (history is append-only elsewhere)."""
    meta = dict(node.meta or {})
    meta["confirmed"] = True
    meta["confirmed_at"] = vault.now_iso()
    return _parse(vault.write(node.rel, meta, node.note.body))


def bounce_confirmed(task: str, node: Node | None, facts, assets=None) -> dict:
    """BOUNCE: an exploration node was proven -> commit it to the asset graph.

    This is the direction ARTEX calls the bounce. Until now the asset graph was
    only written by raw tool observations; here a *confirmed* fact set promotes
    its anchor assets (`tree.confirm_assets`), marks the exploration node
    confirmed, and records a `confirms` edge node so the exploration graph shows
    the proof. Returns a small receipt the pass can report.
    """
    if node is None:
        return {}
    anchors = [str(asset) for asset in (assets or node.assets) if str(asset)]
    confirmed = sorted({str(fact) for fact in (facts or ()) if str(fact)})
    try:
        _confirmed(node)
    except (OSError, ValueError):
        pass
    from . import tree

    try:
        assets_changed = tree.confirm_assets(anchors)
    except Exception:  # noqa: BLE001
        assets_changed = 0
    body = ("confirmed by " + node.title + "\n\n" +
            ("\n".join(f"- {fact}" for fact in confirmed[:24]) or "- no facts"))
    try:
        proof = add_node(
            task, "fact", f"bounced: {node.title}", body,
            parents=[node.stem], edge="confirms", assets=anchors,
            extra={"bounce": True, "confirmed_facts": confirmed[:40],
                   "source_node": node.stem},
        )
    except (OSError, ValueError):
        proof = None
    return {"source": node.stem, "facts": len(confirmed),
            "assets": assets_changed,
            "node": proof.stem if proof else ""}


def proven(task: str) -> bool:
    """True when the task's goal has been proven by a finding."""
    goals = nodes(task, "goal")
    findings = nodes(task, "finding")
    if not goals or not findings:
        return False
    goal_stems = {goal.stem for goal in goals}
    for finding in findings:
        if finding.edge == "proves" and goal_stems.intersection(finding.parents):
            return True
    return False


# --------------------------------------------------------------------------
# coverage
# --------------------------------------------------------------------------
def coverage(task: str) -> dict:
    """Which in-scope assets this task has actually touched.

    ARTEX calls this the coverage map. It is the antidote to a small model
    that declares victory early: "untested" is computed, not claimed.
    """
    from . import tree

    tested: set[str] = set()
    for node in nodes(task):
        tested.update(node.assets)

    # A completed plan step that names an asset is also evidence it was tested —
    # otherwise an engagement whose findings live in the todolist reads as 0%
    # covered and can never be accepted.
    try:
        from . import tasklist

        plan = tasklist.TaskList.load(task)
        for step in plan.steps.values():
            if step.status == "done":
                tested.update(step.assets)
    except Exception:
        pass

    hosts = [host.path.stem for host in tree.hosts()]
    services = [svc.path.stem for svc in tree.services()]

    tested_hosts = [h for h in hosts if h in tested]
    tested_services = [s for s in services if s in tested]
    untested_hosts = [h for h in hosts if h not in tested]
    untested_services = [s for s in services if s not in tested]

    total = len(hosts) + len(services)
    touched = len(tested_hosts) + len(tested_services)
    return {
        "hosts_total": len(hosts),
        "hosts_tested": len(tested_hosts),
        "services_total": len(services),
        "services_tested": len(tested_services),
        "untested_hosts": untested_hosts,
        "untested_services": untested_services,
        "percent": round(100.0 * touched / total, 1) if total else 0.0,
    }


def render_coverage(task: str) -> str:
    data = coverage(task)
    lines = [
        f"coverage {data['percent']}% "
        f"(hosts {data['hosts_tested']}/{data['hosts_total']}, "
        f"services {data['services_tested']}/{data['services_total']})"
    ]
    if data["untested_hosts"]:
        lines.append("untested hosts: " + ", ".join(s.replace("host-", "") for s in data["untested_hosts"][:8]))
    if data["untested_services"]:
        lines.append(
            "untested services: " + ", ".join(s.replace("svc-", "") for s in data["untested_services"][:8])
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# The planner's view: what ARTEX calls graph_overview
# ---------------------------------------------------------------------------


def overview(task: str) -> dict:
    """A compact read of the graph the planner plans from.

    ARTEX's planner wakes on a graph change, then reads graph_overview,
    coverage and scope before dispatching anything. This is that read: what is
    known, what was tried, what is pending, and what is still untested.
    """
    nodes_all = nodes(task)
    by_type: dict[str, int] = {}
    facts: list[str] = []
    hints: list[str] = []
    pending: list[str] = []
    goal_proven = False
    for node in nodes_all:
        by_type[node.node_type] = by_type.get(node.node_type, 0) + 1
        meta = node.meta or {}
        if node.node_type == "fact":
            facts.extend(str(f) for f in (meta.get("facts") or []))
        elif node.node_type == "hint":
            advice = str(meta.get("advice") or "")
            if advice:
                hints.append(advice)
        elif node.node_type == "intent" and str(meta.get("status") or "") == "pending":
            pending.append(node.title)   # filtered to a real frontier below
        elif node.node_type == "goal" and meta.get("proven"):
            goal_proven = True
    cov = coverage(task)
    # a pending node whose claim/resolution exists is not waiting for anyone
    queued = {node.title for node in frontier(task)}
    pending = [title for title in pending if title in queued]
    return {
        "nodes": by_type,
        "facts": facts,
        "hints": hints,
        "pending": pending,
        "goal_proven": goal_proven,
        "coverage": cov,
        "untested": list(cov.get("untested_hosts", ())) + list(cov.get("untested_services", ())),
    }


def prove_goal(task: str, title: str, evidence: str = "") -> Node | None:
    """Mark the objective proven. This is the only thing that closes an engagement."""
    for node in nodes(task, "goal"):
        try:
            return add_node(
                task, "goal", node.title,
                f"PROVEN: {evidence or 'access demonstrated'}",
                edge="proves",
                extra={"proven": True, "evidence": evidence[:400]},
            )
        except ValueError:
            return None
    return None


def goals(task: str) -> list[Node]:
    return nodes(task, "goal")


def dispatch_intent(task: str, title: str, assets: list[str] | None = None,
                    template: str = "") -> Node:
    """Queue one intent, tied to the assets it will touch."""
    return add_node(
        task, "intent", title, f"queued: {template or 'plan'}",
        edge="spawns", assets=assets,
        extra={"status": "pending", "template": template},
    )


def claim_intent(task: str, title: str) -> Node | None:
    """A worker claims a pending intent and loads its assets."""
    for node in nodes(task, "intent"):
        if node.title == title and str(node.meta.get("status") or "") == "pending":
            return add_node(
                task, "intent", f"claimed: {title}", "claimed by a worker",
                edge="spawns", assets=node.assets,
                extra={"status": "claimed", "template": node.meta.get("template")},
            )
    return None


def resolve_intent(task: str, title: str, outcome: str) -> Node | None:
    return add_node(
        task, "intent", f"resolved: {title}", outcome,
        edge="yields", extra={"status": "resolved", "outcome": outcome[:200]},
    )


def frontier(task: str) -> list[Node]:
    """Pending intents, oldest first - the queue a worker drains.

    Claiming and resolving append nodes rather than mutating history, so an
    intent counts as done once its claimed/resolved counterpart exists.
    """
    intents = nodes(task, "intent")
    handled = set()
    for node in intents:
        title = node.title
        for prefix in ("claimed: ", "resolved: "):
            if title.startswith(prefix):
                handled.add(title[len(prefix):])
    return [
        node for node in intents
        if str((node.meta or {}).get("status") or "") == "pending"
        and node.title not in handled
    ]
