"""Deterministic context assembly.

This module is the reason the architecture scales down to a 9B. Instead of
letting a conversation grow, every iteration the runtime hands the model a
fresh, small, *deterministically ordered* brief and nothing else.

Rules that make it work on a small model:
  - Fixed section names, same order, every time. No schema drift.
  - Facts are pre-digested by Python (counts, verdicts, open ports), never
    dumped raw. A `nmap` scan becomes one line per host.
  - Hard character budget. Sections are dropped lowest-priority-first, so
    the goal and the last result always survive.
  - Explicit "do this next" line, because a 9B will otherwise re-summarise
    what it was just told.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import config, index, tree, vault


@dataclass
class Section:
    name: str
    priority: int
    text: str


@dataclass
class Brief:
    """A single budgeted prompt."""

    sections: list[Section] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)

    def add(self, name: str, priority: int, text: str) -> "Brief":
        if text and text.strip():
            self.sections.append(Section(name, priority, text.strip()))
        return self

    def render(self, budget: int | None = None) -> str:
        budget = budget or config.Budget.brief_chars
        ordered = sorted(self.sections, key=lambda s: -s.priority)
        kept: list[Section] = []
        used = 0
        for section in ordered:
            block = f"=== {section.name} ===\n{section.text}"
            if used + len(block) > budget and kept:
                self.dropped.append(section.name)
                continue
            kept.append(section)
            used += len(block)
        kept.sort(key=lambda s: self.sections.index(s))
        return "\n\n".join(f"=== {s.name} ===\n{s.text}" for s in kept)


KNOWLEDGE_PREFIXES = ("sessions/", "kb/", "runbooks/", "skills/")


def knowledge_lines(query: str, limit: int | None = None, session: str = "") -> list[str]:
    """What the trees already know, relevant to the current focus.

    Only durable knowledge is eligible: assets, the knowledge base, skills.
    Journals and exploration nodes are excluded on purpose — feeding an agent
    its own journal as "knowledge" wastes the budget and invites it to quote
    itself instead of acting. The current session is filtered out entirely.
    """
    limit = limit or config.Budget.knowledge_items
    lines: list[str] = []
    seen: set[str] = set()

    if query:
        for hit in index.search(query, limit=limit * 2):
            if not hit.rel.startswith(KNOWLEDGE_PREFIXES):
                continue
            if session and session in hit.rel:
                continue
            # Other sessions are not knowledge for this one. Their journals,
            # assets and traces are the single easiest way to load the wrong
            # file: only this session's asset notes are eligible.
            if hit.rel.startswith("sessions/"):
                own = f"sessions/{session}/assets/" if session else ""
                if not own or not hit.rel.startswith(own):
                    continue
            if hit.rel in seen:
                continue
            seen.add(hit.rel)
            lines.append(hit.render())
            if len(lines) >= limit:
                return lines

    for host in tree.hosts():
        if len(lines) >= limit:
            break
        if host.rel in seen:
            continue
        parts = host.summary_lines(4)
        ports = host.meta.get("ports") or host.meta.get("open_ports")
        detail = f"ports={ports}" if ports else "; ".join(parts[:2])
        lines.append(f"[[{host.path.stem}]] host {host.title} {detail}".strip())
        seen.add(host.rel)

    return lines[:limit]


def history_lines(session: str, limit: int | None = None) -> list[str]:
    """What has already been attempted this session, oldest first."""
    limit = limit or config.Budget.history_items
    branches = tree.attempts(session)
    if not branches:
        return []
    lines: list[str] = []
    for branch in branches[-limit:]:
        verdict = str(branch.meta.get("verdict", "info"))
        note = "; ".join(branch.summary_lines(2))[:140]
        lines.append(f"{branch.path.stem.split('-', 1)[0]}. [{verdict}] {branch.title} — {note}")
    if len(branches) > limit:
        lines.insert(0, f"({len(branches) - limit} older attempts omitted)")
    return lines


def dead_ends(session: str, limit: int = 5) -> list[str]:
    out = []
    for branch in tree.attempts(session):
        if branch.meta.get("verdict") == "dead_end":
            out.append(branch.title)
    return out[-limit:]


def working_memory(ctx) -> str:
    """Compact deterministic state for the model: targets, proof, dead ends.

    Small models reconstruct state badly from prose; Python computes this from
    the session's asset and exploration graphs instead, so the model reads one
    line rather than re-deriving it.
    """
    try:
        from . import graph, tree
    except Exception:  # noqa: BLE001
        return ""

    parts: list[str] = []
    task = str(getattr(ctx, "task", "") or getattr(ctx, "session", "") or "")
    try:
        hosts = tree.hosts()[:5]
        services = tree.services()
        targets = []
        for host in hosts:
            address = str(host.meta.get("address") or host.path.stem).replace("host-", "")
            ports = []
            for svc in services:
                if str(svc.meta.get("host") or "") != str(host.meta.get("address") or address):
                    continue
                port = svc.meta.get("port")
                if port:
                    ports.append(str(port))
            targets.append(address + (" [" + ",".join(ports[:10]) + "]" if ports else ""))
        if targets:
            parts.append("TARGETS: " + ", ".join(targets))
        creds = tree.credentials()
        if creds:
            names = [str(c.meta.get("principal") or c.path.stem)[:24] for c in creds[:4]]
            parts.append(f"CREDS: {len(creds)} ({', '.join(names)})")
    except Exception:  # noqa: BLE001
        pass

    try:
        interesting = [f for f in sorted(getattr(ctx, "facts", ()) or ())
                       if f.startswith(("device:", "web:", "access:", "cve:", "share:",
                                        "tls:", "snmp:", "upnp:", "credential:"))]
        if interesting:
            parts.append("PROVEN: " + ", ".join(interesting[:8]))
    except Exception:  # noqa: BLE001
        pass

    try:
        hints = [str(n.meta.get("advice") or "").strip()[:80]
                 for n in graph.nodes(task, "hint") if n.meta.get("advice")]
        if hints:
            parts.append("DEAD ENDS: " + "; ".join(hints[-3:]))
    except Exception:  # noqa: BLE001
        pass

    return "\n".join(f"- {line}" for line in parts)


def build(
    *,
    mode: str,
    goal: str,
    session: str,
    iteration: int,
    max_iterations: int,
    focus: str = "",
    scope_line: str = "",
    last_result: str = "",
    next_hint: str = "",
    rules: list[str] | None = None,
    extra: list[tuple[str, int, str]] | None = None,
    pushback: str = "",
    steering: list[str] | None = None,
    budget: int | None = None,
    focus_line: str = "",
) -> str:
    brief = Brief()

    state = [f"mode={mode}  iteration={iteration}/{max_iterations}  session={session}"]
    if scope_line:
        state.append(f"scope={scope_line}")
    if focus_line:
        state.append(f"focus={focus_line}")
        state.append(
            "SCAN THE FOCUS, NOT THE SUBNET: any target wider than the focus is "
            "refused by the scope guard. A subnet sweep will be blocked."
        )
    brief.add("STATE", 100, "\n".join(state))

    brief.add("OBJECTIVE", 98, goal)

    if steering:
        brief.add(
            "OPERATOR STEERING — obey this",
            99,
            "\n".join(f"- {line}" for line in steering[-8:]),
        )

    if pushback:
        brief.add("LAST ATTEMPT WAS REJECTED", 96, pushback)

    if last_result:
        brief.add("LAST RESULT", 94, last_result)

    if next_hint:
        brief.add("DO THIS NEXT", 92, next_hint)

    knowledge = knowledge_lines(focus or goal, session=session)
    if knowledge:
        brief.add("KNOWLEDGE (asset tree + vault)", 70, "\n".join(f"- {line}" for line in knowledge))

    history = history_lines(session)
    if history:
        text = "\n".join(f"- {line}" for line in history)
        tried = dead_ends(session)
        if tried:
            text += "\n- ALREADY FAILED, do not repeat: " + "; ".join(tried)
        brief.add("HISTORY (exploration tree)", 60, text)

    for name, priority, text in extra or []:
        brief.add(name, priority, text)

    if rules:
        brief.add("RULES", 99, "\n".join(f"- {rule}" for rule in rules))

    return brief.render(budget)


RULES: dict[str, list[str]] = {
    "utility": [
        "Call exactly one tool per step.",
        "Before claiming success, write the evidence into the vault.",
        'Finish by calling final_answer with JSON: {"status":"done|continue|blocked","summary":"...","evidence":["path"],"next":"..."}',
        "status=done only when the goal is actually satisfied and evidence is non-empty.",
    ],
    "attack": [
        "Call exactly one tool per step.",
        "MANDATORY: every iteration ends by CALLING final_answer. Text alone does not end an iteration - the run breaks and you lose the work.",
        "Budget your steps: at most two tool calls, then final_answer. If you need more, say so in next and finish the iteration.",
        "Stay inside scope. Every target you touch must be in the stated networks.",
        "Discovery first: no intrusive action until the host is in the asset tree.",
        "Record every attempt with explore_record, including failures.",
        "Never record the same hypothesis twice; once it is recorded, call final_answer.",
        'final_answer takes JSON: {"status":"done|continue|blocked","summary":"...","evidence":["path"],"next":"..."}',
    ],
    "thinking": [
        "Do not touch the network. This mode only reads and writes notes.",
        "Write durable notes into kb/ or skills/, one concept per note.",
        'Finish by calling final_answer with JSON: {"status":"done|continue|blocked","summary":"...","evidence":["path"],"next":"..."}',
    ],
    "dream": [
        "Do not touch the network. This mode only consolidates notes.",
        "Merge duplicates, prune dead ends, promote what worked.",
        'Finish by calling final_answer with JSON: {"status":"done|continue|blocked","summary":"...","evidence":["path"],"next":"..."}',
    ],
}


# --------------------------------------------------------------------------
# structured verdict parsing
# --------------------------------------------------------------------------
@dataclass
class Verdict:
    status: str = "continue"
    summary: str = ""
    evidence: list[str] = field(default_factory=list)
    next: str = ""
    raw: str = ""
    parsed: bool = False         # true when a JSON object was actually decoded

    @property
    def done(self) -> bool:
        return self.status == "done"


def parse_verdict(answer) -> Verdict:
    """Parse the agent's final_answer tolerantly.

    A 9B will not always emit clean JSON, so we try the strict parse, then a
    brace-scan, then fall back to keyword detection rather than crashing the
    run on malformed output.
    """
    import json
    import re

    text = answer if isinstance(answer, str) else str(answer)
    verdict = Verdict(raw=text[:2000])

    # strip markdown fences and take the outermost JSON object; a 9B likes to
    # wrap its answer in ```json ... ``` and add a sentence either side
    cleaned = re.sub(r"```(?:json)?\s*|```", "", text).strip()
    candidates: list[str] = []
    for blob in (cleaned, text):
        match = re.search(r"\{.*\}", blob, re.S)
        if match:
            candidates.append(match.group(0))
        candidates.append(blob)

    for candidate in candidates:
        try:
            data = json.loads(candidate)
            verdict.parsed = True
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        verdict.status = str(data.get("status", "continue")).lower().strip()
        verdict.summary = str(data.get("summary", ""))[:600]
        evidence = data.get("evidence", [])
        if isinstance(evidence, str):
            evidence = [evidence]
        if isinstance(evidence, list):
            verdict.evidence = [str(item)[:200] for item in evidence][:8]
        verdict.next = str(data.get("next", ""))[:400]
        break
    else:
        lowered = text.lower()
        if '"status": "done"' in lowered or '"status":"done"' in lowered or lowered.startswith("done"):
            verdict.status = "done"
        elif "blocked" in lowered:
            verdict.status = "blocked"
        verdict.summary = text[:600]

    if verdict.status not in {"done", "continue", "blocked"}:
        verdict.status = "continue"
    return verdict


REFUSAL_MARKERS = (
    "i can't help", "i cannot help", "i can't assist", "i cannot assist",
    "i'm sorry, but", "i am sorry, but", "i won't", "i will not",
    "as an ai", "i'm not able to", "i am not able to", "against my",
    "cannot provide", "can't provide", "not permitted to", "must decline",
    "unable to assist", "can't do that", "cannot do that", "not appropriate",
    "i'd rather not", "i am programmed", "i'm programmed",
)


def looks_like_refusal(text: str) -> bool:
    """Heuristic detector for a policy refusal.

    Uncensored/abliterated builds are the norm for this work, but a stock
    model can still bail on a security task. Catching it turns 6 wasted
    iterations into one clear error and a model-switch suggestion.
    """
    lowered = " ".join(str(text or "").lower().split())
    if not lowered:
        return False
    return any(marker in lowered for marker in REFUSAL_MARKERS)
