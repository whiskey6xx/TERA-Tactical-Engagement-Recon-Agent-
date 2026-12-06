"""Engagement report: findings, coverage, and the attack path.

Two audiences, one document:

  * the **client** needs findings with evidence, severity and scope — the
    part a SOC 2 / pentest deliverable is judged on;
  * the **defenders** need the attack path: the ordered, dependency-resolved
    set of actions an agentic attacker would take next, with the detection
    that would have caught each one.

The attack path is the interesting artifact. It is computed from the same
todolist the agent executes, so it is not speculation — it is literally the
next things this agent would do, in the order it would do them. That is the
best available answer to "how would an agentic hacker run this workflow",
because it is produced by one.

Nothing here is exploit code. The path is intent plus the exact command
template, which is what an operator needs to scope an engagement and what a
SOC needs to write a rule against.
"""

from __future__ import annotations

import time

from . import graph, tasklist, tree, vault

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

# What a finding actually means, when the note did not carry a severity.
_SEVERITY_HINTS = (
    ("critical", ("domain admin", "root access", "da ", "domain admin", "krbtgt")),
    ("high", ("admin", "credential", "password", "logged in", "authenticated", "write")),
    ("medium", ("snmp", "readable", "share", "version", "misconfig", "exposed", "directory listing")),
    ("low", ("banner", "header", "informational")),
)

# Step kind -> the technique an operator would log it against.
MITRE = {
    "recon": "T1595 Active Scanning",
    "enum": "T1046 Network Service Discovery",
    "assess": "T1190 Exploit Public-Facing Application",
    "escalate": "T1068 Exploitation for Privilege Escalation",
    "lateral": "T1021 Remote Services",
    "domain": "T1649 Steal or Forge Authentication Certificates",
    "report": "-",
}

_REMEDIATION = (
    ("snmp", "Disable SNMP v2c or restrict it to a management VLAN; replace community strings with v3 auth."),
    ("admin", "Change the default administrative credential and put the management plane behind MFA."),
    ("credential", "Rotate the credential, remove local re-use, and enforce a unique password per device."),
    ("share", "Restrict share ACLs to the accounts that need them; disable null sessions."),
    ("telnet", "Disable telnet; use SSH with key authentication."),
    ("ftp", "Replace FTP with SFTP or FTPS; there is no confidentiality in FTP."),
    ("certificate", "Require manager approval on certificate templates and enforce channel binding."),
    ("version", "Patch the firmware; the reported version is known vulnerable."),
)


def _parts(item) -> tuple[str, str, dict, tuple]:
    """Normalise a graph node or an asset note into (title, body, meta, assets)."""
    title = str(getattr(item, "title", "") or getattr(item, "stem", ""))
    note = getattr(item, "note", None)
    if note is not None:
        return title, str(note.body or ""), dict(note.meta or {}), tuple(getattr(item, "assets", ()) or ())
    return title, str(getattr(item, "body", "") or ""), dict(getattr(item, "meta", {}) or {}), ()


def _severity_of(title: str, body: str, meta: dict) -> str:
    value = str(meta.get("severity", "")).lower()
    if value in SEVERITY_ORDER:
        return value
    text = f"{title} {body[:400]}".lower()
    for name, hints in _SEVERITY_HINTS:
        if any(hint in text for hint in hints):
            return name
    return "unknown"


def _remediation_of(title: str, body: str) -> str:
    text = f"{title} {body[:400]}".lower()
    for hint, advice in _REMEDIATION:
        if hint in text:
            return advice
    return "Review the evidence and remove the exposure."


def _all_findings(task: str) -> list[dict]:
    """Findings live in two places; a report that reads only one is wrong.

    `explore_record` writes exploration-graph nodes. `vuln_scan`, `snmp_probe`
    and `smb_enum` write asset notes via `asset_upsert`. Report both, deduped.
    """
    merged: list[dict] = []
    seen: set[str] = set()

    for node in graph.nodes(task, "finding"):
        title, body, meta, assets = _parts(node)
        key = title.lower()
        if key in seen:
            continue
        seen.add(key)
        merged.append({
            "title": title, "body": body, "meta": meta, "assets": assets,
            "severity": _severity_of(title, body, meta), "source": "graph",
        })

    for note in tree.findings():
        title, body, meta, _ = _parts(note)
        key = title.lower()
        if key in seen:
            continue
        seen.add(key)
        merged.append({
            "title": title, "body": body, "meta": meta,
            "assets": (f"[[{note.path.stem}]]",),   # type: ignore[union-attr]
            "severity": _severity_of(title, body, meta), "source": "assets",
        })

    merged.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 5))
    return merged


def _scope_line() -> str:
    note = tree.engagement_note()
    if note is None:
        return "no engagement note"
    networks = note.meta.get("networks", []) or []
    return f"{note.title} — networks: {', '.join(map(str, networks)) or 'none'}"


def build(task: str, session: str = "") -> str:
    findings = _all_findings(task)
    attempts = [node for node in graph.nodes(task, "intent")
                if str(node.meta.get("status") or "") == "resolved"]
    facts = graph.nodes(task, "fact")
    if session:
        from . import workspace

        plan = tasklist.TaskList.load(task, base=workspace.note(session, "tasks"))
    else:
        plan = tasklist.TaskList.load(task)
    coverage = graph.coverage(task)
    hosts = tree.hosts()
    services = tree.services()


    lines = [f"# Engagement report — {task}", "", "## Executive summary", ""]
    lines.append(f"- objective: {plan.objective or '(none recorded)'}")
    lines.append(f"- scope: {_scope_line()}")
    lines.append(
        f"- discovered: {len(hosts)} hosts, {len(services)} services"
    )
    lines.append(
        f"- coverage: {coverage['percent']}% "
        f"(hosts {coverage['hosts_tested']}/{coverage['hosts_total']}, "
        f"services {coverage['services_tested']}/{coverage['services_total']})"
    )
    lines.append(f"- findings: {len(findings)} | resolved attempts: {len(attempts)} "
                 f"| facts: {len(facts)}")

    by_severity: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    if by_severity:
        lines.append(
            "- severity: "
            + ", ".join(f"{name}={count}" for name, count in sorted(by_severity.items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))
        )
    lines.append(f"- plan: {plan.counts() or 'empty'}")

    # ---- assets ------------------------------------------------------
    lines += ["", "## Assets", ""]
    if hosts:
        lines += ["| host | ports | status |", "|---|---|---|"]
        for host in hosts:
            ports = host.meta.get("ports") or []
            lines.append(
                f"| {host.title} | {','.join(map(str, ports)) or '-'} | {host.meta.get('status', '?')} |"
            )
    else:
        lines.append("- none discovered")

    # ---- findings ----------------------------------------------------
    lines += ["", "## Findings", ""]
    if findings:
        for item in findings:
            anchors = ", ".join(str(a) for a in item["assets"]) or "—"
            lines += [
                f"### [{item['severity'].upper()}] {item['title']}",
                "",
                f"- evidence: {anchors}",
                f"- source: {item['source']}",
                "",
                item["body"].strip(),
                "",
            ]
    else:
        lines.append("- no findings recorded")

    # ---- attack path -------------------------------------------------
    lines += ["", "## Attack path", ""]
    lines.append(
        "The dependency-ordered actions an agentic operator would take next, "
        "computed from the live plan. Each line is intent + command template."
    )
    lines.append("")
    frontier = plan.frontier()
    pending = [step for step in plan.steps.values() if step.status == "pending"]
    blocked = [step for step in plan.steps.values() if step.status == "blocked"]
    done = [step for step in plan.steps.values() if step.status == "done"]

    if frontier:
        lines += ["### Ready now", ""]
        for index, step in enumerate(frontier, 1):
            lines.append(f"{index}. **{step.key}** — {step.intent}")
            if step.assets:
                lines.append(f"   - anchors: {', '.join(f'[[{a}]]' for a in step.assets)}")
        lines.append("")
    if pending:
        lines += ["### Blocked by prerequisites", ""]
        for step in pending[:15]:
            after = ", ".join(step.depends_on) or "—"
            lines.append(f"- `{step.key}` — {step.intent}  (after: {after})")
        lines.append("")
    if blocked:
        lines += ["### Attempted, not confirmed", ""]
        for step in blocked:
            lines.append(f"- `{step.key}` — {step.evidence or 'no reason recorded'}")
        lines.append("")
    if not (frontier or pending or blocked):
        lines.append("- plan exhausted")
        lines.append("")

    # ---- access achieved ---------------------------------------------
    lines += ["", "## Access achieved", ""]
    credentials = tree.credentials()
    verified = [c for c in credentials if c.meta.get("verified")]
    if verified:
        lines += ["| host | principal | vector | scope |", "|---|---|---|---|"]
        for cred in verified:
            lines.append(
                f"| {cred.meta.get('host', '?')} | {cred.meta.get('principal', '?')} "
                f"| {cred.meta.get('vector', '?')} | {cred.meta.get('scope', '?')} |"
            )
    elif credentials:
        lines.append("- credentials were recorded but none are verified — no access is claimed")
    else:
        lines.append("- no verified access was obtained")
    campaign_state = _campaign_state(session)
    if str(campaign_state.get("stop_reason") or "").lower().startswith("retract"):
        lines += ["", "### Claim retracted", "",
                  f"- {campaign_state.get('stop_reason')}",
                  "- No credential, command output, session id, or authenticated "
                  "request backed the earlier claim. It is not counted as access."]
    proof = _campaign_proof(session)
    if proof:
        lines += ["", "### Proof chain", "",
                  "Every line below is reproducible. Treat the claim as unproven "
                  "until the confirmation step succeeds.", ""]
        for item in proof:
            lines.append(f"- {item}")
    unproven = _unproven_claims(session)
    if unproven:
        lines += ["", "### Unproven claims (not counted as access)", ""]
        for item in unproven:
            lines.append(f"- {item}")

    # ---- remediation -------------------------------------------------
    lines += ["", "## Remediation", ""]
    if findings:
        for item in findings:
            lines.append(f"- **{item['title']}** — {_remediation_of(item['title'], item['body'])}")
    else:
        lines.append("- nothing to remediate from this run")

    # ---- technique mapping -------------------------------------------
    lines += ["", "## Technique mapping", ""]
    seen_kinds = sorted({step.kind for step in done} | {step.kind for step in blocked})
    if seen_kinds:
        for kind in seen_kinds:
            lines.append(f"- `{kind}` — {MITRE.get(kind, 'unmapped')}")
    else:
        lines.append("- no steps were executed")

    # ---- approvals ---------------------------------------------------
    try:
        from . import approval as approval_mod

        grants = approval_mod.active().audit()
    except Exception:  # noqa: BLE001
        grants = []
    if grants:
        lines += ["", "## Operator approvals", ""]
        for grant in grants:
            stamp = time.strftime("%H:%M:%S", time.localtime(grant.get("at", 0)))
            lines.append(f"- {stamp} — `{grant.get('tool')}` {grant.get('detail', '')} (token {grant.get('token')})")
    if plan.steps:
        gated = [s for s in plan.steps.values() if s.status == "blocked"]
        if gated:
            lines += ["", "Actions that were attempted and not confirmed are listed under Attack path."]

    # ---- segmentation ------------------------------------------------
    # A credential that works on more than one host is a flat network, and that
    # is a finding about the environment, not a footnote about the tool. It is
    # the control whose absence turned a contractor's password into 40 million
    # cards (Target, 2013) and a harvested VPN credential into a grid outage.
    reused: dict[str, set[str]] = {}
    for note in tree.credentials():
        meta = note.meta or {}
        hosts = meta.get("hosts") or []
        if isinstance(hosts, str):
            hosts = [hosts]
        host = str(meta.get("host") or "").strip()
        if host and host not in hosts:
            hosts = list(hosts) + [host]
        hosts = {str(item) for item in hosts if item}
        if len(hosts) < 1:
            continue
        principal = str(meta.get("principal") or note.title or "credential")
        reused.setdefault(principal, set()).update(hosts)

    shared = {who: hosts for who, hosts in reused.items() if len(hosts) > 1}
    lines += ["", "## Segmentation", ""]
    if shared:
        lines.append("One credential reaches more than one host. That is a flat network:")
        lines.append("")
        for who, hosts in sorted(shared.items()):
            lines.append(f"- `{who}` reaches {', '.join(sorted(hosts))}")
        lines.append("")
        lines.append(
            "Recommendation: separate vendor, management and data networks, and "
            "give each an independent credential set."
        )
    elif reused:
        lines.append(
            "- every credential in this engagement reaches a single host; no "
            "cross-host reuse was demonstrated"
        )
    else:
        lines.append("- no credential was obtained, so reuse could not be assessed")

    # ---- coverage gaps ----------------------------------------------
    lines += ["", "## Coverage gaps", ""]
    if coverage["untested_hosts"] or coverage["untested_services"]:
        lines.append("These were in scope but never exercised — treat as unverified, not clean.")
        lines.append("")
        for asset in coverage["untested_hosts"]:
            lines.append(f"- host `{asset}` — untested")
        for asset in coverage["untested_services"]:
            lines.append(f"- service `{asset}` — untested")
    else:
        lines.append("- none: every discovered asset has at least one anchored intent")

    lines += ["", "## Method", ""]
    lines.append(
        f"- {len(done)} steps completed, {len(blocked)} attempted without confirmation, "
        f"{len(pending)} never reached."
    )
    lines.append("- Per-action trace: `sessions/<id>/trace.jsonl`")
    lines.append("- Exploration graph nodes carry `assets:` anchors into the asset graph.")
    return "\n".join(lines)


def _campaign_state(session: str) -> dict:
    if not session:
        return {}
    import json

    from . import workspace

    try:
        path = workspace.tasks(session) / "campaign.json"
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _campaign_proof(session: str) -> list[str]:
    state = _campaign_state(session)
    rows: list[str] = []
    for host in (state.get("hosts") or {}).values():
        evidence = host.get("access_evidence") or {}
        if not host.get("access") or not evidence:
            continue
        rows.append(f"access: **{host.get('access')}** on `{host.get('address')}` "
                    f"via `{evidence.get('tool')}` at {evidence.get('at')}")
        command = str(evidence.get("command") or "").strip()
        if command:
            rows.append(f"command: `{command[:500]}`")
        output = " ".join(str(evidence.get("output") or "").split())
        if output:
            rows.append(f"observed: `{output[:700]}`")
        rows.append("confirm: " + str(evidence.get("confirm") or
                    "re-run the recorded tool and reproduce the observed line"))
    return rows


def _unproven_claims(session: str) -> list[str]:
    state = _campaign_state(session)
    rows: list[str] = []
    for host in (state.get("hosts") or {}).values():
        if host.get("access") and not host.get("access_evidence"):
            rows.append(f"`{host.get('address')}` was marked {host.get('access')} "
                        "but no command/output evidence was recorded; retracted")
    return rows


def write(task: str, session: str = "") -> str:
    from . import sessionctx, workspace

    rel = (workspace.rel(workspace.report(session)) if session
           else f"sessions/_system/reports/{vault.slug(task)}.md")
    meta = {
        "type": "report",
        "title": f"Engagement report — {task}",
        "created": vault.now_iso(),
        "task": vault.slug(task),
        "tags": ["report"],
    }
    previous = sessionctx.get_session()
    if session:
        sessionctx.set_session(session)
    try:
        body = build(task, session)
    finally:
        sessionctx.set_session(previous)
    note = vault.write(rel, meta, body)
    return note.rel
