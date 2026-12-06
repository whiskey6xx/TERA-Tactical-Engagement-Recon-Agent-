"""Phases — PTES-shaped, derived from the plan rather than declared by the model.

RECON -> PLAN -> ATTACK -> POST-EX -> REPORT

Two jobs:

1. **Tell the model what kind of thinking is wanted.** "Enumerate this host" and
   "prove privilege here" are different prompts, and a 9B needs the switch made
   for it rather than inferred from a 21-tool list.

2. **Cap the tool surface.** Every tool description is prompt tokens. Handing a
   9B twenty-one schemas while it is still enumerating ports wastes context it
   needs for the brief. Each phase gets a curated subset (<= 12).

The phase is never written by the model. `current()` derives it from the plan's
frontier and the asset tree, so an agent cannot skip Plan and start swinging.
"""

from __future__ import annotations

from enum import Enum


class Phase(str, Enum):
    RECON = "recon"
    PLAN = "plan"
    ATTACK = "attack"
    POSTEX = "post-ex"
    REPORT = "report"

    @property
    def label(self) -> str:
        return {
            Phase.RECON: "Recon",
            Phase.PLAN: "Plan",
            Phase.ATTACK: "Attack",
            Phase.POSTEX: "Post-Exploitation",
            Phase.REPORT: "Report",
        }[self]


ORDER = (Phase.RECON, Phase.PLAN, Phase.ATTACK, Phase.POSTEX, Phase.REPORT)

# Step kind -> phase. The planner's kinds drive the phase, not the other way round.
KIND_PHASE = {
    "recon": Phase.RECON,
    "enum": Phase.RECON,
    "assess": Phase.ATTACK,
    "escalate": Phase.POSTEX,
    "lateral": Phase.POSTEX,
    "domain": Phase.POSTEX,
    "report": Phase.REPORT,
}

# ---------------------------------------------------------------------------
# tool surfaces, most relevant first. A phase never gets more than MAX_TOOLS.
# ---------------------------------------------------------------------------
MAX_TOOLS = 20

# always offered regardless of phase: cheap, and they tell the agent HOW
ALWAYS_TOOLS = ("runbook_list", "runbook_read", "skill_list", "skill_read")

PHASE_TOOLS: dict[Phase, tuple[str, ...]] = {
    Phase.RECON: (
        "local_context", "net_scan", "snmp_probe", "upnp_probe", "mdns_discover", "http_probe", "web_surface",
        "web_scan", "content_discovery", "smb_enum", "browse", "run_command",
        "run_script", "job_status", "job_cancel",
        "web_search", "research_device",
        "asset_upsert", "explore_record", "vault_write",
    ),
    Phase.PLAN: (
        "vault_read", "vault_search", "vault_write", "asset_upsert",
        "explore_record", "http_probe", "net_scan",
    ),
    Phase.ATTACK: (
        "vuln_scan", "exploit_run", "content_discovery", "web_login", "cred_test",
        "sqlmap_scan", "exploit_search", "web_crack", "http_probe",
        "service_probe", "engage", "run_script", "job_status", "job_cancel",
        "validate_access", "remote_exec", "asset_upsert", "explore_record",
        "research_device", "vault_write",
    ),
    Phase.POSTEX: (
        "remote_exec", "privesc_scan", "upload_file", "win_exec", "cred_test",
        "smb_enum", "ad_enum", "validate_access", "hash_crack", "snmp_probe",
        "run_script", "job_status", "job_cancel",
        "exploit_search", "asset_upsert", "explore_record", "vault_write",
        "vault_read",
    ),
    Phase.REPORT: (
        "vault_write", "vault_read", "vault_search", "asset_upsert",
        "explore_record", "run_command", "run_script", "job_status", "job_cancel",
    ),
}

# Exit criteria, stated to the model so it knows what "done" means here.
EXIT_CRITERIA = {
    Phase.RECON: "every in-scope host has its open services enumerated",
    Phase.PLAN: "each host has at least one ranked hypothesis worth testing",
    Phase.ATTACK: "every hypothesis carries a verdict: validated, failed or blocked",
    Phase.POSTEX: "for each access gained, the privilege level and reach are recorded",
    Phase.REPORT: "the report is written and every finding has evidence",
}


def current(plan) -> Phase:
    """Derive the phase from the plan frontier.

    Earliest unfinished phase wins, so recon is never skipped just because one
    host happens to have an assess step ready.
    """
    if plan is None:
        return Phase.RECON

    frontier = list(plan.frontier()) if hasattr(plan, "frontier") else []
    if not frontier:
        steps = list(getattr(plan, "steps", {}).values())
        if not steps:
            return Phase.RECON
        remaining = [s for s in steps if s.status not in ("done", "blocked")]
        if not remaining:
            return Phase.REPORT
        # nothing claimable right now: the phase of whatever is still outstanding
        pending = {KIND_PHASE.get(step.kind, Phase.ATTACK) for step in remaining}
        for phase in ORDER:
            if phase in pending:
                return phase
        return Phase.ATTACK

    phases = {KIND_PHASE.get(step.kind, Phase.ATTACK) for step in frontier}

    for phase in ORDER:
        if phase in phases:
            # PLAN only owns the frontier if it is the only thing left to decide:
            # otherwise it is folded into the first attack brief.
            return phase

    return Phase.ATTACK


def tools_for(phase: Phase, available: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Phase subset, filtered to tools the mode offers, capped, plus the always-on set."""
    offered = set(available)
    chosen = [name for name in PHASE_TOOLS.get(phase, ()) if name in offered]
    if not chosen:                      # never leave the agent with no tools
        chosen = [name for name in available][:MAX_TOOLS]
    chosen = chosen[:MAX_TOOLS]
    chosen += [name for name in ALWAYS_TOOLS if name in offered and name not in chosen]
    return tuple(chosen)


def describe(phase: Phase, tools: tuple[str, ...]) -> str:
    nxt = EXIT_CRITERIA.get(phase, "")
    return f"phase={phase.value} tools={len(tools)} exit={nxt}"
