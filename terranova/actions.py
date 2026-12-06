"""The action catalogue.

Evidence: the strongest published result in this space restricts the LLM to
executing a *predefined* action rather than generating a command. In
"Automated Penetration Testing with LLM Agents and Classical Planning"
(arXiv:2512.11143) the authors replace free-form command generation with
actions whose structure is fixed and whose only variable is the target, and beat
Claude Code + Sonnet by >20% success with <50% of the time and cost:

    the command structure remains largely consistent, while the only part that
    usually changes is #{target}. However, the next-token prediction mechanism
    of LLMs is increasingly unstable, and error-prone when generating long
    commands.

That is what `suggest_call` already did for ten step families. This module turns
it into a catalogue: every action declares

    what it needs to exist  (preconditions, as predicates over collected facts)
    what it produces        (effects, as facts the perceptor will look for)
    how to run it           (tool + argument template)
    how loud it is          (blast radius, so the gate can decide)

so the plan can ask "what is applicable now?" instead of the model guessing.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Predicates over collected state. Kept as plain strings so they survive the
# vault round-trip: "port:80", "service:http", "credential:ssh", "web:ui".
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Action:
    """One executable step the planner may choose."""

    name: str
    tool: str
    needs: tuple[str, ...] = ()          # predicates that must hold
    produces: tuple[str, ...] = ()       # predicates this action can establish
    blast: str = "low"                   # low | medium | high
    note: str = ""                       # why this action exists
    fields: tuple[str, ...] = ()         # which step keys it serves


# The catalogue. Order is preference order within the same step: the first
# applicable action for a step wins, so cheap and quiet comes first.
CATALOGUE: tuple[Action, ...] = (
    Action(
        "scan.discover", "net_scan",
        produces=("host:live",),
        blast="low", fields=("recon",),
        note="TCP-connect discovery; the container cannot open raw sockets",
    ),
    Action(
        "scan.ports", "net_scan",
        needs=("host:live",), produces=("port:open",),
        blast="low", fields=("enum",),
        note="port enumeration on one host",
    ),
    Action(
        "web.probe", "http_probe",
        needs=("port:open",), produces=("web:ui", "tls:selfsigned"),
        blast="low", fields=("assess",),
        note="fingerprint an HTTP surface and its certificate",
    ),
    Action(
        "plan.engage", "engage",
        needs=("host:live",), produces=("access:admin", "credential:any"),
        blast="high", fields=("engage",),
        note="run a whole attack template end to end instead of one command",
    ),
    Action(
        "creds.reuse", "cred_test",
        needs=("credential:any",), produces=("credential:ssh", "access:reused"),
        blast="high", fields=("escalate:cred-", "lateral"),
        note="the real-world pivot: almost every operation recurs on credentials",
    ),
    Action(
        "local.privesc", "privesc_scan",
        needs=("credential:ssh",), produces=("privesc:path", "access:root"),
        blast="high", fields=("privesc",),
        note="read-only enumeration of the paths to root on this host",
    ),
    Action(
        "win.privesc", "privesc_scan",
        needs=("credential:smb",), produces=("privesc:path", "access:admin"),
        blast="high", fields=("privesc",),
        note="SeImpersonate, saved credentials, AlwaysInstallElevated",
    ),
)

BY_FIELD: dict[str, tuple[Action, ...]] = {}
for _action in CATALOGUE:
    for _field_name in _action.fields:
        BY_FIELD[_field_name] = BY_FIELD.get(_field_name, ()) + (_action,)


def for_step(key: str, kind: str) -> Action | None:
    """The action that serves this step, in catalogue preference order."""
    for field_name in _fields_of(key, kind):
        action = BY_FIELD.get(field_name)
        if action:
            return action[0]
    return None


def _fields_of(key: str, kind: str) -> list[str]:
    """Step -> catalogue fields, most specific first."""
    fields: list[str] = []
    if ":" in key:
        # "web:10.0.0.1" -> field "web"; catalogue keys are bare names
        fields.append(key.split(":", 1)[0])
    if key.startswith("escalate:cred-"):
        fields.append("escalate:cred-")
    if kind:
        fields.append(kind)
    return fields


def applicable(facts: set[str], field_name: str) -> list[Action]:
    """Actions for a step whose preconditions the collected facts satisfy."""
    out: list[Action] = []
    for action in BY_FIELD.get(field_name, ()):
        if all(need in facts for need in action.needs):
            out.append(action)
    return out


__all__ = ["Action", "CATALOGUE", "BY_FIELD", "applicable", "for_step"]
