"""Attack-path engine: from a foothold to the objective.

This is the part of an engagement a checklist cannot do. Once you have *any*
access, the question stops being "what is vulnerable" and becomes "what does
this unlock". That is a graph problem over credentials, hosts and the services
that connect them, and it is where an operator actually spends their thinking.

Modelled here:

    access      a credential/hash/key/token, and what it is known to open
    vector      a service that accepts an access (SMB, SSH, WinRM, RDP, HTTP)
    rung        a privilege milestone on the way to the objective

The ladder is deliberately explicit so the plan can be dependency-ordered:

    recon -> foothold -> local_admin -> cred_reuse -> lateral -> domain_root

Nothing here executes anything. It computes *what to attempt next and why*,
which the todolist turns into one auditable step at a time. The path is a
hypothesis until a step proves it — and an unproven edge is labelled as such,
because an operator who mistakes a hypothesis for a fact breaks the client's
trust and their own chain of evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import count

from . import tree

RUNGS = ("recon", "foothold", "local_admin", "cred_reuse", "lateral", "domain_root")

PRIVILEGED = {"admin", "administrator", "root", "da", "domain_admin", "domainadmin", "system"}

# service -> (vector name, lateral-capable, gives shell)
VECTORS = {
    "ssh": ("ssh", True, True),
    "smb": ("smb", True, False),
    "microsoft-ds": ("smb", True, False),
    "netbios-ssn": ("smb", True, False),
    "winrm": ("winrm", True, True),
    "wsman": ("winrm", True, True),
    "rdp": ("rdp", True, True),
    "ms-wbt-server": ("rdp", True, True),
    "http": ("http", False, False),
    "https": ("https", False, False),
    "ldap": ("ldap", True, False),
    "mysql": ("mysql", False, False),
    "postgresql": ("postgres", False, False),
    "ftp": ("ftp", True, False),
    "telnet": ("telnet", True, True),
}


@dataclass
class Access:
    key: str
    kind: str
    principal: str
    level: str
    hosts: list[str]
    source: str
    anchor: str

    @property
    def privileged(self) -> bool:
        return self.level.strip().lower() in PRIVILEGED

    def describe(self) -> str:
        targets = ", ".join(self.hosts) or "no known hosts"
        return f"{self.kind} access as {self.principal or '?'} ({self.level}) -> {targets}"


@dataclass
class Edge:
    access: Access
    host: str
    vector: str
    hypothesis: str

    def describe(self) -> str:
        return f"{self.access.kind} -> {self.host} via {self.vector}: {self.hypothesis}"


@dataclass
class PathState:
    rung: str
    rung_index: int
    accesses: list[Access]
    edges: list[Edge]
    next_moves: list[str]
    blockers: list[str]


def _split(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [part.strip() for part in str(value).split(",") if part.strip()]


def accesses() -> list[Access]:
    """Every known access primitive, read from the credential nodes."""
    out: list[Access] = []
    for note in tree.credentials():
        meta = note.meta
        out.append(
            Access(
                key=note.path.stem,
                kind=str(meta.get("kind", "password")),
                principal=str(meta.get("principal", meta.get("user", ""))),
                level=str(meta.get("level", "user")),
                hosts=_split(meta.get("hosts")),
                source=note.title,
                anchor=note.path.stem,
            )
        )
    return out


def _vectors_for(host: str) -> list[tuple[str, str, bool]]:
    """(port, vector, lateral) for a host's known services."""
    found: list[tuple[str, str, bool]] = []
    for service in tree.services():
        if str(service.meta.get("host", "")) != host:
            continue
        name = str(service.meta.get("service", "")).lower()
        port = str(service.meta.get("port", ""))
        mapped = VECTORS.get(name)
        if mapped:
            vector, lateral, _shell = mapped
            found.append((port, vector, lateral))
    return found


def edges_from(access: Access) -> list[Edge]:
    """Every move one access primitive plausibly unlocks.

    An access with recorded hosts is tried against those first. It also
    generates hypotheses against *every* host exposing a lateral vector,
    because credential reuse is the single most common way an engagement
    escalates — but those edges are marked as hypotheses, never as facts.
    """
    out: list[Edge] = []
    hosts = [host.title for host in tree.hosts()]
    known = set(access.hosts)

    for host in hosts:
        for port, vector, lateral in _vectors_for(host):
            if not lateral:
                continue
            if host in known:
                hypothesis = f"known to work on {host}; reuse it over {vector}"
            else:
                hypothesis = (
                    f"hypothesis: if {access.principal or 'this credential'} is reused "
                    f"across the estate, {vector} on {host} is the next check"
                )
            out.append(Edge(access=access, host=host, vector=vector, hypothesis=hypothesis))
    return out


def state() -> PathState:
    """Where the engagement is on the ladder, and the shortest next rung."""
    known = accesses()
    all_edges: list[Edge] = []
    for access in known:
        all_edges.extend(edges_from(access))

    hosts = tree.hosts()
    services = tree.services()
    privileged = [access for access in known if access.privileged]
    reused = [access for access in known if len(access.hosts) > 1]
    host_names = {host.title for host in hosts}
    lateral = [edge for edge in all_edges if edge.host in host_names]

    known_hosts: set[str] = set()
    for access in known:
        known_hosts.update(access.hosts)
    unproven = [edge for edge in lateral if edge.host not in known_hosts]

    rung_index = 0
    if known:
        rung_index = 1
    if privileged:
        rung_index = 2
    if reused:
        rung_index = 3
    if unproven and privileged:
        rung_index = 4

    rung = RUNGS[min(rung_index, len(RUNGS) - 1)]

    next_moves: list[str] = []
    blockers: list[str] = []

    if not hosts:
        next_moves.append("recon is not cleared: discover hosts in scope first")
    elif not known:
        next_moves.append(
            "foothold: assess exposed services for a first access primitive -- anonymous "
            "SMB, default credentials, or a version with a known weakness"
        )
    elif not privileged:
        next_moves.append(
            "local_admin: the current access is unprivileged. Enumerate local privilege "
            "escalation on the host it works on, or find an account with more rights"
        )
    elif not reused:
        next_moves.append(
            "cred_reuse: test the privileged primitive against every other host exposing "
            "the same vector -- reuse is the cheapest lateral move available"
        )
    elif unproven:
        next_moves.append(
            f"lateral: {len(unproven)} unproven edge(s). Validate the highest-value one "
            f"first: {unproven[0].host} via {unproven[0].vector}"
        )
    else:
        next_moves.append(
            "domain_root: access is proven across the hosts held. The remaining rung is "
            "the directory/domain tier -- identify the domain controller or equivalent "
            "authority and whether the held primitive reaches it"
        )

    if not any(service.meta.get("service") for service in services):
        blockers.append("no service fingerprints yet, so lateral vectors are unknown")
    if not privileged:
        blockers.append("no privileged primitive recorded; the objective needs one")
    if hosts and not any(edge.vector in {"smb", "winrm", "rdp", "ldap"} for edge in lateral):
        blockers.append(
            "no windows/AD lateral vector observed -- without SMB, WinRM, RDP or LDAP "
            "the domain tier is likely unreachable from here"
        )

    return PathState(
        rung=rung,
        rung_index=rung_index,
        accesses=known,
        edges=lateral,
        next_moves=next_moves,
        blockers=blockers,
    )


def objective_step_ideas() -> list[tuple[str, str, str, list[str]]]:
    """(kind, title, intent, assets) steps the ladder implies but the plan lacks.

    The todolist seeds these so "get to root" becomes concrete, dependency-
    ordered work rather than a sentence in a scoping document.
    """
    current = state()
    ideas: list[tuple[str, str, str, list[str]]] = []

    if not current.accesses:
        return ideas

    if not any(access.privileged for access in current.accesses):
        for access in current.accesses:
            for host in access.hosts:
                ideas.append(
                    (
                        "privesc",
                        f"Escalate from {access.principal or access.kind} on {host}",
                        f"With {access.kind} access as {access.principal or '?'} on {host}, "
                        "enumerate local privilege-escalation paths and identify one that "
                        "yields administrative rights. Record the exact finding.",
                        [access.anchor, tree.asset_id("host", host)],
                    )
                )
        return ideas

    for edge in current.edges:
        ideas.append(
            (
                "lateral",
                f"Validate reuse: {edge.access.kind} -> {edge.host} via {edge.vector}",
                f"Test whether the {edge.access.kind} from {edge.access.source} reaches "
                f"{edge.host} over {edge.vector}. {edge.hypothesis}",
                [edge.access.anchor, tree.asset_id("host", edge.host)],
            )
        )
    return ideas


def render() -> str:
    current = state()
    lines = ["## Attack path", ""]
    lines.append(f"- rung: **{current.rung}** ({current.rung_index + 1}/{len(RUNGS)})")
    lines.append("- ladder: " + " -> ".join(RUNGS))

    lines += ["", "### Access held", ""]
    if current.accesses:
        for access in current.accesses:
            lines.append(f"- `{access.key}` — {access.describe()}")
    else:
        lines.append("- none: no initial access primitive recorded")

    lines += ["", "### Path to objective", ""]
    if current.next_moves:
        for move in current.next_moves:
            lines.append(f"1. {move}")
    else:
        lines.append("- no further moves derived; record what blocked you")

    if current.edges:
        known_hosts: set[str] = set()
        for access in current.accesses:
            known_hosts.update(access.hosts)
        ordered = sorted(current.edges, key=lambda edge: edge.host in known_hosts)
        lines += ["", "### Lateral edges (unproven first)", ""]
        for edge in ordered[:8]:
            mark = "proven" if edge.host in known_hosts else "HYPOTHESIS"
            lines.append(f"- [{mark}] {edge.describe()}")

    if current.blockers:
        lines += ["", "### Blockers", ""]
        for blocker in current.blockers:
            lines.append(f"- {blocker}")
    return "\n".join(lines)
