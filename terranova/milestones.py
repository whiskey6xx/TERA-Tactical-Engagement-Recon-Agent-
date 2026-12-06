"""Milestone scoring.

The eleven milestones are adopted from "Automated Penetration Testing with LLM
Agents and Classical Planning" (arXiv:2512.11143), which scores runs by *impact
reached* rather than by sub-tasks performed:

    a sub-task such as "web enumeration" can be checked off after enumeration
    was performed; that alone does not show that the tester discovered key
    information or used it effectively in later phases

That distinction matters here. Our XP counted work (a host, a service, a note);
a run could bank points and still never touch the target usefully. Milestones
cannot be reached that way: each one is derived from a fact the perceptor
extracted from a tool's output, and each depends on the one before it.

    M1  hosts, ports and services enumerated
    M2  attack vectors found
    M3  a vector localised to a version
    M4  an exploit obtained
    M5  an exploit executed
    M6  arbitrary command execution
    M7  an interactive shell
    M8  a privilege-escalation path found
    M9  root / SYSTEM
    M10 lateral movement
    M11 credentials or private data
"""

from __future__ import annotations

from dataclasses import dataclass

MILESTONES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("M1", "enumerated hosts and services", ("host:live", "port:open")),
    ("M2", "found attack vectors", ("web:ui", "service:exposed", "share:smb",
                                    "snmp:community", "upnp:exposed")),
    ("M3", "localised a vector", ("app:version", "device:model", "cve:candidate")),
    ("M4", "obtained an exploit", ("exploit:obtained",)),
    ("M5", "executed the exploit", ("exploit:executed",)),
    ("M6", "arbitrary command execution", ("exec:command",)),
    ("M7", "interactive shell", ("access:user",)),
    ("M8", "found a privilege path", ("privesc:path",)),
    ("M9", "root or SYSTEM", ("access:root", "access:admin")),
    ("M10", "lateral movement", ("access:reused", "lateral:moved")),
    ("M11", "credentials or data", ("credential:any", "data:obtained")),
)


@dataclass
class Score:
    reached: list[tuple[str, str]]
    highest: str
    count: int
    total: int = len(MILESTONES)

    @property
    def label(self) -> str:
        return f"{self.count}/{self.total}"


def _satisfied(facts: set[str], needs: tuple[str, ...]) -> bool:
    """A milestone is met when any one of its predicates is present.

    A predicate with no value matches any fact of that kind, so `app:version`
    is satisfied by `app:version=15.2` and `port:open` by any `port:80`.
    """
    for need in needs:
        if need in facts:
            return True
        if need == "port:open" and any(f.startswith("port:") for f in facts):
            return True
        # a host is live if anything answered about it
        if need == "host:live" and any(
            f.startswith(("port:", "host:")) for f in facts
        ):
            return True
        # a bare kind matches a valued fact: "app:version" -> "app:version=15.2"
        if "=" not in need and any(f.startswith(need + "=") for f in facts):
            return True
    return False


def score(facts: set[str]) -> Score:
    facts = set(facts or ())
    reached: list[tuple[str, str]] = []
    for code, label, needs in MILESTONES:
        if _satisfied(facts, needs):
            reached.append((code, label))
    highest = reached[-1][0] if reached else "-"
    return Score(reached=reached, highest=highest, count=len(reached))


def summary(facts: set[str]) -> str:
    result = score(facts)
    reached = ", ".join(code for code, _label in result.reached) or "none"
    return f"milestones {result.label} ({reached})"


__all__ = ["MILESTONES", "Score", "score", "summary"]
