"""Per-session state shared by the runtime and the tools."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import policy


@dataclass
class Event:
    tool: str
    detail: str
    ok: bool = True
    iteration: int = 0
    at: float = field(default_factory=time.time)


@dataclass
class Ctx:
    """Everything a tool needs to know about the current run."""

    session: str
    mode: str
    goal: str
    task: str = ""
    iteration: int = 0
    scope: policy.Scope | None = None
    authorized: bool = False
    write_scope: tuple[str, ...] = ("scratch",)
    events: list[Event] = field(default_factory=list)
    phase: str = ""
    step_kind: str = ""
    # when a sweep comes back "this network is isolating you", try a fresh MAC
    # on the dedicated radio before reporting the failure (capped, logged)
    mac_rotate: bool = True
    last_command: str = ""
    last_output: str = ""
    # facts proven by tool output, parsed deterministically (see percept.py)
    facts: set[str] = field(default_factory=set)
    # the same facts scoped to the host that produced them, so a mixed LAN
    # cannot classify one device from another device's evidence
    facts_by_host: dict[str, set[str]] = field(default_factory=dict)
    recent_outputs: list[str] = field(default_factory=list)   # evidence pool
    # expensive scans already run this session, keyed by tool+target, so a
    # repeated call is answered from memory instead of re-scanning for minutes
    scan_cache: dict[str, str] = field(default_factory=dict)
    # state the modes and workflow add at runtime; declared here so a typo is
    # not silently a new attribute and a resumed run cannot AttributeError
    templates_tried: set[str] = field(default_factory=set)
    exec_history: dict[str, int] = field(default_factory=dict)
    researched: set[str] = field(default_factory=set)
    research_credentials: list[tuple[str, str]] = field(default_factory=list)
    web_research_used: int = 0
    engaged_hosts: set[str] = field(default_factory=set)
    last_plan_key: str = ""
    last_exec_key: str = ""
    last_plan_facts: int = 0
    status: str = ""
    # optional callable(tool, detail) used by the TUI for live activity
    on_event: object = None

    def log(self, tool: str, detail: str, ok: bool = True) -> None:
        self.events.append(Event(tool=tool, detail=detail[:600], ok=ok, iteration=self.iteration))
        if self.on_event is not None:
            try:
                self.on_event(tool, detail)
            except Exception:
                pass

    def facts_for(self, host: str) -> set[str]:
        """Everything proven about one host, plus session-wide network facts."""
        host = str(host or "").strip()
        scoped = set(self.facts_by_host.get(host, set())) if host else set()
        shared = {fact for fact in self.facts
                  if fact.startswith(("net:", "engagement:", "scope:", "device:macos"))}
        return scoped | shared

    def failed_recent(self, limit: int = 5) -> list[Event]:
        return [event for event in self.events if not event.ok][-limit:]

    @property
    def commands(self) -> list[str]:
        return [e.detail for e in self.events if e.tool in {"run_command", "net_scan", "http_probe"}]

    @property
    def asset_touches(self) -> list[str]:
        return [e.detail for e in self.events if e.tool == "asset_upsert"]

    def can_write(self, rel: str) -> bool:
        cleaned = rel.strip().lstrip("/")
        return any(cleaned == prefix or cleaned.startswith(prefix.rstrip("/") + "/") for prefix in self.write_scope)
