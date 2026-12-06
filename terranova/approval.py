"""Approval gate for high-blast-radius actions.

`blast_radius` in runbook front-matter is a promise until something enforces it.
This is that something.

The model cannot approve itself. A high-blast tool call is refused, and the
refusal carries a one-shot token the operator must type back:

    model:  cred_test(target=192.168.1.1, service="ssh")
    tool :  BLOCKED: cred_test is blast_radius=high. Operator must run:
            /confirm 4f19ac
    operator: /confirm 4f19ac
    model:  (retries, and this time it runs)

Properties that matter:

- **single use**   a token is spent when the action runs
- **bound**        a token only authorises the same tool against the same target
- **expiring**     five minutes, so a stale token cannot be replayed later
- **logged**       every grant is written to the journal as an approval record

`--allow-high-blast` pre-authorises everything for a session. That is a
deliberate, visible choice by the operator, not something the agent can reach.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass, field

# how long an operator has to act on a token
TTL_SECONDS = 300

# blast radius per tool call. Anything not listed is "none".
BLAST = {
    "cred_test": "high",      # lockout risk, touches authentication
    "sqlmap_scan": "high",    # injection can corrupt data
    "ad_enum": "high",        # certificate issuance persists access
    "hash_crack": "none",     # offline
    "snmp_probe": "none",     # read-only queries
    "vuln_scan": "low",
    "content_discovery": "low",
    "web_scan": "low",
    "smb_enum": "low",
    "exploit_search": "none",
    "net_scan": "low",
    "http_probe": "low",
    "web_surface": "low",
    "run_command": "low",
    "run_script": "high",     # arbitrary automation: operator decides
}

# only these need operator confirmation
GATED = frozenset(name for name, level in BLAST.items() if level == "high")

# Four characters, no 0/O/1/I/L: this is typed by hand, often under time
# pressure, and a six-character hex string was the reason approvals expired.
TOKEN_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"


def _new_token(taken) -> str:
    while True:
        token = "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(4))
        if token not in taken:
            return token


@dataclass
class Pending:
    token: str
    tool: str
    detail: str
    created: float
    used: bool = False
    confirmed: bool = False


@dataclass
class Gate:
    """Session-scoped approval state."""

    auto: bool = False
    pending: dict[str, Pending] = field(default_factory=dict)
    granted: list[dict] = field(default_factory=list)
    clock: callable = time.time

    # -- helpers ---------------------------------------------------------
    def _expired(self, item: Pending) -> bool:
        return self.clock() - item.created > TTL_SECONDS

    def _match(self, item: Pending, tool: str, detail: str) -> bool:
        return item.tool == tool and item.detail == detail

    # -- api -------------------------------------------------------------
    def requires(self, tool: str, detail: str = "", blast: str | None = None) -> bool:
        """True when this call needs an operator decision."""
        if self.auto:
            return False
        level = blast if blast is not None else BLAST.get(tool, "none")
        return level == "high"

    def request(self, tool: str, detail: str = "", blast: str | None = None) -> tuple[bool, str]:
        """Ask to run. Returns (allowed, message)."""
        if not self.requires(tool, detail, blast):
            return True, ""

        # a token already granted for exactly this call?
        for token, item in list(self.pending.items()):
            if self._match(item, tool, detail) and not item.used and not self._expired(item):
                item.used = True
                if not item.confirmed:      # the operator's grant is already recorded
                    self.granted.append(
                        {"tool": tool, "detail": detail, "at": self.clock(),
                         "token": token}
                    )
                return True, ""

        token = _new_token(self.pending)
        self.pending[token] = Pending(token=token, tool=tool, detail=detail, created=self.clock())

        # Ask the operator, and wait for the answer instead of failing the call.
        # The previous build auto-approved in attack mode, so this never ran.
        if _NOTIFY is not None:
            try:
                _NOTIFY(tool, detail, token, _WAIT_SECONDS)
            except Exception:  # noqa: BLE001
                pass
        if _WAIT_SECONDS > 0:
            event = threading.Event()
            with _LOCK:
                _EVENTS[token] = event
            approved = event.wait(_WAIT_SECONDS)
            with _LOCK:
                _EVENTS.pop(token, None)
            if approved:
                self.pending.pop(token, None)
                self.granted.append(
                    {"tool": tool, "detail": detail, "at": self.clock(), "token": token}
                )
                return True, ""
            self.pending.pop(token, None)
            return False, (
                f"BLOCKED: {tool}" + (f" on {detail}" if detail else "")
                + f" is blast_radius=high and no operator approval arrived within "
                f"{int(_WAIT_SECONDS)}s. Nothing ran. If the operator does not want "
                "to be asked, they can run /auto on."
            )

        return False, (
            f"BLOCKED: {tool}"
            + (f" on {detail}" if detail else "")
            + f" is blast_radius=high and needs operator approval.\n"
            f"Ask the operator to run: /confirm {token}\n"
            "Then call the same tool with the same target again. Do not attempt "
            "a different high-blast action while waiting."
        )

    def confirm(self, token: str | None = None) -> str:
        """Operator approves a pending action.

        No token approves the newest request - the operator is looking at one
        banner, not a table of tokens. `all` approves everything waiting.
        """
        token = (token or "").strip().upper()
        live = [item for item in self.pending.values()
                if not item.used and not item.confirmed and not self._expired(item)]
        if token in ("", "ALL", "*"):
            if not live:
                return "nothing is waiting for approval"
            if token:
                done = [self._grant(item) for item in live]
                return "approved " + ", ".join(done)
            newest = max(live, key=lambda item: item.created)
            return self._grant(newest)
        item = self.pending.get(token)
        if item is None:
            return f"no such pending action: {token} (use /confirm with no token for the newest)"
        if item.used:
            return f"token {token} was already used"
        if self._expired(item):
            del self.pending[token]
            return f"token {token} expired"
        return self._grant(item)

    def _grant(self, item: Pending) -> str:
        """Approve one item and release the call waiting on it, if any."""
        if item.confirmed or any(grant.get("token") == item.token
                                 for grant in self.granted):
            return ("already approved " + item.tool
                    + (f" on {item.detail}" if item.detail else ""))
        item.confirmed = True
        self.granted.append({"tool": item.tool, "detail": item.detail,
                             "at": self.clock(), "token": item.token})
        with _LOCK:
            event = _EVENTS.get(item.token)
        if event is not None:
            event.set()
        # no call waiting: leave the token armed; the next matching call spends
        # it (`request` marks it used), which is what "one-shot" means
        return ("approved " + item.tool
                + (f" on {item.detail}" if item.detail else ""))

    def pending_summary(self) -> str:
        live = [item for item in self.pending.values()
                if not item.used and not item.confirmed and not self._expired(item)]
        if not live:
            return "no approvals pending"
        return "; ".join(f"{item.token}: {item.tool} {item.detail}".strip() for item in live)

    def audit(self) -> list[dict]:
        return list(self.granted)


_ACTIVE = Gate()

# How long a blocking call may wait for the operator. 0 means "do not wait" -
# the CLI is non-interactive, so it refuses immediately and hands back a token.
_WAIT_SECONDS = 0.0
_NOTIFY = None
_EVENTS: dict[str, "threading.Event"] = {}
_LOCK = threading.Lock()


def set_wait_seconds(seconds: float) -> None:
    global _WAIT_SECONDS
    _WAIT_SECONDS = max(0.0, float(seconds))


def set_notifier(fn) -> None:
    """Registered by the interface: called with (tool, detail, token, timeout)."""
    global _NOTIFY
    _NOTIFY = fn


def clear_waiters() -> None:
    with _LOCK:
        for event in _EVENTS.values():
            event.set()
        _EVENTS.clear()


def active() -> Gate:
    return _ACTIVE


def set_auto(enabled: bool) -> None:
    """Turn the gate off ("stop asking") or back on.

    Turning it off approves whatever is waiting right now: the operator pressed
    the switch because the prompt was in their way.
    """
    _ACTIVE.auto = bool(enabled)
    if _ACTIVE.auto:
        clear_waiters()


def is_auto() -> bool:
    return bool(_ACTIVE.auto)


def reset() -> None:
    global _ACTIVE
    _ACTIVE = Gate()


def set_wait_seconds(seconds: float) -> None:
    global _WAIT_SECONDS
    _WAIT_SECONDS = max(0.0, float(seconds))


def set_notifier(fn) -> None:
    """Registered by the interface: called with (tool, detail, token, timeout)."""
    global _NOTIFY
    _NOTIFY = fn


def clear_waiters() -> None:
    with _LOCK:
        for event in _EVENTS.values():
            event.set()
        _EVENTS.clear()


def require(tool: str, detail: str = "", blast: str | None = None) -> str | None:
    """None means proceed; a string means refuse with that message."""
    allowed, message = active().request(tool, detail, blast)
    return None if allowed else message


def confirm(token: str | None = None) -> str:
    """Operator approves a pending action (module-level convenience)."""
    return active().confirm(token)


def pending_summary() -> str:
    return active().pending_summary()


def fingerprint(tool: str, detail: str) -> str:
    return hashlib.sha256(f"{tool}|{detail}".encode()).hexdigest()[:8]
