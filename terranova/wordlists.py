"""Wordlist resolution — names in, container paths out.

Deliberately does not vendor wordlists. SecLists (1.9 GB) already lives inside
the tera-kali container at /usr/share/seclists, so we resolve logical names to
those paths and refuse anything outside the registry: a model must never be
able to point `-w` at an arbitrary file.

The size cap is the point of `BUDGET`. A 14-million-entry list turns a
credential test into a lockout and a multi-hour run; the agent gets a budget,
not an unbounded wordlist.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import sandbox


@dataclass(frozen=True)
class Wordlist:
    name: str
    path: str
    kind: str          # paths | passwords | usernames
    entries: int       # approximate, used to cap attempts
    note: str


WORDLISTS: dict[str, Wordlist] = {
    # --- web content ---
    "common": Wordlist(
        "common", "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "paths", 4700, "the usual suspects: admin, login, backup, .git",
    ),
    "admin": Wordlist(
        "admin", "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt",
        "paths", 20000, "small directory raft - good for panels",
    ),
    "api": Wordlist(
        "api", "/usr/share/seclists/Discovery/Web-Content/api/objects.txt",
        "paths", 3000, "api object names",
    ),
    # --- credentials ---
    "passwords": Wordlist(
        "passwords", "/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt",
        "passwords", 10000, "10k most common - catches default and weak passwords",
    ),
    "passwords-small": Wordlist(
        "passwords-small", "/usr/share/seclists/Passwords/Common-Credentials/500-worst-passwords.txt",
        "passwords", 500, "500 worst - lockout-safe first pass",
    ),
    "usernames": Wordlist(
        "usernames", "/usr/share/seclists/Usernames/top-usernames-shortlist.txt",
        "usernames", 30, "common appliance and service accounts",
    ),
}

DEFAULT_PATHS = "common"
DEFAULT_PASSWORDS = "passwords-small"

# never exceed this many credential attempts against one account
MAX_ATTEMPTS = 100


def resolve(name: str | None, default: str | None = None) -> str | None:
    """Map a logical name to a container path, or None if unknown."""
    key = (name or default or "").strip().lower()
    entry = WORDLISTS.get(key)
    return entry.path if entry else None


def entry(name: str | None, default: str | None = None) -> Wordlist | None:
    key = (name or default or "").strip().lower()
    return WORDLISTS.get(key)


def exists(name: str | None, default: str | None = None) -> bool:
    """Check the list really is present inside the container."""
    path = resolve(name, default)
    if path is None:
        return False
    try:
        proc = sandbox.run(["test", "-f", path], timeout=30)
    except Exception:  # noqa: BLE001
        return False
    return proc.returncode == 0


def available() -> list[str]:
    return sorted(WORDLISTS)


def describe() -> str:
    names = ", ".join(available())
    return f"wordlists: {names} (default paths={DEFAULT_PATHS}, passwords={DEFAULT_PASSWORDS})"


def attempt_cap(name: str | None, default: str | None = None, requested: int | None = None) -> int:
    """How many attempts are allowed: the smaller of the request and the cap."""
    chosen = entry(name, default)
    budget = requested or MAX_ATTEMPTS
    if chosen is not None:
        budget = min(budget, chosen.entries, MAX_ATTEMPTS)
    return max(1, budget)
