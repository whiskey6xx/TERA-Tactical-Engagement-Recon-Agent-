"""Remember what a device told us, so the next encounter starts ahead.

A probe that returns a model, a serial or a firmware version is expensive and
the answer does not change. The Fios run is the example: it learned serial
`ABJ41400168` on its first pass, the objective was never reached, and the next
run began by gathering exactly the same facts again.

The memory is keyed by the device's identity (model, or vendor plus open
services), not by its IP: an address is a lease, and a different box at the same
address must not inherit what we learned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import config

DEVICE_DIR = "kb/device"

_WANTED = ("device:model", "device:serial", "device:vendor", "device:firmware",
           "device:macos", "upnp:exposed", "web:ui")


@dataclass
class Device:
    key: str
    facts: set[str] = field(default_factory=set)
    hosts: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def describe(self) -> str:
        facts = ", ".join(sorted(self.facts)[:6]) or "nothing"
        return f"{self.key}: {facts}"


def _key_for(facts: set[str]) -> str:
    """A stable identity derived from what the device said about itself."""
    for fact in sorted(facts):
        if fact.startswith("device:model="):
            return _slug(fact.split("=", 1)[1])
    for fact in sorted(facts):
        if fact.startswith("device:vendor="):
            return _slug(fact.split("=", 1)[1])
    return ""


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")
    return slug[:60] or "unknown"


def _path(key: str):
    from . import sessionctx

    return (config.VAULT_DIR / sessionctx.session_root() / "assets" / DEVICE_DIR
            / f"{key}.md")


def record(host: str, facts: set[str], note: str = "") -> str:
    """Save what this device told us. Returns the note path, or ''."""
    interesting = {fact for fact in facts if fact.startswith(_WANTED)}
    if not interesting:
        return ""
    key = _key_for(interesting)
    if not key:
        return ""

    from . import tree, vault

    path = _path(key)
    existing = known(key)
    merged = existing.facts | interesting
    hosts = sorted(set(existing.hosts) | {host})
    notes = existing.notes + ([note] if note and note not in existing.notes else [])

    body = [
        f"- identity: **{key}**",
        f"- seen on: {', '.join(f'[[host-{h}]]' for h in hosts)}",
        "",
        "## Facts it gave up",
        "",
        *[f"- `{fact}`" for fact in sorted(merged)],
        "",
    ]
    if notes:
        body += ["## What happened", "", *[f"- {line}" for line in notes[-8:]], ""]
    body += [
        "## Next time",
        "",
        "These facts are already established. Do not spend an iteration proving",
        "them again; start from the plan that fits them.",
        "",
    ]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        vault.write(
            str(path.relative_to(config.VAULT_DIR)),
            {
                "type": "device",
                "title": f"Device {key}",
                "tags": ["device", "memory"],
                "updated": vault.now_iso(),
            },
            "\n".join(body),
        )
    except (OSError, ValueError):
        return ""
    return str(path)


def known(key: str) -> Device:
    """What the vault remembers about this device identity."""
    path = _path(_slug(key))
    if not path.exists():
        return Device(key=_slug(key))
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return Device(key=_slug(key))
    facts = {match.group(1) for match in re.finditer(r"^- `([^`]+)`", text, re.M)}
    hosts = re.findall(r"\[\[host-([^\]]+)\]\]", text)
    notes = [match.group(1).strip()
             for match in re.finditer(r"^- (plan .+)$", text, re.M)]
    return Device(key=_slug(key), facts=facts, hosts=hosts, notes=notes)


def recall(facts: set[str]) -> Device:
    """The remembered device these facts point at, if any."""
    key = _key_for(facts)
    return known(key) if key else Device(key="")


def all_devices() -> list[Device]:
    folder = config.VAULT_DIR / DEVICE_DIR
    if not folder.exists():
        return []
    return [known(path.stem) for path in sorted(folder.glob("*.md"))]


__all__ = ["Device", "DEVICE_DIR", "all_devices", "known", "recall", "record"]
