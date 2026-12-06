"""Engagement scope handling, shared by the CLI and the TUI."""

from __future__ import annotations

from . import index, policy, tree, vault


def _normalised(scope: str) -> str:
    """`ip addr` prints the host address; a scope should be the network.

    `/scope 172.20.10.2/28` used to be stored verbatim, which reads as if only
    one address were in scope - and shows up that way in every prompt and
    status line. The network form is what the guard actually enforces.
    """
    import ipaddress

    text = (scope or "").strip()
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def write(scope: str, authorizing: str = "operator-declared") -> str:
    """Create or overwrite the engagement note for a scope."""
    scope = _normalised(scope)
    name = f"eng-{vault.slug(scope, 40)}"
    rel = f"sessions/_system/engagement/{name}.md"
    meta = {
        "type": "engagement",
        "title": f"Engagement {scope}",
        "created": vault.now_iso(),
        "networks": [scope],
        "excluded": [],
        "authorization": authorizing,
        "profile": "quiet",
        "breadth": False,
        "tags": ["engagement"],
    }
    body = (
        f"# Engagement {scope}\n\n"
        f"## Summary\n\n- scope: {scope}\n- authorization: {authorizing}\n\n"
        f"## Scope\n\nOnly addresses inside {scope} may be touched. "
        "Everything else is blocked in code.\n"
    )
    note = vault.write(rel, meta, body)
    index.upsert(note)
    _supersede_others(rel)
    return rel


def _supersede_others(keep: str) -> None:
    """Mark every other engagement note as retired.

    Scope is current state, not history: leaving old declarations around is how
    a run ends up targeting a network the operator is no longer on. The notes
    stay for the record, flagged `superseded: true`, and selection skips them.
    """
    from . import tree

    for note in tree.vault.iter_notes("sessions/_system/engagement",
                                      kinds=("engagement",)):
        if note.rel == keep or note.meta.get("superseded"):
            continue
        note.meta["superseded"] = True
        note.meta["updated"] = vault.now_iso()
        try:
            tree.vault.write(note.rel, note.meta, note.body)
        except OSError:
            continue


def _update(rel: str, **changes) -> None:
    """Patch front-matter fields on the current engagement note."""
    note = vault.read(rel)
    if note is None:
        return
    note.meta.update(changes)
    note.meta["updated"] = vault.now_iso()
    vault.write(rel, note.meta, note.body)   # write() syncs the index


def set_focus(*targets: str) -> str:
    """Narrow the engagement to the hosts the operator actually asked about."""
    note = tree.engagement_note()
    if note is None:
        return "no engagement; set a scope first with /scope"
    focused = [t.strip() for t in targets if t.strip()]
    _update(note.rel, focus=focused)
    if not focused:
        return "focus cleared - the whole scope is back in play"
    return f"focus locked to {', '.join(focused)} (breadth stays off)"


def set_excluded(*targets: str) -> str:
    """Hosts that must never be touched, e.g. the operator's own machine."""
    import ipaddress

    note = tree.engagement_note()
    if note is None:
        return "no engagement; set a scope first with /scope"
    excluded = []
    for target in targets:
        text = str(target or "").strip()
        if not text:
            continue
        try:
            excluded.append(str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            return f"not an address: {text}"
    _update(note.rel, excluded=excluded)
    return ("excluded: " + ", ".join(excluded)) if excluded else "no exclusions"


def set_profile(profile: str) -> str:
    """quiet | balanced | aggressive - how loudly TERA touches targets."""
    profile = profile.strip().lower()
    if profile not in ("quiet", "balanced", "aggressive"):
        return "profile must be quiet, balanced or aggressive"
    note = tree.engagement_note()
    if note is None:
        return "no engagement; set a scope first with /scope"
    _update(note.rel, profile=profile)
    return f"noise profile: {profile}"


def set_breadth(enabled: bool) -> str:
    """Allow recon to look wider than the focus."""
    note = tree.engagement_note()
    if note is None:
        return "no engagement; set a scope first with /scope"
    _update(note.rel, breadth=enabled)
    return f"breadth {'on - recon may scan the full scope' if enabled else 'off - focus only'}"


def current() -> policy.Scope | None:
    note = tree.engagement_note()
    return policy.Scope.from_note(note) if note else None


def describe() -> str:
    scope = current()
    if scope is None or not scope.networks:
        return "no scope"
    return ", ".join(str(net) for net in scope.networks)
