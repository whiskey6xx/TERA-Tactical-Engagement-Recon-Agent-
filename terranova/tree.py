"""The asset tree and the exploration tree.

ARTEX runs a task graph across many workers with big-model tokens to spare.
We keep the *shape* of that and throw away the scale: two trees, one agent.

  asset tree        what is true about the world
                    engagement -> host -> service -> finding / credential

  exploration tree  what we did about it
                    session -> attempt(node) -> verdict

The exploration tree is the memory that replaces context. Because an
attempt is written down with a verdict, the agent can be shown "you already
tried X here, it failed" instead of re-running it, which is what a small
model does by default when it has no memory.

Both trees live in the vault as markdown, so they are browsable in Obsidian
and linked with wikilinks: an exploration node points at the assets it
touched, so the graph is traversable in both directions.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime

from . import config, sessionctx, vault

ASSET_KINDS = {
    "engagement": "engagement",
    "host": "hosts",
    "service": "services",
    "finding": "findings",
    "credential": "credentials",
}


def _asset_root() -> str:
    from . import sessionctx

    return f"{sessionctx.session_root()}/assets"


def _asset_dir(kind: str) -> str:
    if kind == "engagement":
        # the scope is chosen before a session exists and read during it
        return "sessions/_system/engagement"
    return f"{_asset_root()}/{ASSET_KINDS[kind]}"

VERDICTS = ("progress", "dead_end", "vuln", "info", "error")


# ---------------------------------------------------------------------------
# Asset-graph revision
#
# The bounce/debounce loop needs one cheap, monotonic answer: "did anything in
# the asset graph change since the last pass?". Counting writes is enough - the
# graph only grows during a run, and a revision that never moves is exactly the
# debounced state that ends the engagement.
# ---------------------------------------------------------------------------

def _state_path():
    return config.VAULT_DIR / "sessions" / "_system" / "asset_state.json"


def _load_state() -> dict:
    try:
        data = json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(state: dict) -> None:
    path = _state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def revision() -> int:
    """The asset graph's revision for the current session."""
    entry = _load_state().get(sessionctx.session_root()) or {}
    return int(entry.get("revision") or 0)


def _bump(what: str = "") -> int:
    state = _load_state()
    key = sessionctx.session_root()
    entry = state.setdefault(key, {"revision": 0, "updated": ""})
    entry["revision"] = int(entry.get("revision") or 0) + 1
    entry["updated"] = vault.now_iso()
    if what:
        entry["last"] = what
    _save_state(state)
    return entry["revision"]


def confirm_assets(assets) -> int:
    """Mark anchor assets as confirmed by proof, not merely observed.

    Raw tool output puts an asset in the graph with `confidence: observed`. A
    bounce is the moment a plan's success condition (or verified evidence) says
    a fact is true: those anchors are upgraded to `confidence: confirmed` so
    later passes can tell observation from proof, and the revision moves.
    """
    wanted = {str(asset).strip() for asset in (assets or ()) if str(asset).strip()}
    if not wanted:
        return 0
    changed = 0
    now = vault.now_iso()
    for note in (list(hosts()) + list(services()) + list(findings())
                 + list(credentials())):
        if note.path.stem not in wanted:
            continue
        if str(note.meta.get("confidence") or "") == "confirmed":
            continue
        meta = dict(note.meta)
        meta["confidence"] = "confirmed"
        meta["confirmed"] = now
        try:
            vault.write(note.rel, meta, note.body)
            changed += 1
        except (OSError, ValueError):
            continue
    if changed:
        _bump(f"confirmed {changed} asset(s)")
    return changed


def _short_hash(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:8]


def asset_id(kind: str, key: str) -> str:
    """Deterministic node id, so rediscovery merges instead of duplicating."""
    kind = kind.strip().lower()
    key = str(key).strip()
    if kind == "engagement":
        return f"eng-{vault.slug(key)}"
    if kind == "host":
        return f"host-{vault.slug(key.replace('_', '-'))}"
    if kind == "service":
        return f"svc-{vault.slug(key)}"
    if kind == "finding":
        return f"find-{_short_hash(key)}"
    if kind == "credential":
        return f"cred-{_short_hash(key)}"
    raise ValueError(f"unknown asset kind: {kind}")


def asset_path(kind: str, key: str) -> str:
    if kind not in ASSET_KINDS:
        raise ValueError(f"unknown asset kind: {kind}")
    return f"{_asset_dir(kind)}/{asset_id(kind, key)}.md"


def _set_summary(body: str, lines: list[str]) -> str:
    """Replace the `## Summary` block, leaving every other section intact.

    An asset node is a snapshot of current truth, not a diary: re-scanning a
    host must not pile up near-identical bullets until the node is useless.
    History lives in `## Log` and in the exploration tree.
    """
    block = "\n\n" + "\n".join(f"- {line}" for line in lines) + "\n"
    marker = "## Summary"
    index = body.find(marker)
    if index == -1:
        return f"{body.rstrip()}{block}"
    after = index + len(marker)
    following = body.find("\n## ", after)
    tail = body[following:] if following != -1 else ""
    return f"{body[:after]}{block}{tail}"


def _add_links(body: str, targets: list[str]) -> str:
    """Add wikilinks into a `## Links` section, creating it if missing."""
    new_targets = [t for t in targets if f"[[{t}]]" not in body]
    if not new_targets:
        return body
    bullet = "\n".join(f"- [[{target}]]" for target in new_targets)
    marker = "## Links"
    index = body.find(marker)
    if index == -1:
        block = f"\n\n## Links\n\n{bullet}\n"
        log_index = body.find("\n## Log")
        if log_index == -1:
            return f"{body.rstrip()}{block}"
        return f"{body[:log_index]}{block}{body[log_index:]}"
    after = index + len(marker)
    following = body.find("\n## ", after)
    tail = body[following:] if following != -1 else ""
    section = body[after:following] if following != -1 else body[after:]
    return f"{body[:after]}{section.rstrip()}\n{bullet}\n{tail}"


def upsert_asset(
    kind: str,
    key: str,
    summary: str,
    attrs: dict | None = None,
    links: list[str] | None = None,
) -> vault.Note:
    """Create or merge an asset node.

    Merging matters: `nmap` rediscovers the same host on every run, and a
    tree full of duplicate hosts is worse than no tree at all. Current state
    replaces `## Summary`; attributes merge; every touch appends to `## Log`.
    """
    kind = kind.strip().lower()
    if kind not in ASSET_KINDS:
        raise ValueError(f"kind must be one of {sorted(ASSET_KINDS)}")
    key = str(key).strip()
    if not key:
        raise ValueError("asset key is required")

    rel = asset_path(kind, key)
    node_id = asset_id(kind, key)
    existing = vault.read(rel)
    timestamp = vault.stamp()
    clean_summary = " ".join((summary or "").split())

    if existing is None:
        meta = {
            "type": kind,
            "id": node_id,
            "title": key,
            "created": vault.now_iso(),
            "status": "candidate",
            "tags": [kind],
        }
        if attrs:
            meta.update({k: v for k, v in attrs.items() if v is not None})
        bodies = [f"# {key}", "", "## Summary", ""]
        bodies.append(f"- {clean_summary or 'recorded'}")
        if links:
            bodies += ["", "## Links", ""] + [f"- [[{target}]]" for target in links]
        bodies += ["", "## Log", "", f"- {timestamp}: created"]
        note = vault.write(rel, meta, "\n".join(bodies))
        _bump(f"{kind} {key}")
        return note

    meta = dict(existing.meta)
    if attrs:
        for name, value in attrs.items():
            if value is not None:
                meta[name] = value
    body = existing.body
    if clean_summary:
        body = _set_summary(body, [clean_summary])
    body = _add_links(body, list(links or []))
    body = body.rstrip() + f"\n- {timestamp}: {clean_summary or 'refreshed'}\n"
    note = vault.write(rel, meta, body)
    _bump(f"{kind} {key}")
    return note


def get_asset(kind: str, key: str) -> vault.Note | None:
    return vault.read(asset_path(kind, key))


def hosts() -> list[vault.Note]:
    return list(vault.iter_notes(_asset_dir("host"), kinds=("host",)))


def services() -> list[vault.Note]:
    return list(vault.iter_notes(_asset_dir("service"), kinds=("service",)))


def findings() -> list[vault.Note]:
    return list(vault.iter_notes(_asset_dir("finding"), kinds=("finding",)))


def credentials() -> list[vault.Note]:
    return list(vault.iter_notes(_asset_dir("credential"), kinds=("credential",)))


def credential_for(principal: str) -> vault.Note | None:
    wanted = (principal or "").strip().lower()
    if not wanted:
        return None
    for note in credentials():
        recorded = str(note.meta.get("principal", note.meta.get("user", ""))).strip().lower()
        if recorded and recorded == wanted:
            return note
    return None


def engagement_note() -> vault.Note | None:
    """The operator's current engagement: the newest note that is not superseded.

    `iter_notes` yields paths alphabetically, so `notes[0]` used to be whichever
    scope sorted first - with a hotspot scope and an old LAN scope on disk, a run
    could scan the network the operator had already left.
    """
    notes = [note for note in vault.iter_notes(_asset_dir("engagement"),
                                               kinds=("engagement",))
             if not note.meta.get("superseded")]
    if not notes:
        return None

    def freshness(note):
        return str(note.meta.get("updated") or note.meta.get("created") or "")

    # a note whose networks do not parse (an old "/scope confirm") is not a
    # scope at all - it must never win over a real one
    import ipaddress

    def valid(note) -> bool:
        for value in note.meta.get("networks") or ():
            try:
                ipaddress.ip_network(str(value), strict=False)
                return True
            except ValueError:
                continue
        return False

    usable = [note for note in notes if valid(note)] or notes
    return max(usable, key=lambda note: (freshness(note),
                                         note.path.stat().st_mtime
                                         if note.path.exists() else 0))


# --------------------------------------------------------------------------
# the exploration record: one store (graph.py), with anchors
# --------------------------------------------------------------------------
def record_attempt(
    session: str,
    hypothesis: str,
    verdict: str,
    note: str = "",
    action: str = "",
    assets: list[str] | None = None,
    iteration: int = 0,
) -> object:
    """Append one attempt to the exploration graph as a typed `intent` node.

    There is exactly one exploration store (`graph.py`) with anchors; this is
    the compatibility entry point tools have always used, so `explore_record`
    and `engage` keep writing the same graph.
    """
    from . import graph

    verdict = (verdict or "").strip().lower()
    if verdict not in VERDICTS:
        verdict = "info"
    hypothesis = " ".join((hypothesis or "").split()) or "unspecified attempt"
    body = f"- verdict: **{verdict}**"
    if note:
        body += f"\n- {note}"
    body += f"\n- iteration: {iteration}"
    return graph.add_intent(
        task=session,
        title=hypothesis,
        body=body,
        assets=assets or [],
        verdict=verdict,
        action=action,
    )


def attempts(session: str) -> list:
    """Every intent node recorded for this session, oldest first."""
    from . import graph

    return graph.nodes(session, "intent")


def tried_summary(session: str, limit: int = 8) -> list[str]:
    """Compact 'already tried' lines for the brief."""
    out: list[str] = []
    for branch in attempts(session)[-limit:]:
        verdict = branch.meta.get("verdict", "info")
        out.append(f"[{verdict}] {branch.title}")
    return out
