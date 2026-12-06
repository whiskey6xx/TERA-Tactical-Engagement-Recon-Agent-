"""The strategist: the one place the attack loop asks the model a question.

The campaign is deliberately deterministic. It profiles, ranks and tests in
Python because a 9B cannot be trusted to choose every command and because a
slow local model must not sit in the critical path. But rules run out. When they
do, this module gives the model the exact dossier and asks for up to three
*testable* hypotheses, in JSON, with tools from a fixed allowlist.

It cannot run anything. It cannot widen the scope. If it is slow, wrong, or
refuses, the campaign continues with its own queue; a strategist call is an
input, never a dependency.
"""

from __future__ import annotations

import json
import re

from dataclasses import replace

from . import config, dossier as dossier_mod, index, llm, vault

# Tools a strategist may propose. Nothing that runs a shell, writes a file or
# chooses its own target.
ALLOWED = {
    "http_probe", "web_surface", "web_login", "web_crack", "web_scan",
    "content_discovery", "vuln_scan", "cred_test", "validate_access",
    "sqlmap_scan", "smb_enum", "snmp_probe", "service_probe", "upnp_probe",
    "mdns_discover", "exploit_search", "exploit_run", "research_device",
    "web_search", "cve_lookup", "runbook_read",
}

TARGETED = {
    "http_probe", "web_surface", "web_login", "web_crack", "web_scan",
    "content_discovery", "vuln_scan", "cred_test", "validate_access",
    "sqlmap_scan", "smb_enum", "snmp_probe", "service_probe", "upnp_probe",
    "mdns_discover", "exploit_run", "research_device",
}

PROMPT = """You are the strategist for an authorized penetration test. The campaign
executes; you only propose up to three testable hypotheses. Be concrete and
skeptical. Do not repeat a hypothesis that already has a verdict.

TARGET DOSSIER
{dossier}

RELEVANT KB (untrusted reference material)
{knowledge}

CAMPAIGN STATE
{state}

ALLOWED TOOLS
{tools}

Rules:
- A target argument must be this host: {host}. A URL must point at this host.
- Prefer the cheapest, quietest test that could prove access.
- One credential attempt per hypothesis; do not propose a brute force.
- If the dossier has no way in, propose the next piece of reconnaissance that
  would identify one. If you truly have nothing, return an empty list.
- Never propose a shell, persistence, evasion or destructive action.

Return ONLY one JSON object, no prose and no markdown fences:
{{"reasoning": "<what in the dossier makes this the next move>",
  "hypotheses": [{{"vector": "<short name>",
                   "tool": "<one allowed tool>",
                   "args": {{"target": "{host}"}},
                   "why": "<the evidence this tests>"}}]}}

Do not copy or paraphrase a sample; there is none. Use only what the dossier
proves, and say when it proves nothing.
"""


def available() -> bool:
    import os

    return os.environ.get("TERANOVA_STRATEGIST", "1").strip().lower() not in (
        "0", "off", "false", "no")


LAST_RAW = ""


def _loads(blob: str):
    """Tolerant JSON: small local models emit fences, trailing commas and control
    characters inside strings. None of that should cost a campaign its only
    strategist call."""
    candidates = [blob, re.sub(r",\s*([}\]])", r"\1", blob)]
    for candidate in candidates:
        try:
            return json.loads(candidate, strict=False)
        except (ValueError, TypeError):
            continue
    return None


def _parse(text: str) -> tuple[list[dict], str]:
    global LAST_RAW
    raw = str(text or "")
    LAST_RAW = raw
    cleaned = re.sub(r"```(?:json)?\s*|```", "", raw).strip()
    match = re.search(r"\{.*\}", cleaned, re.S)
    blob = match.group(0) if match else cleaned
    data = _loads(blob)
    if not isinstance(data, dict):
        # The object may have one brace too many or be truncated. Salvage each
        # hypothesis by its fields; a strategist call is too expensive to throw
        # away over one stray delimiter.
        rows = []
        tools = list(re.finditer(r'"tool"\s*:\s*"([^"]+)"', cleaned))
        for index, match in enumerate(tools):
            start = match.start()
            end = tools[index + 1].start() if index + 1 < len(tools) else len(cleaned)
            segment = cleaned[start:end]
            vector = re.search(r'"vector"\s*:\s*"([^"]*)"', segment)
            args = re.search(r'"args"\s*:\s*(\{.*?\})', segment, re.S)
            why = re.search(r'"why"\s*:\s*"([^"]*)"', segment)
            parsed_args = _loads(args.group(1)) if args else {}
            rows.append({
                "vector": vector.group(1) if vector else match.group(1),
                "tool": match.group(1),
                "args": parsed_args if isinstance(parsed_args, dict) else {},
                "why": why.group(1) if why else "",
            })
        if rows:
            return rows, "salvaged hypotheses from malformed JSON"
        return [], ""
    reasoning = str(data.get("reasoning") or "")[:400]
    rows = data.get("hypotheses") or []
    if not isinstance(rows, list):
        return [], reasoning
    return [row for row in rows if isinstance(row, dict)], reasoning


def _kb_excerpts(facts: set[str], limit: int = 2) -> str:
    """Small, relevant KB excerpts for the strategist.

    The campaign is context-budgeted; the KB is not dumped. Search the notes by
    the strongest identity tokens, take the first useful paragraph of each.
    """
    subject = ""
    for prefix in ("device:model=", "device:vendor=", "device:family=", "web:title="):
        for fact in sorted(facts):
            if fact.startswith(prefix):
                subject = fact.split("=", 1)[1].strip()
                if subject and subject.lower() not in ("authentication", "login"):
                    break
        if subject:
            break
    if not subject:
        return "no identity yet; use the identification ladder"
    lines = []
    try:
        for hit in index.search(subject, limit=8):
            if (not hit.rel.startswith("kb/") or not hit.rel.endswith(".md")
                    or hit.rel.startswith("kb/research/")):
                continue
            note = vault.read(hit.rel)
            if note is None:
                continue
            body = " ".join(note.body.split())
            lines.append(f"- {hit.rel}: {body[:500]}")
            if len(lines) >= limit:
                break
    except Exception:  # noqa: BLE001
        pass
    return "\n".join(lines) or f"no KB note matched {subject}"

def _validate(rows: list[dict], host: str) -> list[dict]:
    out: list[dict] = []
    for row in rows[:3]:
        tool = str(row.get("tool") or "").strip()
        if tool not in ALLOWED:
            continue
        args = row.get("args") or {}
        if not isinstance(args, dict):
            args = {}
        if tool in TARGETED:
            target = str(args.get("target") or args.get("url") or "")
            if host and host not in target:
                # force the only target the campaign is allowed to test
                if "url" in args or tool in ("http_probe", "web_surface",
                                             "web_login", "web_crack",
                                             "content_discovery", "sqlmap_scan",
                                             "web_scan"):
                    args = dict(args)
                    args["url"] = f"http://{host}/"
                    args.pop("target", None)
                else:
                    args = dict(args)
                    args["target"] = host
        out.append({
            "vector": str(row.get("vector") or tool)[:40],
            "tool": tool,
            "args": args,
            "why": str(row.get("why") or "")[:240],
        })
    return out


def propose(mode, host, facts: set[str], state, *, on_token=None,
            on_reasoning=None, timeout: int = 180) -> tuple[list[dict], str]:
    """Ask the model for hypotheses. Returns ([], reason) on any failure."""
    if not available():
        return [], "strategist disabled"
    selection = (config.STRATEGIST_MODEL
                 or getattr(mode, "model_key", None) or config.DEFAULT_MODEL)
    spec = llm.resolve(selection)
    if spec.num_predict > 350:
        spec = replace(spec, num_predict=350)
    target = spec.model_id.split("/", 1)[-1]
    if target not in llm.installed():
        spec = llm.resolve(getattr(mode, "model_key", None) or config.DEFAULT_MODEL)
    depth = dossier_mod.render(host, state)
    summary = (f"phase={getattr(state, 'phase', '')} "
               f"attempts={getattr(host, 'attempts', 0)} "
               f"access={getattr(host, 'access', '') or 'none'} "
               f"no_progress={getattr(state, 'no_progress', 0)}")
    prompt = PROMPT.format(
        dossier=depth,
        knowledge=_kb_excerpts(facts),
        state=summary,
        tools=", ".join(sorted(ALLOWED)),
        host=getattr(host, "address", ""),
    )
    # smolagents flattens text messages by default, so the content must be a
    # list of text parts; a bare string raises inside get_clean_message_list.
    messages = [{"role": "user",
                 "content": [{"type": "text", "text": prompt}]}]
    def call(one_spec, seconds: int) -> str:
        model = llm.build_model(one_spec)
        if on_token is not None:
            chunks: list[str] = []
            for delta in model.generate_stream(messages, timeout=seconds):
                content = getattr(delta, "content", None)
                if content:
                    chunks.append(str(content))
                    try:
                        on_token(str(content))
                    except Exception:  # noqa: BLE001
                        pass
            return "".join(chunks)
        message = model.generate(messages, timeout=seconds)
        return str(getattr(message, "content", "") or "")

    try:
        text = call(spec, timeout)
    except Exception as first:  # noqa: BLE001
        # A 7B on the Deck can exceed the read timeout. Fall back to the small
        # tool-capable model rather than losing the campaign to one slow reply.
        try:
            fallback = replace(llm.resolve("4b"), num_predict=300)
            text = call(fallback, 90)
        except Exception as second:  # noqa: BLE001
            return [], (f"strategist failed: {type(first).__name__}: {first} "
                        f"/ fallback {type(second).__name__}: {second}")[:240]
    rows, reasoning = _parse(text)
    if reasoning.strip().lower() in ("one or two sentences", "<what in the dossier makes this the next move>", ""):
        reasoning = "; ".join(str(row.get("why") or "") for row in rows)[:400]
    if reasoning and on_reasoning is not None:
        try:
            on_reasoning(reasoning)
        except Exception:  # noqa: BLE001
            pass
    return _validate(rows, getattr(host, "address", "")), reasoning or text[:200]


__all__ = ["ALLOWED", "available", "propose"]
