"""TERA — the voice and the look.

TERA-NOVA is a tactical engagement and reconnaissance agent. In the interface
she is TERA: an anime-styled operator with a terminal for a brain. Terse,
confident, dry. She calls you Operator, she owns her mistakes, and she does not
pretend to be human.

The persona is presentation only. It never relaxes a boundary — when a request
falls outside the engagement, TERA says so in character, and `policy.py` refuses
in code. The aesthetic is the part that adapts; the guardrails are not.

Kept in one module so the whole character can be retuned without touching the
TUI or the agent runtime.
"""

from __future__ import annotations

import random
import re

NAME = "TERA"
FULL_NAME = "TERA-NOVA"
DESIGNATION = "Tactical Engagement & Reconnaissance Agent"
TAGLINE = "point me at the network, Operator"

# ANSI Shadow
BANNER = [
    "████████╗███████╗██████╗  ██████╗",
    "╚══██╔══╝██╔════╝██╔══██╗██╔══██╗",
    "   ██║   █████╗  ██████╔╝███████║",
    "   ██║   ██╔══╝  ██╔══██╗██╔══██║",
    "   ██║   ███████╗██║  ██║██║  ██║",
    "   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝",
]

# per-line gradient, cyan -> magenta
BANNER_COLOURS = ["#00e5ff", "#33d6ff", "#66c2ff", "#a98bff", "#d95ce8", "#ff2d95"]

PROMPT_GLYPH = "◢"
USER_GLYPH = "▸"
TERA_GLYPH = "◢"

CIDR = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")

GREETING = [
    "Terminal's warm, Operator. What are we hitting?",
    "You're back. Scope's loaded and I'm bored.",
    "◢ online. Give me a target and I'll give you a map.",
]

WHO = [
    f"I'm {NAME} — {DESIGNATION.lower()}.",
    "I map networks, find the cracks, and tell you how a real intrusion would go.",
    "You drive. I do the boring parts fast and the sharp parts carefully.",
]

HELP = [
    "Talk to me in plain language and I'll pick the mode:",
    "  · \"scan 192.168.1.0/24 and find me a way in\"   → attack",
    "  · \"what's listening on 192.168.1.1\"            → utility",
    "  · \"review what we learned\"                     → thinking",
    "  · \"consolidate the vault\"                      → dream",
    "Slash commands: /scope /auth /mode /task /path /report /doctor /quit",
]

THANKS = ["Don't thank me, thank the graph.", "Noted. Next target?"]

HUMAN = [
    "Not human. Fast, though — and I don't get bored at 3am.",
    "I'm a very stubborn script with opinions. Ask me about the network.",
]

# If a message is pure chatter, answer instantly instead of burning a minute
# of GPU on it. Anything that looks like work gets dispatched to a mode.
CHATTER = [
    (r"^(hi|hey|hello|yo|sup|good (morning|evening|afternoon))\b", GREETING),
    (r"\b(who are you|what are you|your name|what should i call you)\b", WHO),
    (r"\b(are you (a )?human|are you real|are you an ai)\b", HUMAN),
    (r"^(thanks|thank you|ty|nice|cool|great|good job|well done)\b", THANKS),
    (r"^(help|\?|what can you do|commands)\b", HELP),
    (r"\b(how are you|how's it going|how you doing)\b", (
        "Running hot and idle, Operator.",
        "Warm, waiting. Point me at something.",
        "Ready. The fans say otherwise.",
    )),
    (r"\b(good night|bye|goodbye|see you|cya|later)\b", (
        "Standing down. The vault keeps everything.",
        "I'll keep the notes warm.",
        "Log it and go. I'll be here.",
    )),
]

WORK_HINTS = (
    "scan", "enum", "attack", "exploit", "root", "lateral", "pivot", "privesc",
    "creds", "credential", "nmap", "smb", "ssh", "http", "port", "host",
    "network", "vault", "note", "review", "dream", "consolidate", "report",
    "check", "find", "map", "probe", "test", "look", "tell me what",
)


def chatter(text: str) -> str | None:
    """An instant in-character reply for small talk, or None to dispatch."""
    lowered = " ".join(text.lower().split())
    if len(lowered) > 90:
        return None
    for pattern, options in CHATTER:
        if re.search(pattern, lowered):
            return random.choice(options)
    if CIDR.search(lowered):
        return None
    if any(lowered.startswith(hint) for hint in WORK_HINTS):
        return None
    if any(f" {hint} " in f" {lowered} " for hint in WORK_HINTS):
        return None
    return None


def looks_like_task(text: str) -> bool:
    """Does this read as something to do, rather than something to say?

    The console asks rather than guessing: a request with no verb, no target and
    no work word ("make me a sandwich") would otherwise start a utility run that
    has nothing to act on.
    """
    lowered = " ".join((text or "").lower().split())
    if not lowered:
        return False
    if CIDR.search(lowered):
        return True
    if any(hint in lowered for hint in WORK_HINTS):
        return True
    verbs = ("run", "check", "scan", "find", "look", "test", "probe", "map",
             "bring up", "start", "stop", "restart", "install", "open", "get",
             "show", "list", "tell me", "explain the", "compare", "write",
             "build", "fix", "update", "enumerate", "attack", "exploit")
    return any(word in lowered.split() or lowered.startswith(word + " ")
               for word in verbs)


def classify(text: str, current: str = "utility") -> str:
    """Pick a mode from what the Operator said. Deterministic, costs no tokens."""
    lowered = text.lower()
    if any(word in lowered for word in ("dream", "consolidat", "tidy the vault", "clean up memory")):
        return "dream"
    if any(word in lowered for word in ("review", "teach yourself", "technique note", "knowledge", "learn from")):
        return "thinking"
    if any(
        word in lowered
        for word in (
            "attack", "exploit", "pwn", "root", "domain admin", "lateral", "pivot",
            "privesc", "privilege escalat", "credential", "enumerate", "enum",
            "scan", "recon", "smb", "foothold", "breach",
        )
    ):
        return "attack"
    if CIDR.search(lowered):
        return "attack"
    # No explicit /mode and nothing that reads as an attack or an offline pass:
    # do not stay stuck in the last mode. An attack run left selected is how
    # "hello" used to launch one.
    return "utility"


def activity(tool: str, detail: str) -> str:
    """Themed one-liner shown live while a tool runs."""
    icons = {
        "net_scan": "sweeping",
        "http_probe": "knocking",
        "run_command": "running",
        "vault_search": "recalling",
        "vault_read": "reading",
        "vault_write": "writing",
        "asset_upsert": "charting",
        "explore_record": "logging",
        "validate_access": "testing creds",
    }
    verb = icons.get(tool, tool.replace("_", " "))
    return f"{verb} → {detail[:70]}"


def scope_refusal(target: str) -> str:
    return (
        f"{target} is outside your engagement. That's your call to widen, "
        "not mine — I log everything I touch."
    )


def summarise(result) -> str:
    """Close a run in character."""
    if result.done:
        return random.choice(
            [
                f"Done. {result.iterations} iteration(s), logged and anchored.",
                f"Clean run. {result.iterations} passes. It's in the graph.",
                "That's a wrap. Evidence is in the vault.",
            ]
        )
    if result.status == "refused":
        return "The model balked at that. Swap it with /model and I'll try again."
    if result.status == "timeout":
        return "Out of clock. Say the word and I'll pick it back up."
    if result.status == "blocked":
        return f"Blocked before I started: {result.error}"
    if result.status == "quiescent":
        return (
            "Plan exhausted — every step is done or blocked. Blocked work is "
            "reopened on the next run, or widen the scope."
        )
    if result.status == "turn-limit":
        # in attack mode the stop is the iteration budget, not a stuck plan
        return ("Out of iterations before I could close it out. Push me further "
                "with /iterations, or hand me the next target.")
    return "Stopped without closing it out. Give me another run."
