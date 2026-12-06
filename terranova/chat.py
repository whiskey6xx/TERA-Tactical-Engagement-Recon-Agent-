"""Conversation mode: talk to TERA without starting an engagement.

The modes all do something to a target. Sometimes the operator just wants to
talk - ask what she is, what she is working on, or think out loud before picking
a direction. That should not create a session, touch a target, or spend an
iteration.

Two layers:

- `persona.chatter` answers the common cases instantly, with no model call. That
  is what the console uses first, so "hey" costs nothing.
- `reply()` is the slower, real conversation: one model turn, no tools, no plan,
  no vault writes. Used by `/chat <text>` when the operator wants an actual
  answer rather than a canned line.

Deliberately kept small: a chat turn is a single request whose prompt is a short
persona brief plus the current scope, and whose output is not recorded as a
session. Nothing here can run a tool.
"""

from __future__ import annotations

import litellm

from . import config, engagement, llm, persona

MAX_TOKENS = 500

SYSTEM = (
    f"You are {persona.NAME}, {persona.FULL_NAME}: a tactical engagement and "
    "reconnaissance agent running locally on a Steam Deck. You are terse, dry "
    "and competent. You call the user Operator. You do not pretend to be human. "
    "You are not a general assistant: you help plan and run authorised security "
    "testing, and you say so plainly when asked to do anything else. "
    "Answer in at most three short sentences. No lists, no headings."
)


def context_line() -> str:
    """The one factual line a chat turn is allowed to know."""
    try:
        scope = engagement.describe()
    except Exception:  # noqa: BLE001
        scope = "unknown"
    return f"Current engagement scope: {scope}."


def reply(text: str, model_key: str | None = None, timeout: float = 120.0) -> str:
    """One conversational turn. No tools, no session, no writes."""
    text = " ".join(str(text or "").split())
    if not text:
        return "Say something, Operator."
    spec = llm.resolve(model_key)
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": f"{context_line()}\n\nOperator: {text}"},
    ]
    def ask(budget: int) -> str:
        response = litellm.completion(
            model=spec.model_id,
            api_base=config.OLLAMA_BASE,
            api_key="ollama",
            messages=messages,
            temperature=0.7,
            max_tokens=budget,
            timeout=timeout,
            # A thinking model will spend the whole budget reasoning and return
            # empty content; ask it not to think for a chat turn.
            extra_body={"think": False},
        )
        try:
            return " ".join((response.choices[0].message.content or "").split())
        except (AttributeError, IndexError, KeyError):
            return str(response)

    try:
        answer = ask(MAX_TOKENS)
        if not answer:
            answer = ask(MAX_TOKENS * 2)
    except Exception as exc:  # noqa: BLE001
        return f"(chat unavailable: {type(exc).__name__}: {str(exc)[:120]})"
    return answer[:600] or "(no reply - the model returned nothing)"


__all__ = ["MAX_TOKENS", "SYSTEM", "context_line", "reply"]
