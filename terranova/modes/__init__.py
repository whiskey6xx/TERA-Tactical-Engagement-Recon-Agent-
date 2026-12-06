"""Mode package."""

from __future__ import annotations

from .attack import AttackMode
from .base import ModeSpec
from .dream import DreamMode
from .thinking import ThinkingMode
from .utility import UtilityMode

MODES: dict[str, type[ModeSpec]] = {
    "utility": UtilityMode,
    "attack": AttackMode,
    "thinking": ThinkingMode,
    "dream": DreamMode,
}


def get(name: str) -> ModeSpec:
    key = (name or "").strip().lower()
    if key not in MODES:
        raise KeyError(f"unknown mode '{name}'. choose from: {', '.join(MODES)}")
    return MODES[key]()


__all__ = ["MODES", "ModeSpec", "AttackMode", "DreamMode", "ThinkingMode", "UtilityMode", "get"]
