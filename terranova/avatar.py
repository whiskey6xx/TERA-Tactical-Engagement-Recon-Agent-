"""TERA's portrait: a CRT camera feed, or braille art when there is no graphics.

Two art paths, chosen by `imagery.available()`:

- **The feed** (Konsole 22.04+, kitty, wezterm, ghostty): the ten AI portraits
  in `art/emotes/` are filtered - posterised, dithered, scanlined, bloomed -
  and drawn as a sixel (or kitty) picture inside the framed box beside the
  wordmark. That is the real face, not a character approximation.
- **Braille art** (any terminal): `terranova/avatar_frames.py`, generated from
  the same ten portraits at exactly the banner's height. Every cell carries
  four-by-two dots, so the face still reads in a text-only terminal.

The placeholder block-art below is the last fallback: it is used only if
`avatar_frames.py` is missing (a fresh checkout of the docs, say).

Regenerating the braille fallback from the portrait sheet:

    ./venv/bin/python scripts/emotes_to_avatar.py --src art/emotes-sheet.jpg

Both paths are driven by the same moods, so the interface never knows which one
is in use:

    idle / working / thinking / done / blocked / alert / sleepy / happy
"""

from __future__ import annotations

# The window this art expects; the banner sizes itself from HEIGHT/WIDTH.
WIDTH = 18
HEIGHT = 6

# A designed avatar for an 18x6 window.
#
# Nothing is downsampled: every cell is chosen, which is the only way a face
# reads at this size. Rows are emitted as (role, text) fragments so the theme
# can colour hair, skin and eyes separately.
#
#   h = hair (bright)   f = face (dim)   e = eye (accent)
WIDTH = 18
HEIGHT = 6
_INNER = WIDTH - 4          # between the hair edges on feature rows


def _seg(parts: list[tuple[str, str]], width: int) -> list[tuple[str, str]]:
    """Pad a segment to an exact width, centred, so every row aligns."""
    text = "".join(piece for _role, piece in parts)
    pad = max(0, width - len(text))
    left = " " * (pad // 2)
    right = " " * (pad - pad // 2)
    return [("f", left)] + list(parts) + [("f", right)]


def _frame(eye_l: str, eye_r: str, mouth: str, blush: bool = False,
           spiky: bool = False, flat: bool = False) -> list:
    """One 18x6 portrait. Roles: h=hair, f=face, e=eyes.

    The face is negative space: the pink hair frames it and the terminal's black
    background is the skin. The outline is tapered - inset at the crown, widest
    across the cheekbones, drawn back in toward the chin - so the silhouette
    reads as a head instead of a rectangle. The two sides are deliberately
    uneven: that is what makes hair look natural at this size.
    """
    if spiky:
        crown = "▄▟▙▄▄▄▟▙▄▄▄▄▄▄"
        fringe = "▟█████████▀▀▀▀▀▀"
    elif flat:
        crown = "▄" * 12
        fringe = "▟██████████████▀"
    else:
        # side-swept: a heavy left fall that steps up to the right
        crown = "▄▟▙▄▄▄▟▙▄▄▄▄▄▄"
        fringe = "▟█████████▀▀▀▀▀▀"

    def face(*feature: tuple[str, str]) -> list:
        return [("h", "▐███")] + _seg(list(feature), 10) + [("h", "███▌")]

    eyes = [("e", eye_l), ("f", " " * 6), ("e", eye_r)]
    mouth_parts: list[tuple[str, str]] = [("f", mouth)]
    if blush:
        mouth_parts = [("e", "▪"), ("f", "  "), ("f", mouth), ("f", "  "), ("e", "▪")]

    # below the chin the hair draws inward and the strands end unevenly
    # 14 - 16 - 18 - 18 - 16 - 16: rounded at the crown, widest at the
    # cheekbones, held back in at the chin. The bottom strands end on different
    # glyphs so the hem is uneven instead of a straight cut.
    chin = _seg([("h", "▜███"), ("f", " " * 8), ("h", "███▛")], 18)
    fall = _seg([("h", "▀███"), ("f", " " * 8), ("h", "██▀▀")], 18)

    return [
        _seg([("h", crown)], 18),
        _seg([("h", fringe)], 18),
        face(*eyes),
        face(*mouth_parts),
        chin,
        fall,
    ]


FRAMES: dict[str, list] = {
    "neutral":   _frame("◉", "◉", "‿"),
    "happy":     _frame("⌒", "⌒", "ω", blush=True),
    "smug":      _frame("◔", "◕", "ᴗ"),
    "surprised": _frame("◯", "◯", "○"),
    "angry":     _frame("◣", "◢", "﹏", spiky=True),
    "sleepy":    _frame("─", "─", "‿", flat=True),
    "wink":      _frame("◉", "─", "ᴗ", blush=True),
    "blush":     _frame("◉", "◉", "ω", blush=True),
}

# what the interface asks for -> what is drawn
MOODS: dict[str, list[str]] = {
    # the face the agent wears while it waits, works, thinks, wins and fails
    "idle":     ["content", "content", "smug", "content", "sleepy", "content"],
    "working":  ["talking", "talking", "smug", "talking", "talking"],
    "thinking": ["smug", "talking", "smug", "talking"],
    "done":     ["cheer", "content", "cheer", "smug"],
    "blocked":  ["sad", "facepalm", "angry", "sad"],
    "alert":    ["surprised", "worried", "surprised", "angry"],
    "sleepy":   ["sleepy", "sleepy", "content", "sleepy"],
    "happy":    ["cheer", "content", "cheer"],
}

# kept so older callers that ask for an eye-style state still work
SEQUENCES = {name: (frames, 6) for name, frames in MOODS.items()}

ROLE_STYLE = {
    "h": "class:avatar.hair",
    "f": "class:avatar.face",
    "e": "class:avatar.eye",
}

# The generated emote frames name their palette instead of carrying hex values,
# so the same art works on any theme. Deep hair -> pink -> pale highlight.
PALETTE = {
    "shadow":  "#10050a",
    "deep":    "#6e1140",
    "dark":    "#b81a60",
    "hair":    "#ff2d95",
    "mid":     "#ff6fae",
    "high":    "#ffa8ce",
    "skin":    "#ffd3e4",
    "white":   "#ffffff",
    "default": "default",
}

try:  # a generated portrait always wins
    from . import avatar_frames as _generated

    if getattr(_generated, "FRAMES", None):
        _COLOURED = _generated.FRAMES
        WIDTH = getattr(_generated, "WIDTH", WIDTH)
        HEIGHT = max(len(rows) for rows in _COLOURED.values())
    else:
        _COLOURED = None
except Exception:  # noqa: BLE001
    _generated = None
    _COLOURED = None


def styles() -> dict[str, str]:
    """Style classes for a generated portrait: one per (fg, bg) pair used."""
    if not _COLOURED:
        return {}
    pairs = {(fg, bg) for grid in _COLOURED.values() for row in grid for _c, fg, bg in row}

    def rule(fg: str, bg: str) -> str:
        parts = []
        if fg != "default":
            parts.append(f"fg:{PALETTE.get(fg, fg)}")
        if bg != "default":
            parts.append(f"bg:{PALETTE.get(bg, bg)}")
        return " ".join(parts)          # "default" is not a colour prompt_toolkit accepts

    return {f"av.{fg}.{bg}": rule(fg, bg) for fg, bg in pairs}


# the names a caller can ask for, whichever art source is active
EXPRESSIONS: tuple[str, ...] = tuple(_COLOURED) if _COLOURED else tuple(FRAMES)


class Avatar:
    """Frame counter. `tick()` per render pulse; `rows()` gives the art."""

    def __init__(self, state: str = "idle") -> None:
        self.state = state
        self._tick = 0
        self._frame = 0

    def set_state(self, state: str) -> None:
        if state in MOODS and state != self.state:
            self.state = state
            self._frame = 0
            self._tick = 0

    def tick(self) -> None:
        sequence = MOODS.get(self.state, MOODS["idle"])
        self._tick += 1
        if self._tick % 6 == 0:
            self._frame = (self._frame + 1) % len(sequence)

    def current_expression(self) -> str:
        sequence = MOODS.get(self.state, MOODS["idle"])
        return sequence[self._frame % len(sequence)]

    def rows(self) -> list[list[tuple[str, str]]]:
        """Rows of (style class, text) fragments."""
        name = self.current_expression()
        if _COLOURED:
            grid = _COLOURED.get(name) or next(iter(_COLOURED.values()))
            out = []
            for row in grid:
                fragments, run, style = [], "", row[0][1] + "." + row[0][2]
                for char, fg, bg in row:
                    key = f"{fg}.{bg}"
                    if key != style:
                        if run:
                            fragments.append((f"class:av.{style}", run))
                        run, style = "", key
                    run += char
                if run:
                    fragments.append((f"class:av.{style}", run))
                out.append(fragments)
            return out
        return [[(ROLE_STYLE.get(role, "class:avatar"), text) for role, text in row]
                for row in FRAMES.get(name) or FRAMES["neutral"]]

    def frame(self, name: str) -> list[str]:
        """Plain rows for any expression, whichever art source is active."""
        if _COLOURED:
            grid = _COLOURED.get(name) or next(iter(_COLOURED.values()))
            return ["".join(char for char, _fg, _bg in row) for row in grid]
        rows = FRAMES.get(name) or FRAMES["neutral"]
        return ["".join(text for _role, text in row) for row in rows]

    def plain(self) -> list[str]:
        return ["".join(text for _style, text in row) for row in self.rows()]

    @property
    def source(self) -> str:
        return "generated" if _generated else "placeholder"
