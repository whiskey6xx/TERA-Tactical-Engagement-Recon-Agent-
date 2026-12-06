#!/usr/bin/env python3
"""Probe whether this terminal can show TERA's camera feed.

Run it **in the terminal you run TERA in** (Konsole here):

    ./venv/bin/python scripts/avatar_probe.py

It prints two labelled test pictures - one sixel, one kitty graphics - followed
by the result of the pixel checks. If neither appears, the terminal is not
drawing graphics and TERA will keep the text portrait; set
`TERANOVA_AVATAR=braille` to make that explicit.

Outside a terminal (piped, redirected) the script refuses to pretend: it says
where the bytes went instead.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from terranova import imagery  # noqa: E402


def main() -> int:
    if not sys.stdout.isatty():
        print("not a terminal: graphics bytes would be swallowed by the pipe.")
        print("run this directly in Konsole.")
        return 1

    print(f"terminal: TERM={os.environ.get('TERM', '?')} "
          f"KONSOLE_VERSION={os.environ.get('KONSOLE_VERSION', '-')}")
    print(f"imagery.available() = {imagery.available()}")
    print(f"cell pixels = {imagery.cell_pixels()}")

    picture = imagery.load_emote_box("talking", 22, 5)
    if picture is None:
        print("no emote images found in art/emotes")
        return 1

    out = sys.stdout
    out.write("\n--- sixel ---\n")
    out.flush()
    out.write("\x1b7\x1b[3;4H")
    out.write(imagery.sixel_data(picture).decode("latin-1"))
    out.write("\x1b8")
    out.flush()

    out.write("\x1b[9;1H")
    out.write("\n--- kitty graphics ---\n")
    out.flush()
    out.write("\x1b7\x1b[12;4H")
    out.write(imagery.kitty_data(picture, image_id=7).decode("latin-1"))
    out.write("\x1b8")
    out.flush()

    out.write("\x1b[17;1H")
    out.write("\nDid you see them?  sixel yes/no  ·  kitty yes/no\n")
    out.write("If neither: TERANOVA_AVATAR=braille ./tera (text portrait)\n")
    out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
