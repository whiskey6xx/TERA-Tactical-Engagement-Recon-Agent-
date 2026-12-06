#!/usr/bin/env python3
"""Turn reference photos into terminal portrait frames using chafa.

    ./venv/bin/python scripts/portrait.py --src ~/Pictures/tera-avatar-art \\
        --out terranova/avatar_frames.py --size 40x10

Why chafa: it is the proven renderer for this problem. Downsampling with a
luminance ramp produced blobs; chafa's half-block + colour output keeps enough
of the face to recognise, because colour carries detail that brightness loses.

The output module holds, per expression, a grid of cells:

    FRAMES = {"neutral": [[(char, fg, bg), ...], ...]}

where fg/bg are ANSI colour names. `terranova/avatar.py` renders those cells
with one registered style class per (fg, bg) pair.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# chafa's 16-colour SGR codes -> prompt_toolkit style names
# prompt_toolkit's palette: it has ansigray (= ANSI 37) and ansiwhite
# (= ANSI 97). There is no "ansibrightwhite", so the map is explicit.
ANSI_NAMES = {
    30: "ansiblack", 31: "ansired", 32: "ansigreen", 33: "ansiyellow",
    34: "ansiblue", 35: "ansimagenta", 36: "ansicyan", 37: "ansigray",
    90: "ansibrightblack", 91: "ansibrightred", 92: "ansibrightgreen",
    93: "ansibrightyellow", 94: "ansibrightblue", 95: "ansibrightmagenta",
    96: "ansibrightcyan", 97: "ansiwhite",
}
BACKGROUNDS = {code + 10: name.replace("ansi", "ansi") for code, name in ANSI_NAMES.items()}
BACKGROUNDS = {
    40: "ansiblack", 41: "ansired", 42: "ansigreen", 43: "ansiyellow",
    44: "ansiblue", 45: "ansimagenta", 46: "ansicyan", 47: "ansigray",
    100: "ansibrightblack", 101: "ansibrightred", 102: "ansibrightgreen",
    103: "ansibrightyellow", 104: "ansibrightblue", 105: "ansibrightmagenta",
    106: "ansibrightcyan", 107: "ansiwhite",
}

# expression frames map onto the eight moods, in the order chafa will see them
EXPRESSIONS = ["neutral", "happy", "smug", "surprised", "angry", "sleepy", "wink", "blush"]

# 2:1 box around her face in the 3840x2160 reference shots
DEFAULT_CROP = (1450, 465, 3150, 1315)

SGR = re.compile(r"\x1b\[([0-9;]*)m")


def chafa(image: Path, cols: int, rows: int) -> str:
    proc = subprocess.run(
        ["distrobox", "enter", "tera-kali", "--", "chafa",
         "--format", "symbols", "--colors", "16", "--symbols", "block",
         "--size", f"{cols}x{rows}", str(image)],
        capture_output=True, text=True, timeout=300,
    )
    if proc.returncode != 0:
        raise SystemExit(f"chafa failed: {proc.stderr[:300]}")
    return proc.stdout


def parse(ansi: str, cols: int, rows: int) -> list[list[tuple[str, str, str]]]:
    """ANSI -> grid of (char, fg, bg). Defaults match a black terminal."""
    fg, bg = "ansiwhite", "ansiblack"
    grid: list[list[tuple[str, str, str]]] = []
    row: list[tuple[str, str, str]] = []

    for line in ansi.splitlines()[:rows]:
        row = []
        for token in re.split(r"(\x1b\[[0-9;]*m)", line):
            if not token:
                continue
            if token.startswith("\x1b["):
                codes = [int(c) for c in token[2:-1].split(";") if c.isdigit()]
                for code in codes:
                    if code in ANSI_NAMES:
                        fg = ANSI_NAMES[code]
                    elif code in BACKGROUNDS:
                        bg = BACKGROUNDS[code]
                    elif code == 0:
                        fg, bg = "ansiwhite", "ansiblack"
                continue
            for char in token:
                if char in "\r\n":
                    continue
                if len(row) < cols:
                    row.append((char, fg, bg))
        while len(row) < cols:
            row.append((" ", "ansiwhite", "ansiblack"))
        grid.append(row[:cols])

    while len(grid) < rows:
        grid.append([(" ", "ansiwhite", "ansiblack")] * cols)
    return grid[:rows]


def crop_to_ratio(image: Path, box: tuple[int, int, int, int], out: Path) -> None:
    from PIL import Image

    Image.open(image).convert("RGB").crop(box).save(out)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--src", default=os.path.expanduser("~/Pictures/tera-avatar-art"))
    parser.add_argument("--out", default="terranova/avatar_frames.py")
    parser.add_argument("--size", default="40x10")
    parser.add_argument("--crop", default=",".join(map(str, DEFAULT_CROP)))
    args = parser.parse_args()

    cols, rows = (int(part) for part in args.size.lower().split("x"))
    box = tuple(int(part) for part in args.crop.split(","))

    source = Path(args.src)
    images = sorted(source.glob("*.png")) + sorted(source.glob("*.jpg"))
    if not images:
        raise SystemExit(f"no images in {source}")

    work = Path("/tmp/tera-portrait"); work.mkdir(exist_ok=True)
    frames: dict[str, list] = {}
    for index, image in enumerate(images[: len(EXPRESSIONS)]):
        name = EXPRESSIONS[index]
        cropped = work / f"{name}.png"
        crop_to_ratio(image, box, cropped)
        grid = parse(chafa(cropped, cols, rows), cols, rows)
        frames[name] = grid
        used = len({(fg, bg) for line in grid for _c, fg, bg in line})
        print(f"  {name:<10} {cols}x{rows}  {used} colour pairs")

    target = Path(args.out)
    target.write_text(
        '"""Generated by scripts/portrait.py — do not edit by hand."""\n\n'
        f"WIDTH = {cols}\nHEIGHT = {rows}\n\n"
        f"FRAMES = {json.dumps(frames)}\n",
        encoding="utf-8",
    )
    print(f"\n  wrote {target} ({len(frames)} frames, {cols}x{rows})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
