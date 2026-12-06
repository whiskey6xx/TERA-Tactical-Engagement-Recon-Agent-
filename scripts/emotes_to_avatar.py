#!/usr/bin/env python3
"""Build TERA's emote frames from the pink-hair portrait sheet.

The sheet is an AI collage, not a uniform grid: the first two rows hold three
portraits each and the third holds four. The boxes below were measured against a
coordinate overlay, so each crop is one whole portrait.

Three decisions matter more than the conversion itself:

- **Height is the wordmark's height.** The banner is six rows tall, so the art is
  six rows tall. The script asserts the geometry before writing anything,
  because one extra row breaks the banner layout.
- **Braille cells, not an ASCII ramp.** A text ramp at six rows turns a face
  into a blob. A braille character holds 2x4 dots, which are square pixels at
  terminal aspect - twice the resolution of half blocks and eight dots per cell.
  That is enough to see eyes, mouth and the hair outline.
- **The pink palette carries the picture.** Every cell is one colour from the
  palette, nearest to the brightness of its dots, so the face reads pale and the
  hair reads pink exactly like the source.

The braille glyphs are the terminal's picture format, not text; with the pink
palette they read as TERA rather than a block of characters.

    ./venv/bin/python scripts/emotes_to_avatar.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# measured from the collage: (left, top, right, bottom), in sheet pixels
BOXES: list[tuple[str, tuple[int, int, int, int]]] = [
    ("content",    (0,    0,   396, 300)),   # eyes closed, small smile
    ("talking",    (470,  0,   800, 300)),   # eyes open, headphones, grinning
    # the badge sits in this cell's top-right corner, so the crop starts below
    # it and takes the face and the raised hand instead
    ("cheer",      (975, 62,   1235, 292)),  # both hands up, peace signs
    ("worried",    (60,   300, 360, 570)),   # anxious, hands near headphones
    ("facepalm",   (470,  300, 800, 570)),   # hand over eyes, fed up
    ("sad",        (930,  300, 1248, 570)),  # arms crossed, looking down
    ("smug",       (20,   570, 300, 832)),   # wink, hand on chin, confident
    ("angry",      (325,  570, 570, 832)),   # pout, glaring
    ("surprised",  (610,  570, 890, 832)),   # hands on cheeks, wide eyes
    ("sleepy",     (925,  570, 1248, 832)),  # rubbing an eye, tired
]

# terminal geometry: six rows is the wordmark height; 22 columns is what the
# banner's portrait slot can give up without touching the logo or the sheet
COLS = 22
ROWS = 6
DOT_COLS = COLS * 2          # 44 square pixels across
DOT_ROWS = ROWS * 4          # 24 square pixels down

# braille dot weights: (dx, dy) -> bit (dots 1,2,3,7 | 4,5,6,8)
BITS = {(0, 0): 1, (0, 1): 2, (0, 2): 4, (0, 3): 64,
        (1, 0): 8, (1, 1): 16, (1, 2): 32, (1, 3): 128}

SHADOW, DEEP, HAIR, MID, HIGH, SKIN, WHITE = (
    "shadow", "deep", "hair", "mid", "high", "skin", "white")


def head_crop(patch):
    """Crop to the head.

    The sheet includes the whole upper body; at six rows a full-body crop leaves
    the face two rows tall and unreadable. The face is the pale warm skin, so its
    bounding box locates the head and the crop is widened to take in the hair.
    """
    import numpy as np

    arr = np.asarray(patch).astype(np.int16)
    red, green, blue = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
    skin = (red > 205) & (green > 150) & (blue > 155) & (red > green + 8)
    ys, xs = np.where(skin)
    if not len(ys):
        return patch
    left_x, right_x = int(xs.min()), int(xs.max())
    top_y, bottom_y = int(ys.min()), int(ys.max())
    centre_x = (left_x + right_x) / 2
    centre_y = (top_y + bottom_y) / 2
    # 1.7x the face: tight enough that the eyes and mouth get several dot rows,
    # wide enough to keep the hair silhouette
    side = max(right_x - left_x, bottom_y - top_y) * 1.7
    left = int(max(0, centre_x - side / 2))
    top = int(max(0, centre_y - side * 0.50))
    return patch.crop((left, top,
                       min(patch.width, left + int(side)),
                       min(patch.height, top + int(side * 1.02))))


def _colour(luma: float, pinkness: float) -> str:
    """Brightness + pinkness -> a palette name (hair and skin are separated by
    pinkness: pale skin is barely pink, hair is saturated)."""
    if luma < 0.12:
        return SHADOW
    if pinkness > 0.30:
        return HAIR if luma > 0.58 else MID
    if pinkness > 0.18:
        return HIGH if luma > 0.68 else MID
    if luma > 0.90:
        return WHITE
    if luma > 0.60:
        return SKIN
    if luma > 0.40:
        return HIGH
    if luma > 0.22:
        return DEEP
    return SHADOW


def convert(image, box: tuple[int, int, int, int]):
    """One portrait -> ROWS x COLS of (braille char, palette name, 'default')."""
    import numpy as np
    from PIL import Image, ImageFilter, ImageOps

    patch = head_crop(image.crop(box))
    patch = ImageOps.autocontrast(patch, cutoff=2).filter(ImageFilter.SHARPEN)
    patch = patch.resize((DOT_COLS, DOT_ROWS), Image.LANCZOS)

    arr = np.asarray(patch).astype(np.float32)
    luma = (0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]) / 255
    pinkness = (arr[:, :, 0] - arr[:, :, 1]) / 255

    grid: list[list[tuple[str, str, str]]] = []
    for row in range(ROWS):
        line: list[tuple[str, str, str]] = []
        for col in range(COLS):
            bits = 0
            values: list[float] = []
            pinks: list[float] = []
            for (dx, dy), bit in BITS.items():
                x, y = col * 2 + dx, row * 4 + dy
                value = float(luma[y, x])
                if value > 0.14:              # a dot is drawn when it is not black
                    bits |= bit
                    values.append(value)
                    pinks.append(float(pinkness[y, x]))
            if bits:
                # colour by the brightest dot, not the average: a cell at the
                # edge of the hair averages to a muddy brown and the highlights
                # that make eyes and skin readable disappear
                values.sort()
                top_luma = values[int(len(values) * 0.9) - 1]
                name = _colour(top_luma, max(pinks))
                char = chr(0x2800 + bits)
            else:
                name = "default"
                char = " "                # blank: nothing to draw, nothing to style
            line.append((char, name, "default"))
        grid.append(line)
    return grid


def preview(frames, out: Path) -> None:
    """A pixel-accurate picture of what the terminal will show."""
    from PIL import Image, ImageDraw

    palette = {
        "shadow": (22, 6, 14), "deep": (120, 17, 66), "hair": (255, 45, 149),
        "mid": (255, 111, 174), "high": (255, 160, 200), "skin": (255, 205, 222),
        "white": (255, 255, 255), "default": (10, 10, 12),
    }
    scale = 6
    width, height = DOT_COLS * scale, DOT_ROWS * scale
    sheet = Image.new("RGB", (width * 5 + 30, (height + 16) * 2 + 8), (10, 10, 12))
    draw = ImageDraw.Draw(sheet)
    for index, (name, grid) in enumerate(frames.items()):
        px = 5 + (index % 5) * (width + 5)
        py = 5 + (index // 5) * (height + 24)
        for row, line in enumerate(grid):
            for col, (char, fg, _bg) in enumerate(line):
                bits = ord(char) - 0x2800 if char != " " else 0
                if not bits or fg == "default":
                    continue
                for (dx, dy), bit in BITS.items():
                    if bits & bit:
                        x = px + (col * 2 + dx) * scale
                        y = py + (row * 4 + dy) * scale
                        draw.rectangle([x, y, x + scale - 1, y + scale - 1],
                                       fill=palette[fg])
        draw.text((px, py + height + 3), name, fill=(255, 255, 255))
    sheet.save(out)
    print(f"  preview: {out}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", default="art/emotes-sheet.jpg")
    parser.add_argument("--out", default="terranova/avatar_frames.py")
    parser.add_argument("--preview", default="", help="write a PNG of the frames")
    args = parser.parse_args()

    from PIL import Image

    source = Path(args.src)
    if not source.exists():
        print(f"missing image: {source}")
        return 1
    image = Image.open(source).convert("RGB")

    frames: dict[str, list[list[tuple[str, str, str]]]] = {}
    for name, box in BOXES:
        grid = convert(image, box)
        assert len(grid) == ROWS, f"{name}: {len(grid)} rows, expected {ROWS}"
        assert all(len(line) == COLS for line in grid), f"{name}: ragged rows"
        frames[name] = grid
        print(f"  {name:<11} {ROWS} rows x {COLS} cols ({DOT_ROWS} dots tall)")

    out = Path(args.out)
    lines = [
        '"""Generated by scripts/emotes_to_avatar.py - do not edit by hand.',
        "",
        f"source: {source}",
        f"geometry: {ROWS} rows x {COLS} cols, braille cells = {DOT_ROWS}x{DOT_COLS} pixels",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f"SOURCE = {str(source)!r}",
        f"WIDTH = {COLS}",
        f"HEIGHT = {ROWS}",
        "",
        "# name -> rows of (braille char, palette name, 'default')",
        "FRAMES: dict[str, list[list[tuple[str, str, str]]]] = {",
    ]
    for name, grid in frames.items():
        lines.append(f"    {name!r}: [")
        for line in grid:
            lines.append("        [" + ", ".join(repr(cell) for cell in line) + "],")
        lines.append("    ],")
    lines += ["}", "", ""]
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nwrote {out} ({len(frames)} emotes)")

    if args.preview:
        preview(frames, Path(args.preview))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
