#!/usr/bin/env python3
"""Convert images to terminal ASCII, with settings you can lock in.

The hard part of image-to-ASCII is not the conversion, it's choosing settings
so every frame of a set looks like it came from the same artist. So this tool
takes a *profile*: width, charset, gamma and contrast are recorded and reused
for every image in a batch, and the batch output is written as a Python module
the avatar loader picks up automatically.

    # preview one image at a few widths
    ./venv/bin/python scripts/img2ascii.py lucy.png --width 40

    # build an animated avatar from a folder of expression frames
    ./venv/bin/python scripts/img2ascii.py --build ~/Pictures/tera \
        --width 40 --charset blocks --gamma 1.4 --out terranova/avatar_frames.py

Frame names come from filenames: neutral.png -> "neutral", happy.png -> "happy".
Anything not named after a known state is added as an extra frame.

    ./venv/bin/python scripts/img2ascii.py --states    # list the expected names
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# character ramps, dark -> light
CHARSETS = {
    "shade": " .:-=+*#%@",
    "blocks": " ░▒▓█",
    "simple": " .:*#",
    "dense": " .'`^\",:;Il!i><~+_-?][}{1)(|\\/tfjrxnuvczXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$",
    "anime": " .:-~=+oO0#%@",  # soft ramp that reads well for character art
}

# the states the TUI animates
STATES = ["neutral", "happy", "smug", "surprised", "angry", "sleepy", "wink", "blush"]

PROFILE_KEYS = ("width", "height", "charset", "gamma", "contrast", "invert", "aspect", "trim", "crop", "edges", "edge_threshold")


def _open(path: Path):
    from PIL import Image, ImageOps

    image = Image.open(path)
    image = ImageOps.exif_transpose(image)
    if image.mode not in ("L", "RGB"):
        image = image.convert("RGB")
    return image


def convert(
    path: Path,
    *,
    width: int = 40,
    height: int | None = None,
    charset: str = "anime",
    gamma: float = 1.0,
    contrast: float = 1.0,
    invert: bool = False,
    aspect: float = 0.5,
    trim: bool = False,
    crop: str | None = None,
    edges: bool = False,
    edge_threshold: int = 40,
) -> list[str]:
    """Render one image as ASCII rows.

    `aspect` is the character cell ratio: terminal glyphs are about twice as
    tall as they are wide, so the vertical resolution is halved. `gamma` above
    1.0 lifts shadows, which matters for dark anime artwork with a black
    background. `trim` crops away uniform borders before resampling.
    """
    from PIL import Image, ImageEnhance, ImageOps, ImageStat

    image = _open(path)

    if crop:
        # --crop takes X,Y,W,H (what a screenshot tool reports); PIL wants
        # (left, upper, right, lower), so convert here.
        box = [int(float(part)) for part in str(crop).split(",")]
        if len(box) == 4:
            x, y, w, h = box
            image = image.crop((x, y, x + w, y + h))

    if trim:
        gray = image.convert("L")
        background = Image.new("L", gray.size, 0)
        diff = ImageOps.invert(ImageOps.invert(gray))
        bbox = ImageOps.invert(diff).getbbox()
        if bbox:
            image = image.crop(bbox)

    rows = height or max(4, int(width * image.height / max(1, image.width) * aspect))

    if edges:
        # Line art reads far better as outlines than as luminance: a shaded
        # illustration turns to mush at 22 columns, but its edges still describe
        # a face. Flatten alpha first so transparency is not read as an edge.
        from PIL import ImageFilter

        flat = image
        if flat.mode == "RGBA":
            canvas = Image.new("RGBA", flat.size, (0, 0, 0, 255))
            flat = Image.alpha_composite(canvas, flat)
        small = flat.convert("L").filter(ImageFilter.FIND_EDGES)
        small = small.resize((width, rows), Image.LANCZOS)
        values = list(small.getdata())
        strong = "@" if not invert else "."
        soft = "." if not invert else "@"
        out = []
        for y in range(rows):
            line = ""
            for x in range(width):
                value = values[y * width + x]
                line += strong if value > edge_threshold else (soft if value > edge_threshold / 2 else " ")
            out.append(line.rstrip())
        return out

    # resample small, then sharpen the luminance a little
    small = image.convert("L").resize((width, rows), Image.LANCZOS)
    small = ImageEnhance.Contrast(small).enhance(contrast)

    ramp = CHARSETS.get(charset, charset)
    if invert:
        ramp = ramp[::-1]

    pixels = list(small.getdata())
    if gamma != 1.0:
        pixels = [min(255.0, 255.0 * ((value / 255.0) ** (1.0 / gamma))) for value in pixels]

    top = max(1, len(ramp) - 1)
    out: list[str] = []
    for row in range(rows):
        line = "".join(ramp[min(top, int(value / 255.0 * top))] for value in pixels[row * width:(row + 1) * width])
        out.append(line.rstrip())
    return out


def build(directory: Path, out: Path, options: dict) -> int:
    """Convert every image in a directory into one generated frames module."""
    images = sorted(
        path for path in directory.iterdir()
        if path.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp", ".bmp")
    )
    if not images:
        print(f"no images in {directory}")
        return 1

    frames: dict[str, list[str]] = {}
    for image in images:
        name = image.stem.lower().strip().replace(" ", "-")
        rows = convert(image, **options)
        if not rows:
            continue
        width = max(len(row) for row in rows)
        frames[name] = [row.ljust(width) for row in rows]
        print(f"  {image.name:<24} -> {name:<10} {len(rows)}x{width}")

    if not frames:
        print("nothing converted")
        return 1

    width = max(len(row) for rows in frames.values() for row in rows)
    for name in frames:
        frames[name] = [row.ljust(width) for row in frames[name]]

    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        '"""Generated by scripts/img2ascii.py — do not edit by hand.',
        "",
        f"source: {directory}",
        f"profile: {json.dumps(options, sort_keys=True)}",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f"SOURCE = {directory.as_posix()!r}",
        # repr, not json: this is a Python module, and json emits null/true
        f"PROFILE = {options!r}",
        f"WIDTH = {width}",
        "",
        "FRAMES: dict[str, list[str]] = {",
    ]
    for name, rows in frames.items():
        lines.append(f"    {name!r}: [")
        lines.extend(f"        {row!r}," for row in rows)
        lines.append("    ],")
    lines += ["}", "", ""]
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nwrote {out}  ({len(frames)} frames, {width} cols)")
    print("restart ./tera to pick it up")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert images to terminal ASCII.")
    parser.add_argument("image", nargs="?", help="image to preview")
    parser.add_argument("--build", metavar="DIR", help="convert a folder of frames into a module")
    parser.add_argument("--out", default="terranova/avatar_frames.py", help="module path for --build")
    parser.add_argument("--width", type=int, default=40)
    parser.add_argument("--height", type=int, default=None)
    parser.add_argument("--charset", default="anime", help=f"one of {sorted(CHARSETS)} or a custom ramp")
    parser.add_argument("--gamma", type=float, default=1.0, help=">1 lifts shadows (good for dark art)")
    parser.add_argument("--contrast", type=float, default=1.0)
    parser.add_argument("--invert", action="store_true")
    parser.add_argument("--aspect", type=float, default=0.5, help="char cell height ratio")
    parser.add_argument("--trim", action="store_true", help="crop uniform borders first")
    parser.add_argument(
        "--edges", action="store_true",
        help="draw outlines instead of shading; best for line art and portraits",
    )
    parser.add_argument("--edge-threshold", type=int, default=40)
    parser.add_argument("--crop", metavar="X,Y,W,H", help="crop to a pixel box before converting")
    parser.add_argument("--profile", help="JSON profile to apply, overriding defaults")
    parser.add_argument("--states", action="store_true", help="list the frame names the TUI animates")
    args = parser.parse_args(argv)

    if args.states:
        print("expected frame names:")
        for name in STATES:
            print(f"  {name}")
        print("\nany other name is kept as an extra frame")
        return 0

    options = {key: getattr(args, key) for key in PROFILE_KEYS}
    if args.profile:
        options.update(json.loads(Path(args.profile).read_text()))

    if args.build:
        return build(Path(args.build).expanduser(), Path(args.out), options)

    if not args.image:
        parser.print_help()
        return 2
    rows = convert(Path(args.image).expanduser(), **options)
    width = max((len(row) for row in rows), default=0)
    print(f"# {width}x{len(rows)}  profile={json.dumps(options, sort_keys=True)}")
    for row in rows:
        print(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
