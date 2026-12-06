"""Real pictures in the terminal: the filtered emote bitmaps.

TERA's portrait is a photograph of an anime character, and no character ramp at
six rows does that justice. Konsole (22.04+) drives sixel and kitty graphics, so
the banner can hold the actual image instead - filtered so it belongs in a
terminal rather than looking like a photo glued onto a TUI.

The filter, in order:

1. **crop to the head** (already done when the emote PNGs were cut)
2. **posterise** to the palette the interface uses - deep maroon, pink,
   pale skin, white - with ordered (Bayer) dithering for a screen-printed feel
3. **scanlines**: every other pixel row darkened, like a CRT
4. **bloom**: a blurred copy of the bright areas added back, so the highlights
   glow the way terminal text does
5. **sixel encoding** with that small palette

Nothing here changes the layout: the caller draws the image into the same
cells the ASCII art used. If the terminal cannot show pictures, the caller
falls back to the braille frames - `AVAILABLE` says which.
"""

from __future__ import annotations

import base64
import io
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EMOTE_DIR = ROOT / "art" / "emotes"

# the palette the interface already uses, plus black/white for the eyes
PALETTE = [
    (10, 8, 12),        # background
    (38, 10, 26),       # shadow
    (110, 17, 64),      # deep hair
    (196, 31, 107),     # mid hair
    (255, 45, 149),     # pink
    (255, 122, 178),    # light pink
    (255, 194, 216),    # pale skin
    (255, 240, 246),    # highlight
]

BAYER = [
    [0, 8, 2, 10],
    [12, 4, 14, 6],
    [3, 11, 1, 9],
    [15, 7, 13, 5],
]

EMOTES = [
    "content", "talking", "cheer", "worried", "facepalm",
    "sad", "smug", "angry", "surprised", "sleepy",
]


def available() -> bool:
    """Is this terminal likely to draw images?

    Konsole publishes KONSOLE_VERSION; kitty/wezterm/Ghostty set TERM_PROGRAM.
    Everything else gets the braille frames, and TERANOVA_AVATAR=image|braille
    overrides the guess in either direction.
    """
    choice = os.environ.get("TERANOVA_AVATAR", "auto").strip().lower()
    if choice in ("braille", "text", "off", "0"):
        return False
    if choice in ("image", "sixel", "graphics", "1"):
        return True
    if os.environ.get("KONSOLE_VERSION"):
        return True
    program = os.environ.get("TERM_PROGRAM", "").lower()
    if program in ("konsole", "wezterm", "ghostty", "kitty", "iterm.app"):
        return True
    return "sixel" in os.environ.get("TERM", "").lower()


def cell_pixels() -> tuple[int, int]:
    """The terminal's cell size in pixels, as (width, height).

    Worth the ioctl: a sixel image is sized in pixels, so a wrong cell size
    either leaves a gap or spills over the box and covers the logo.
    """
    try:
        import fcntl
        import struct
        import termios

        packed = fcntl.ioctl(0, termios.TIOCGWINSZ, b"\x00" * 8)
        rows, cols, xpixel, ypixel = struct.unpack("HHHH", packed)
        if rows and cols and xpixel and ypixel:
            return max(1, xpixel // cols), max(1, ypixel // rows)
    except (OSError, ImportError, struct.error):
        pass
    return 10, 26          # a common Konsole cell; used only when the ioctl lies


def image_size(cols: int, rows: int, *, aspect: float = 1.35) -> tuple[int, int]:
    """Pixel size for an image inside cols x rows of cells, with a margin.

    Terminals place a sixel at the cursor cell's pixel origin and clip nothing:
    a picture that is even one pixel taller than the interior covers the frame's
    bottom edge. The margin absorbs cell-size rounding (Konsole reports whole
    pixels per cell, so a 25.8px row measures as 25) and any column-count
    rounding in the layout.
    """
    cell_w, cell_h = cell_pixels()
    # A sixel bitmap is rounded to whole pixels, and terminals round the cell
    # grid too; a 4px margin let the bottom scanline bleed into the box frame
    # (the pink strip under the portrait). 10px leaves the frame clean.
    margin = max(10, cell_h // 3)
    height = max(8, rows * cell_h - margin)
    width = min(cols * cell_w - margin, int(height * aspect))
    return max(8, width), height


def _open(path: Path):
    from PIL import Image, ImageOps

    image = Image.open(path)
    image = ImageOps.exif_transpose(image).convert("RGB")
    return image


def _nearest(rgb: tuple[int, int, int]) -> int:
    best, best_distance = 0, 1 << 30
    for index, colour in enumerate(PALETTE):
        distance = sum((a - b) ** 2 for a, b in zip(rgb, colour))
        if distance < best_distance:
            best, best_distance = index, distance
    return best


def filter_image(image, size: tuple[int, int] = (176, 120)):
    """Apply the terminal look: dither, scanlines, bloom."""
    from PIL import Image, ImageFilter

    image = image.resize(size, Image.LANCZOS)

    # ordered dithering to the interface palette
    pixels = image.load()
    width, height = image.size
    out = Image.new("RGB", (width, height))
    target = out.load()
    for y in range(height):
        for x in range(width):
            level = (BAYER[y % 4][x % 4] + 0.5) / 16.0
            source = pixels[x, y]
            # nudge the pixel toward the neighbour that the threshold favours
            adjusted = tuple(
                max(0, min(255, channel + (level - 0.5) * 60))
                for channel in source
            )
            target[x, y] = PALETTE[_nearest(adjusted)]

    # bloom: add a blurred copy of the highlights back on top
    bright = out.point(lambda value: 255 if value > 150 else 0)
    glow = bright.filter(ImageFilter.GaussianBlur(3))
    out = Image.blend(out, Image.composite(out, glow, glow.convert("L")), 0.28)

    # scanlines: every other row a little darker, like a CRT
    scan = out.copy()
    scan_pixels = scan.load()
    for y in range(1, height, 2):
        for x in range(width):
            red, green, blue = scan_pixels[x, y]
            scan_pixels[x, y] = (int(red * 0.68), int(green * 0.68), int(blue * 0.72))

    # a soft vignette so the portrait sits in the banner instead of floating
    vignette = Image.new("L", (width, height), 255)
    vdraw = vignette.load()
    for y in range(height):
        for x in range(width):
            dx = (x - width / 2) / (width / 2)
            dy = (y - height / 2) / (height / 2)
            falloff = max(0.0, 1.0 - 0.45 * (dx * dx + dy * dy))
            vdraw[x, y] = int(255 * falloff)
    return Image.composite(scan, Image.new("RGB", (width, height), PALETTE[0]),
                           vignette)


def load_emote(name: str, size: tuple[int, int] = (176, 120)):
    """The filtered bitmap for one emote, or None when it is not on disk."""
    path = EMOTE_DIR / f"{name}.png"
    if not path.exists():
        return None
    return filter_image(_open(path), size)


def load_emote_box(name: str, cols: int, rows: int, *, aspect: float = 1.35):
    """The filtered bitmap for one emote, sized to a monitor box."""
    path = EMOTE_DIR / f"{name}.png"
    if not path.exists():
        return None
    return filter_for_box(_open(path), cols, rows, aspect=aspect)


# ------------------------------------------------------------------ encoders
def sixel_data(image, *, colors: int = 12) -> bytes:
    """Encode a PIL image as sixel (8-bit palette).

    Sixel is a band of six pixel rows at a time; each band writes one run per
    palette colour, and `!n` repeats a character n times, which is what keeps
    the payload small enough to redraw without a stutter.
    """
    image = image.convert("RGB")
    width, height = image.size
    # one palette for the whole image, no dithering (the filter did that)
    quantised = image.quantize(colors=max(2, min(256, colors)), method=0)
    palette = quantised.getpalette() or []
    pixels = list(quantised.getdata())

    body = bytearray()
    body += b"\x1bPq"
    body += f'"1;1;{width};{height}'.encode()
    color_count = len(palette) // 3
    for index in range(color_count):
        red, green, blue = palette[index * 3: index * 3 + 3]
        body += f"#{index};2;{red * 100 // 255};{green * 100 // 255};{blue * 100 // 255}".encode()

    for top in range(0, height, 6):
        rows = range(top, min(top + 6, height))
        # which palette colours appear in this band
        used: dict[int, bytearray] = {}
        for row in rows:
            for x in range(width):
                index = pixels[row * width + x]
                used.setdefault(index, bytearray(width))     # bitmask, not glyphs
        for index, line in used.items():
            for offset, row in enumerate(rows):
                bit = 1 << offset
                for x in range(width):
                    if pixels[row * width + x] == index:
                        line[x] |= bit
        for index, line in used.items():
            body += f"#{index}".encode()
            x = 0
            while x < width:
                run = 1
                while x + run < width and line[x + run] == line[x]:
                    run += 1
                char = bytes([0x3F + line[x]])
                if run > 3:
                    body += b"!" + str(run).encode() + char
                else:
                    body += char * run
                x += run
            body += b"$"          # carry on at the start of the band
        body += b"-"
    body += b"\x1b\\"
    return bytes(body)


def kitty_data(image, image_id: int = 1) -> bytes:
    """Encode a PIL image with the kitty graphics protocol (PNG payload)."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    payload = base64.b64encode(buffer.getvalue()).decode("ascii")
    chunks = [payload[index:index + 4096] for index in range(0, len(payload), 4096)]
    out = bytearray()
    for number, chunk in enumerate(chunks):
        more = 1 if number + 1 < len(chunks) else 0
        if number == 0:
            out += f"\x1b_Ga=T,f=100,i={image_id},m={more},q=2;{chunk}\x1b\\".encode()
        else:
            out += f"\x1b_Gm={more},q=2;{chunk}\x1b\\".encode()
    return bytes(out)


def filter_for_box(image, cols: int, rows: int, *, aspect: float = 1.35):
    """The terminal look, sized to a monitor box: crop wide, then filter."""
    from PIL import Image

    width, height = image_size(cols, rows, aspect=aspect)
    # crop to the box's aspect before resizing, so the face is not squeezed
    target = width / height
    source_w, source_h = image.size
    if source_w / source_h > target:            # too wide: trim the sides
        new_w = int(source_h * target)
        left = (source_w - new_w) // 2
        image = image.crop((left, 0, left + new_w, source_h))
    else:                                       # too tall: keep the head
        new_h = int(source_w / target)
        image = image.crop((0, 0, source_w, new_h))
    return filter_image(image, (width, height))


def image_data(name: str, *, protocol: str = "sixel", size=(176, 120)) -> bytes:
    """The escape sequence that draws one emote at the cursor."""
    picture = load_emote(name, size)
    if picture is None:
        return b""
    if protocol == "kitty":
        return kitty_data(picture)
    return sixel_data(picture)


__all__ = [
    "EMOTES", "EMOTE_DIR", "PALETTE", "available", "filter_image", "image_data",
    "kitty_data", "load_emote", "load_emote_box", "sixel_data",
]
