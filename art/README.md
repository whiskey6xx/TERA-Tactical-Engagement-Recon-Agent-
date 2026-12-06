# TERA's avatar art

The images in this folder are AI-generated for TERA-NOVA and released under
CC0 1.0 (public domain dedication); see [LICENSE](LICENSE). They are part of
the MIT-licensed interface, but the CC0 dedication applies to the images.


Her face comes from the portraits in this folder.

## What is here

```
art/
  emotes-sheet.jpg   the original collage (10 portraits, irregular grid)
  emotes/            the ten portraits, already cropped to the head
  _faces/ samples/   earlier placeholder art, kept for reference
```

The ten expressions, by filename:

| name | expression | shown when |
|---|---|---|
| `content` | eyes closed, small smile | idle |
| `talking` | eyes open, grinning | working |
| `smug` | wink, hand on chin | thinking |
| `cheer` | both hands up | done |
| `worried` | anxious | alert / concern |
| `facepalm` | hand over eyes | fed up |
| `sad` | arms crossed, looking down | blocked |
| `angry` | pout, glaring | blocked / refusal |
| `surprised` | hands on cheeks | approval needed |
| `sleepy` | rubbing an eye | long idle |

## How the interface uses them

Two paths, chosen automatically by `terranova/imagery.py`:

- **CRT feed** (Konsole 22.04+, kitty, wezterm, ghostty): the portrait is
  filtered - posterised to the interface palette with ordered dithering,
  scanlined, bloomed, vignetted - and painted as a sixel (or kitty) picture
  inside the framed box beside the wordmark, with a live REC clock.
- **Braille art** (any terminal): the same portraits become
  `terranova/avatar_frames.py` at exactly the banner's height. Regenerate with:

```
./venv/bin/python scripts/emotes_to_avatar.py
```

## Replacing the art

1. Drop new head shots in `art/emotes/`, named as above (PNG, square-ish).
2. Nothing else is needed for the feed - it reads the PNGs directly.
3. Run the generator only when you want the braille fallback to match:

```
./venv/bin/python scripts/emotes_to_avatar.py --preview /tmp/frames.png
```

`--src art/emotes-sheet.jpg` rebuilds the crops from the original collage
instead of using `art/emotes/`.

## Turning it off

```
TERANOVA_AVATAR=braille            # text portrait, no graphics
TERANOVA_AVATAR_PROTOCOL=kitty     # try kitty instead of sixel
```
