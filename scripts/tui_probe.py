#!/usr/bin/env python3
"""Render TERA's TUI headlessly and print the screen.

Runs `main.py` (the full-screen interface) on a pseudo-terminal of a requested
size, feeds the escape sequences to pyte, and dumps the resulting text screen.
This is how the layout is checked without a human at a Deck: 160x45 is roughly
what a 1280x800 panel shows at the default font.

    ./venv/bin/python scripts/tui_probe.py
    ./venv/bin/python scripts/tui_probe.py --cols 160 --rows 45 --wait 4
    ./venv/bin/python scripts/tui_probe.py --send "/help" --send-after 1.5
    ./venv/bin/python scripts/tui_probe.py --plain          # strip the frame
"""

from __future__ import annotations

import argparse
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import time

import pyte

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _set_size(fd: int, cols: int, rows: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cols", type=int, default=160)
    parser.add_argument("--rows", type=int, default=45)
    parser.add_argument("--wait", type=float, default=3.0,
                        help="seconds to let the interface settle before snapshot")
    parser.add_argument("--send", action="append", default=[],
                        help="text to type after the wait (newline is added)")
    parser.add_argument("--send-after", type=float, default=1.0,
                        help="seconds to wait after sending before snapshot")
    parser.add_argument("--snapshot-rows", action="store_true",
                        help="number every row")
    parser.add_argument("--plain", action="store_true")
    parser.add_argument("--cmd", default="",
                        help="script path to run (default: -m terranova.tui)")
    parser.add_argument("--tui-arg", action="append", default=[],
                        help="extra argument for terranova.tui (e.g. --tui-arg --model --tui-arg 2b)")
    args = parser.parse_args(argv)

    screen = pyte.Screen(args.cols, args.rows)
    stream = pyte.ByteStream(screen)

    pid, fd = pty.fork()
    if pid == 0:  # child
        os.chdir(ROOT)
        env = dict(os.environ)
        env.update({
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "LINES": str(args.rows),
            "COLUMNS": str(args.cols),
            # no sixel/kitty image painting in a headless probe
            "TERANOVA_AVATAR_PROTOCOL": "none",
            "TERANOVA_FREEZE_CONTAINER": "0",
            "TERANOVA_JOBS": "dry",
        })
        argv = ([args.cmd] if args.cmd else ["-m", "terranova.tui", *args.tui_arg])
        os.execvpe(sys.executable, [sys.executable, *argv], env)
    _set_size(fd, args.cols, args.rows)

    deadline = time.time() + args.wait
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.05)
        if ready:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            stream.feed(data)

    for text in args.send:
        os.write(fd, (text + "\r").encode())
        end = time.time() + args.send_after
        while time.time() < end:
            ready, _, _ = select.select([fd], [], [], 0.05)
            if ready:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break
                stream.feed(data)

    out = []
    for row in range(args.rows):
        line = screen.buffer[row]
        text = "".join(line[col].data for col in range(args.cols)).rstrip()
        if args.snapshot_rows:
            text = f"{row:02d}|{text}"
        out.append(text)
    print("\n".join(out))

    try:
        os.kill(pid, signal.SIGHUP)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
