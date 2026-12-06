"""TERA — full-screen interface.

A locked, htop-style layout: nothing scrolls away, the header is permanent.

    ┌──────────────────────────────────────────────────────────┐
    │  TERA wordmark                          avatar           │
    ├───────────────────────────┬──────────────────────────────┤
    │  console (chat)           │  live execution feed         │
    │  ◢ tera ❯                 │  tool calls + reasoning      │
    └───────────────────────────┴──────────────────────────────┘
      mode │ scope │ auth │ model │ runtime │ run state

The agent runs on a worker thread so the interface stays responsive: the
avatar keeps animating, the right panel streams tool calls and the model's
reasoning as they happen, and you can type at any time. While a run is active,
submitting a line **steers** it — the text is injected into the next
iteration's brief under "OPERATOR STEERING".

    ./tera
"""

from __future__ import annotations

import asyncio
import math
import os
import queue
import shutil
import signal
import sys
import threading
import time

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.data_structures import Point
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import (
    BufferControl,
    Float,
    FormattedTextControl,
    HSplit,
    Layout,
    VSplit,
    Window,
)
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import Frame
from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import (
    imagery,
    approval,
    commands,
    jobs as jobs_mod,
    local,
    attackpath,
    avatar as avatar_mod,
    config,
    engagement,
    llm,
    persona,
    report,
    resources,
    stats,
    vault,
)
from .modes import MODES, get as get_mode
from .runner import Runner

INTERACTIVE = sys.stdin.isatty()

STYLE = Style.from_dict(
    {
        # portrait cells: one class per (fg, bg) pair used by the art
        **avatar_mod.styles(),
        "header": "#00e5ff",
        "logo0": "#00e5ff bold",
        "logo1": "#33d6ff bold",
        "logo2": "#66c2ff bold",
        "logo3": "#a98bff bold",
        "logo4": "#d95ce8 bold",
        "logo5": "#ff2d95 bold",
        "avatar": "#ff2d95",
        "monitor.border": "#ff2d95 bold",
        "monitor.title": "#ff2d95 bold",
        "monitor.rec": "#ff2d95 bold",
        "monitor.dim": "#8fa0b8",
        "avatar.hair": "#ff2d95 bold",
        "avatar.face": "#ffc2da",
        "avatar.eye": "#00e5ff bold",
        "frame.border": "#55689f",
        "frame.label": "#9fb2d6 bold",
        "frame.border.focus": "#00e5ff",
        "prompt": "#ff2d95 bold",
        "input": "#ffffff",
        "footer": "bg:#131320 #7b8aa0",
        "footer.ok": "bg:#131320 #55ff99",
        "footer.warn": "bg:#131320 #ffc400",
        "footer.live": "bg:#131320 #ff2d95 bold",
        "chat.user": "#00e5ff",
        "chat.tera": "#ff2d95 bold",
        "chat.dim": "#8fa0b8",
        "act.tool": "#00e5ff",
        "act.reason": "#a98bff",
        "act.err": "#ff5f5f",
        "act.dim": "#5a6478",
        "act.ok": "#55ff99",
        "act.fail": "#ff9f5f",
        "act.iter": "#4da3ff bold",
        "act.think": "#8f9bb3 italic",
        "act.stream": "#c5d0e6",
        "completion-menu.completion": "bg:#131320 #9fb2d6",
        "completion-menu.completion.current": "bg:#00e5ff #0b0b14 bold",
        "completion-menu.meta.completion": "bg:#131320 #5a6478",
        "completion-menu.meta.completion.current": "bg:#00e5ff #0b0b14",
        "act.detailhead": "#6f7b91",
        "act.detail": "#7d8aa5",
        "chat.run": "#00e5ff bold",
        # attack iterations: marker and counter, blue
        "chat.attack": "#4da3ff bold",
        "frame.attack": "#4da3ff bold",
        "chat.step": "#7fb4ff",
        "chat.ok": "#55ff99",
        "chat.warn": "#ffc400",
        "chat.err": "#ff5f5f",
    }
)

GLYPH = "◢"
USER_GLYPH = "▸"


# styles that are prose and may wrap, mapped to their continuation indent
_WRAP_INDENT = {"class:chat.user": 9, "class:chat.run": 4, "class:chat.tera": 3}


def _clip(text: str, width: int) -> str:
    """One-line step text: clip rather than wrap."""
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)] + "…"


def _rows_for_text(style: str, text: str, width: int) -> list[tuple[str, str]]:
    """Wrap one logical line into display rows, aligned under its own text.

    Everything wraps now. Clipping was the reason a session id or a reasoning
    line could never be read in full; the only thing that needed care was the
    hanging indent, which is taken from the line's own leading spaces so an
    indented reply stays visually grouped.
    """
    if not text:
        return [(style, "")]
    width = max(8, width)
    indent = _WRAP_INDENT.get(style)
    if indent is None:
        leading = len(text) - len(text.lstrip())
        indent = leading if leading and leading < width // 2 else 0
    rows: list[tuple[str, str]] = []
    remaining = text
    continuation = " " * indent
    while len(remaining) > width:
        # a break inside the hanging indent would re-create the same line and
        # loop for ever; only a space after the line's own text counts
        leading = len(remaining) - len(remaining.lstrip())
        cut = remaining.rfind(" ", 0, width)
        if cut <= leading:
            cut = width
        rows.append((style, remaining[:cut].rstrip()))
        remaining = continuation + remaining[cut:].lstrip()
    rows.append((style, remaining))
    return rows


class CommandCompleter(Completer):
    """The `/` palette: names, subcommands, sessions, models, values."""

    def __init__(self, app) -> None:
        self.app = app
        self._models: list[str] | None = None

    def _names(self) -> list[str]:
        if self._models is None:
            try:
                self._models = sorted(llm.installed())
            except Exception:  # noqa: BLE001
                self._models = []
        return [*config.FLEET, *self._models]

    def get_completions(self, document, complete_event):
        text = document.text_before_cursor
        if not text.startswith("/"):
            return
        body = text[1:]
        if " " not in body:
            for name, summary in commands.palette_rows(body):
                yield Completion(name, start_position=-len(body), display=name,
                                 display_meta=summary)
            return
        head, _sep, rest = body.partition(" ")
        command = commands.resolve(head)
        if command is None:
            return
        parts = rest.split(" ")
        prefix = "" if rest.endswith(" ") else parts[-1]
        first = parts[0].lower()

        def offer(values, meta: str = ""):
            for value in values:
                if value.startswith(prefix):
                    yield Completion(value, start_position=-len(prefix),
                                     display=value, display_meta=meta)

        if command.name == "session":
            if first in ("use", "show", "rename", "resume") and len(parts) >= 1:
                try:
                    from . import sessionreg as _sessionreg
                    rows = []
                    for index, entry in enumerate(_sessionreg.entries()[:20], 1):
                        rows.append(str(index))
                        rows.append(str(entry.get("id") or ""))
                    yield from offer([row for row in rows if row], "session")
                except Exception:  # noqa: BLE001
                    pass
            elif not rest:
                yield from offer(["list", "use", "show", "new", "resume", "rename"], "session")
            return
        if command.name == "mode":
            yield from offer(list(MODES) + ["auto"], "mode")
        elif command.name in ("authorize", "auto", "breadth"):
            yield from offer(["on", "off"], "on/off")
        elif command.name == "noise":
            yield from offer(["quiet", "balanced", "aggressive"], "pacing")
        elif command.name == "model":
            yield from offer(["default", *self._names()], "model")
        elif command.name == "detail":
            yield from offer(["normal", "thinking", "verbose"], "detail")
        elif command.name == "budget":
            if not rest or first in ("time", "iterations"):
                yield from offer(["time", "iterations", "off"], "limit")
        elif command.name == "scope":
            yield from offer(["local"], "adopt this network")
        elif command.name == "jobs":
            if not rest:
                yield from offer(["cancel"], "cancel a job")


class Tera:
    # The banner is exactly as tall as the wordmark; the portrait shares it.
    # The acronym sits where the camera used to be: one word per line, TERA.
    ACRONYM = ("TACTICAL", "ENGAGEMENT", "&", "RECON", "AGENT")
    ACRONYM_W = max(len(word) for word in ACRONYM) + 2

    BANNER_ROWS = max(len(persona.BANNER), avatar_mod.HEIGHT)

    # the CRT feed box: framed, next to the wordmark. Both widths are exact:
    # the logo's is the wordmark's own width, and the box's is the picture's
    # width plus the two border columns - a border with padding inside looks
    # like a frame around a screen that is too small.
    MONITOR_H = 7            # including both border rows (5 rows of picture)
    LOGO_W = max(len(line) for line in persona.BANNER)

    def __init__(self, model: str | None = None) -> None:
        from . import logsetup

        self.log_path = logsetup.to_file()
        # a terminal that can draw pictures gets the CRT feed; everything else
        # keeps the braille portrait, which needs no graphics at all
        self.mac_auto = True          # rotate the attack radio when a sweep is isolated
        self._size_monitor()
        self.image_mode = imagery.available()
        self.image_protocol = (os.environ.get("TERANOVA_AVATAR_PROTOCOL", "sixel")
                               .strip().lower() or "sixel")
        if self.image_protocol in ("none", "off", "0", "text"):
            self.image_mode = False
        self._painted_emote = ""
        self._paint_clock = 0.0
        self.mode = "utility"
        self.mode_forced = False      # set by /mode; classification must not override it
        self.model = model
        self.task: str | None = None
        self.authorized = False
        self.iterations: int | None = None
        self.time_budget: int | None = None
        self.running = False
        self.cancelled = False
        self._worker: threading.Thread | None = None
        self._shutting_down = False
        self.current_goal = ""
        self.current_tool = ""
        # attack run state: the iteration counter shown in the pane title
        self.attack_iteration: tuple[int, int] = (0, 0)
        self.attack_session = ""
        self.started = 0.0
        self.avatar = avatar_mod.Avatar()
        self.queue: queue.Queue = queue.Queue()
        self.steering: list[str] = []
        self._residency_cache = (0.0, "")
        self.chat_lines: list[tuple[str, str]] = []
        # right column: thinking (reasoning / streamed tokens) over tools (calls
        # and workflow stages). Two panes, because "what is she thinking" and
        # "what did she run" are different questions at a glance.
        self.think_lines: list[tuple[str, str]] = []
        self.act_lines: list[tuple[str, str]] = []
        # expandable detail for a tool line, keyed by its index in act_lines
        self.act_details: dict[int, list[tuple[str, str]]] = {}
        self.act_expanded: set[int] = set()
        # normal | thinking | verbose — how much activity the right column shows
        self.detail = "thinking"
        self._stream_open = False
        self._stream_buf = ""
        self._open_tool: int | None = None
        # the scope label shown in the footer; survives a note being rewritten
        self.scope_label = ""
        # the operator's explicitly chosen session (survives a restart)
        try:
            from . import sessionreg as _sessionreg
            self.active_session = _sessionreg.active()
        except Exception:  # noqa: BLE001
            self.active_session = ""
        self.task: str | None = None
        # which pane the scroll keys act on, and whether it pins to the tail
        self.selected = "console"
        self.follow = {"console": True, "thinking": True, "execution": True}

        # Panes are rendered from these lists, not from Buffers: a Buffer is
        # single-style, which is what turned every coloured line white.
        self.scroll_back = {"console": 0, "thinking": 0, "execution": 0}
        self._wrapped: dict[str, tuple[tuple[int, int], list]] = {}
        self.history: list[str] = []
        self.history_at = 0
        self.phase = ""
        self.input = Buffer(
            multiline=False,
            accept_handler=self.submit,
            completer=CommandCompleter(self),
            complete_while_typing=True,
        )
        self.app = None

        self._seed()

    # ------------------------------------------------------------------ seed
    def _seed(self) -> None:
        vault.ensure_layout()
        self.chat_lines = [
            ("class:chat.tera", f"{GLYPH} tera"),
            ("class:chat.dim", f"  {persona.DESIGNATION}"),
            ("class:chat.dim", f"  “{persona.TAGLINE}”"),
            ("class:chat.dim", ""),
        ]
        # An OOM kill leaves no traceback and a broken screen, so say it up
        # front when there is not enough memory for a run.
        if resources.guard():
            self.chat_lines += [
                ("class:chat.warn", f"{GLYPH} tera   low on memory: {resources.describe()}"),
                ("class:chat.dim", "  free it with: ollama stop <model> · or /model 4b"),
                ("class:chat.dim", ""),
            ]
        self.think_lines = [
            ("class:act.think", "thinking appears here"),
            ("class:act.dim", ""),
            ("class:act.dim", "the model's reasoning and live tokens"),
        ]
        self.act_lines = [
            ("class:act.dim", "tool calls appear here"),
            ("class:act.dim", ""),
            ("class:act.dim", "type / for commands · /help for the list"),
            ("class:act.dim", "type while a run is active to STEER"),
        ]
        self.scroll_back = {"console": 0, "thinking": 0, "execution": 0}
        self.follow = {"console": True, "thinking": True, "execution": True}
        self._wrapped.clear()
        self._sync()

    def _breadcrumb(self, line: str) -> None:
        """Append a line to the log. A killed process leaves no traceback, so
        this is how an OOM death becomes visible after the fact."""
        try:
            path = config.VAULT_DIR / "sessions" / "_system" / "tui.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")
        except Exception:  # noqa: BLE001
            pass

    def _crash(self, where: str, exc: BaseException) -> None:
        """Record a failure to a file; a traceback inside a full-screen app is invisible."""
        import traceback

        try:
            path = config.VAULT_DIR / "sessions" / "_system" / "tui.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} {where} ===\n")
                handle.write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
        except Exception:
            pass

    def _sync(self) -> None:
        """Invalidate the wrap cache; the panes pull their content on redraw."""
        self._wrapped.clear()

    # ------------------------------------------------------------- rendering
    def _image_cells(self, rows: int) -> int:
        """How many columns the feed picture occupies for `rows` of cells."""
        try:
            cell_w, cell_h = imagery.cell_pixels()
            return max(8, math.ceil(int(rows * cell_h * 1.35) / max(1, cell_w)))
        except Exception:  # noqa: BLE001
            return 18

    def _size_monitor(self) -> None:
        """Make the feed box the picture's size, not a guessed cell count."""
        self.MONITOR_W = self._image_cells(self.MONITOR_H - 2) + 2
        self._feed_gap = 0
        self.MONITOR_X = self.LOGO_W + 1

    def _align_monitor(self) -> int:
        """Space between the wordmark and the box so both halves line up.

        The header's divider should sit on the same column as the divider
        between the console and execution panels; otherwise the box floats over
        one of them. Returns the gap and remembers where the box starts.
        """
        columns = self._columns()
        divider = max(0, (columns - 1) // 2)     # the padding column in the body
        gap = max(0, divider - self.MONITOR_W - self.LOGO_W)
        # TERANOVA_AVATAR_GAP=0 hugs the wordmark instead of lining the box up
        # with the panel divider - some operators prefer the tighter grouping
        override = os.environ.get("TERANOVA_AVATAR_GAP", "").strip()
        if override:
            try:
                gap = max(0, int(override))
            except ValueError:
                pass
        self._feed_gap = gap
        self.MONITOR_X = self.LOGO_W + gap
        return gap

    def _columns(self) -> int:
        try:
            if getattr(self, "app", None) is not None:
                return self.app.output.get_size().columns
        except Exception:  # noqa: BLE001
            pass
        import shutil

        return shutil.get_terminal_size((100, 30)).columns

    def _half_widths(self) -> tuple[int, int]:
        """Banner halves, split exactly like the two panels below."""
        columns = self._columns()
        left = max(1, (columns - 1) // 2)
        return left, max(1, columns - 1 - left)

    def _sheet_width(self) -> int:
        """Width of the sheet: right half, less camera, gaps and margins."""
        _left, right = self._half_widths()
        return max(20, right - self.MONITOR_W - 3)

    def feed_origin(self) -> tuple[int, int, int, int]:
        """The feed picture's cell: (row, column, cols, rows), 0-based.

        The header is the first row of the screen. The wordmark is fixed at
        LOGO_W columns, then one padding column, then the monitor: so the
        interior starts one column inside the box's left border and one row
        below its top border. The image must never touch the logo or the sheet.
        """
        # recomputed per paint so a terminal resize moves the picture with the
        # right-hand edge instead of leaving it at the old column
        self.MONITOR_X = max(self.LOGO_W + self.ACRONYM_W + 25,
                             self._columns() - self.MONITOR_W - 1)
        interior_cols = self.MONITOR_W - 2
        interior_rows = self.MONITOR_H - 2
        # the box is vertically centred in the banner; a blank row sits above it
        top_pad = max(0, self.BANNER_ROWS - self.MONITOR_H) // 2
        return (top_pad + 1, self.MONITOR_X + 1, interior_cols, interior_rows)

    def _panel_width(self) -> int:
        try:
            columns = self.app.output.get_size().columns
        except Exception:
            columns = 100
        # VSplit halves the width; a Frame spends one column per side
        return max(24, (columns - 1) // 2 - 2)

    def _set_input(self, text: str) -> None:
        """Replace the input line and park the cursor at the end."""
        self.input.text = text
        self.input.cursor_position = len(text)

    def _history_back(self) -> None:
        """Up: step backwards through what was typed, like a shell."""
        if not self.history:
            return
        self.history_at = max(0, self.history_at - 1)
        self._set_input(self.history[self.history_at])

    def _history_forward(self) -> None:
        """Down: step forwards; past the newest entry clears the line."""
        if not self.history:
            return
        self.history_at = min(len(self.history), self.history_at + 1)
        self._set_input(
            self.history[self.history_at] if self.history_at < len(self.history) else ""
        )

    def _execution_rows(self) -> list[tuple[int, str, str]]:
        """(line index, style, text) for every row of the execution pane.

        An expanded line is followed by its detail block, so the pane's own row
        arithmetic stays exact - scrolling and clicking use this same list.
        """
        width = self._panel_width()
        rows: list[tuple[int, str, str]] = []
        for index, (style, text) in enumerate(self.act_lines):
            for row_style, row_text in _rows_for_text(style, text, width):
                rows.append((index, row_style, row_text))
            if index in self.act_expanded:
                for detail_style, detail_text in self.act_details.get(index, []):
                    for row_style, row_text in _rows_for_text(detail_style, detail_text, width):
                        rows.append((index, row_style, row_text))
        return rows

    def toggle_detail(self, index: int) -> bool:
        """Expand or collapse one execution line. False when it has no detail."""
        if not self.act_details.get(index):
            return False
        if index in self.act_expanded:
            self.act_expanded.discard(index)
        else:
            self.act_expanded.add(index)
        self._sync()
        return True

    def toggle_last_detail(self) -> bool:
        for index in reversed(range(len(self.act_lines))):
            if self.act_details.get(index):
                return self.toggle_detail(index)
        return False

    def _rows_for(self, name: str) -> list[tuple[str, str]]:
        """Styled display rows for a pane, wrapped to the current width."""
        if name == "execution":
            return [(style, text) for _index, style, text in self._execution_rows()]
        if name == "thinking" and self.detail == "normal":
            return [("class:act.dim", "thinking hidden · /detail thinking")]
        width = self._panel_width()
        source = self.chat_lines if name == "console" else self.think_lines
        key = (id(source), len(source), width)
        cached = self._wrapped.get(name)
        if cached and cached[0] == key:
            return cached[1]

        rows: list[tuple[str, str]] = []
        for style, text in source:
            if not text:
                rows.append((style, ""))
                continue
            # multi-line messages arrive as one stored string; split them so the
            # pane's row accounting stays exact
            if "\n" in text:
                for part in str(text).split("\n"):
                    rows.extend(_rows_for_text(style, part, width))
                continue
            rows.extend(_rows_for_text(style, text, width))
        self._wrapped[name] = (key, rows)
        return rows

    def _execution_title(self) -> list[tuple[str, str]]:
        """The pane's title bar: the attack iteration while one is running.

        `Attack Iteration 3/8` is the operator's position in the engagement, so
        it belongs where it is always visible, not in a line that scrolls away.
        """
        run_mode = getattr(getattr(self, "_run_mode", None), "name", self.mode)
        if self.running and run_mode == "attack":
            done, total = self.attack_iteration
            if total:
                return [("class:frame.attack",
                         f" campaign · pass {max(1, done)}/{total} ")]
            return [("class:frame.attack", f" campaign · pass {max(1, done)} ")]
        if self.attack_iteration[1] and not self.running:
            done, total = self.attack_iteration
            return [("class:frame.label", f" tools · last run {done}/{total} ")]
        if self.running:
            return [("class:frame.label", f" tools · {run_mode} ")]
        return [("class:frame.label", " tools ")]

    def _pane_height(self, name: str) -> int:
        """Visible text rows in a pane, from the current terminal size.

        header + spacer + footer + frame borders + the console's input row.
        """
        try:
            total = self.app.output.get_size().rows
        except Exception:
            total = 34
        # header + (text-mode spacer) + footer; then the frame borders
        header = self.BANNER_ROWS + (0 if self.image_mode else 1)
        body = max(5, total - header - 1)
        if name == "console":
            return max(1, body - 3)          # frame (2) + input row (1)
        # the right column is split thinking over tools; it loses one padding
        # row to the VSplit between them
        think = max(3, (body - 1) // 2)
        tools = max(3, body - think - 1)
        return max(1, (think if name == "thinking" else tools) - 2)

    # how many rows a pane keeps; the rest is scrollback nobody reads
    PANE_BUFFER = 2000

    def _scroll_top(self, name: str) -> int:
        """Index of the first visible row.

        prompt_toolkit scrolls the window itself when given this, which is why
        it is not sliced by hand: a manual slice left the pane top-aligned, so
        scrolling looked like text vanishing off the bottom rather than the
        history coming into view.
        """
        rows = self._rows_for(name)
        height = self._pane_height(name)
        back = max(0, min(self.scroll_back[name], max(0, len(rows) - 1)))
        return max(0, len(rows) - height - back)

    def _detail_click(self, wheel_handler, index: int):
        """Click a line with detail to expand or collapse it."""
        from prompt_toolkit.mouse_events import MouseEventType

        def handler(mouse_event):
            if mouse_event.event_type == MouseEventType.MOUSE_UP:
                if self.toggle_detail(index):
                    return None
            return wheel_handler(mouse_event)

        return handler

    def _pane_mouse(self, name: str):
        """Wheel handler for a pane.

        SGR wheel events are mouse events routed per-window, not key presses, so
        a key binding can never see them. prompt_toolkit takes the handler from
        the fragments, which is why each row below carries one.
        """
        from prompt_toolkit.mouse_events import MouseEventType

        def handler(mouse_event):
            if mouse_event.event_type in (MouseEventType.SCROLL_UP, MouseEventType.SCROLL_DOWN):
                # scroll the pane under the pointer, not whichever was selected
                self.selected = name
                step = -3 if mouse_event.event_type == MouseEventType.SCROLL_UP else 3
                self._keytrace(f"wheel {step} over {name}")
                self._scroll(step)
                return None
            return NotImplemented

        return handler

    def _pane_fragments(self, name: str) -> FormattedText:
        handler = self._pane_mouse(name)
        fragments: list = []
        if name == "execution":
            # keep the row -> logical-line mapping so a click can expand it
            every = self._execution_rows()
            self._exec_row_map = [index for index, _style, _text in every]
            rows = [(style, text) for _index, style, text in every][-self.PANE_BUFFER:]
            offset = max(0, len(every) - self.PANE_BUFFER)
            for position, (style, text) in enumerate(rows):
                index = self._exec_row_map[offset + position]
                row_handler = self._detail_click(handler, index)
                fragments.append((style, text, row_handler))
                fragments.append(("", "\n", row_handler))
            if fragments:
                fragments.pop()
            return FormattedText(fragments)

        rows = self._rows_for(name)[-self.PANE_BUFFER:]
        for style, text in rows:
            fragments.append((style, text, handler))
            fragments.append(("", "\n", handler))
        if fragments:
            fragments.pop()          # no trailing newline: it adds a phantom row
        return FormattedText(fragments)

    def _push(self, target: list, style: str, text: str) -> None:
        target.append((style, text))

    # ---------------------------------------------------------------- output
    def say(self, text: str) -> None:
        self._push(self.chat_lines, "class:chat.tera", f"{GLYPH} tera   {text}")

    def user(self, text: str) -> None:
        self._push(self.chat_lines, "class:chat.user", f"{USER_GLYPH} you    {text}")

    def thinking(self, label: str = "") -> None:
        """Mark that something is being worked on in the background."""
        self.avatar.set_state("working")
        self._close_stream()
        self._push(self.think_lines, "class:act.think",
                   f"   ◐ {label or 'working'}…")
        self._sync()

    def _stream(self, text: str) -> None:
        """Append a model output delta to the thinking pane.

        One live line per paragraph: token-level appends would repaint the
        pane hundreds of times a second, so the line is replaced in place and
        the pane is invalidated at the pump's 10 Hz.
        """
        if not text:
            return
        for position, part in enumerate(text.replace("\r", "").split("\n")):
            if position:
                # a newline in the stream closes the paragraph: the next token
                # starts a fresh line instead of growing one forever
                self._stream_buf = ""
                self._stream_open = False
            self._stream_buf = (self._stream_buf + part)[-4000:]
            row = "   " + self._stream_buf
            if not self._stream_open:
                self.think_lines.append(("class:act.stream", row))
                self._stream_open = True
            else:
                self.think_lines[-1] = ("class:act.stream", row)

    def _close_stream(self) -> None:
        self._stream_buf = ""
        self._stream_open = False

    def dim(self, text: str) -> None:
        self._push(self.chat_lines, "class:chat.dim", f"         {text}")

    def act(self, style: str, text: str) -> None:
        self._push(self.act_lines, style, f"  {text}")
        self._sync()

    # -------------------------------------------------------------- rendering
    def header_rows(self) -> list[tuple[str, str]]:
        """The wordmark, one entry per visual row (kept for the smoke tests)."""
        return [(f"class:logo{min(index, 5)}", line) for index, line in enumerate(persona.BANNER)]

    def avatar_rows(self, width: int) -> list[list[tuple[str, str]]]:
        """The avatar, centred in its slot, as (role, text) fragments."""
        art = self.avatar.rows()
        pad_top = max(0, (self.BANNER_ROWS - len(art)) // 2)
        rows: list[list[tuple[str, str]]] = [[] for _ in range(pad_top)]
        rows += art
        rows += [[] for _ in range(self.BANNER_ROWS - len(rows))]
        out = []
        for fragments in rows[: self.BANNER_ROWS]:
            text = "".join(part for _role, part in fragments)
            left = max(0, (width - len(text)) // 2)
            out.append([("pad", " " * left)] + list(fragments))
        return out

    def monitor_rows(self) -> list[tuple[str, str]]:
        """The CRT feed box: a clean rectangle, title centred, clock at right.

        Every row is exactly MONITOR_W wide or a corner disappears; the top and
        bottom edges are built from the same pieces as the sides so the frame
        reads as one shape, not four lines that happen to meet.
        """
        width = self.MONITOR_W
        inner = max(0, width - 2)
        title = " tera cam "
        dash = max(0, width - 2 - len(title))
        left = dash // 2
        right = dash - left
        top = "\u256d" + "\u2500" * left + title + "\u2500" * right + "\u256e"
        top = top[:width].ljust(width, "\u2500")

        clock = time.strftime("%H:%M:%S")
        rec = " \u25cf REC "
        if width - 2 - len(rec) - len(clock) >= 1:
            fill = width - 2 - len(rec) - len(clock)
            bottom = ("\u2570" + rec + "\u2500" * max(0, fill)
                      + clock + "\u256f")
        else:
            fill = width - 2 - len(clock) - 1
            bottom = "\u2570" + "\u2500" * max(1, fill) + clock + "\u256f"
        bottom = bottom[:width].ljust(width, "\u2500")

        rows: list[tuple[str, str]] = []
        extra = max(0, self.BANNER_ROWS - self.MONITOR_H)
        top_pad, bottom_pad = extra // 2, extra - extra // 2
        for _ in range(top_pad + bottom_pad):
            rows.append(("", " " * width + "\n")) if False else None
        for _ in range(top_pad):
            rows.append(("", " " * width + "\n"))
        rows += [("class:monitor.border", top), ("", "\n")]
        body = "\u2502" + " " * inner + "\u2502"
        for _ in range(self.MONITOR_H - 2):
            rows.append(("class:monitor.border", body))
            rows.append(("", "\n"))
        rows.append(("class:monitor.border", bottom))
        rows.append(("", "\n"))
        for _ in range(bottom_pad):
            rows.append(("", " " * width + "\n"))
        return rows

    def acronym_rows(self) -> list[tuple[str, str]]:
        """Tactical / Engagement / & / Recon / Agent, centred in the slot."""
        top = max(0, (self.BANNER_ROWS - len(persona.BANNER)) // 2)
        rows: list[tuple[str, str]] = []
        for index in range(self.BANNER_ROWS):
            word_index = index - top
            if 0 <= word_index < len(self.ACRONYM):
                word = self.ACRONYM[word_index].center(self.ACRONYM_W)
                style = f"class:logo{min(word_index, 5)}"
                rows.append((style, word))
            else:
                rows.append(("", " " * self.ACRONYM_W))
            rows.append(("", "\n"))
        if rows:
            rows.pop()
        return rows

    def logo_rows(self) -> list[tuple[str, str]]:
        """The wordmark alone, level with the camera box.

        Six rows of logo in a seven-row banner cannot be centred exactly; the
        extra row goes on top so the logo's baseline lines up with the box's
        bottom border instead of floating one row high.
        """
        pad = max(0, (self.BANNER_ROWS - len(persona.BANNER)) // 2)
        lines = [""] * pad + list(persona.BANNER)
        lines += [""] * (self.BANNER_ROWS - len(lines))
        rows: list[tuple[str, str]] = []
        for index, line in enumerate(lines[: self.BANNER_ROWS]):
            style = f"class:logo{min(index - pad, 5)}" if pad <= index < pad + len(persona.BANNER) else ""
            rows.append((style, line.ljust(self.LOGO_W)))
            rows.append(("", "\n"))
        if rows:
            rows.pop()
        return rows

    def wordmark_rows(self, width: int) -> list[tuple[str, str]]:
        """Wordmark + portrait side by side, sharing the left box.

        The portrait is cropped before the wordmark is: the logo is the identity,
        the face is decoration, and a clipped logo looks broken.
        """
        # The wordmark never clips; the portrait takes what is left.
        longest = max((len(line.rstrip()) for line in persona.BANNER), default=33)
        art_w = min(avatar_mod.WIDTH, max(0, width - longest - 2))
        logo_w = width - art_w - (2 if art_w else 0)
        if logo_w < 22:
            art_w, logo_w = 0, width
        art = self.avatar_rows(art_w) if art_w else [[] for _ in range(self.BANNER_ROWS)]

        top = max(0, (self.BANNER_ROWS - len(persona.BANNER)) // 2)
        logo_rows = [""] * top + list(persona.BANNER)
        logo_rows += [""] * (self.BANNER_ROWS - len(logo_rows))

        rows: list[tuple[str, str]] = []
        for index in range(self.BANNER_ROWS):
            line = logo_rows[index] if index < len(logo_rows) else ""
            rows.append((f"class:logo{min(index - top, 5)}", line[:logo_w].ljust(logo_w)))
            if art_w:
                rows.append(("class:avatar", "  "))
                used = 2
                for style, text in art[index]:
                    room = max(0, art_w + 2 - used)
                    if room <= 0:
                        break
                    take = text[:room]
                    if take:                     # empty padding is skipped, not fatal
                        rows.append((style, take))
                        used += len(take)
            rows.append(("", "\n"))
        return rows

    def sheet_rows(self, width: int) -> list[tuple[str, str]]:
        """TERA's own sheet: level, rank, XP and what she has found.

        Building it walks every asset note. Cached for a couple of seconds:
        rendering at 2 Hz should not re-read the whole vault at 2 Hz.
        """
        key = (width, self.phase, self.attack_session or self.session_label(),
               len(getattr(self, "_facts", set()) or ()))
        cached = getattr(self, "_sheet_cache", None)
        now = time.time()
        if cached and cached[1] == key and now - cached[0] < 2.0:
            return cached[2]
        rows: list[tuple[str, str]] = []
        try:
            sheet = stats.build(
                phase=self.phase,
                elapsed=self._elapsed(),
                next_up=self._next_step(),
                facts=getattr(self, '_facts', set()),
                session=self.attack_session or self.session_label(),
            )
            body = stats.lines(sheet, width)
        except Exception:  # noqa: BLE001
            body = [("class:stats.dim", " sheet unavailable")]
        room = max(0, self.BANNER_ROWS - 1)
        rows.extend(body[:room])
        # start on the banner's top content line, like the logo and camera
        missing = max(0, self.BANNER_ROWS - len(rows))
        top = min(missing, max(0, (self.BANNER_ROWS - len(persona.BANNER)) // 2))
        rows = ([("class:stats.dim", "")] * top + rows
                + [("class:stats.dim", "")] * (missing - top))
        out: list[tuple[str, str]] = []
        for style, text in rows:
            out.append((style, text[:width].ljust(width)))
            out.append(("", "\n"))
        if out:
            out.pop()
        self._sheet_cache = (now, key, out)
        return out

    def _elapsed(self) -> str:
        if not getattr(self, "_run_started", 0):
            return ""
        seconds = int(max(0, time.time() - self._run_started))
        return f"{seconds // 60}m{seconds % 60:02d}s"

    def _next_step(self) -> str:
        return getattr(self, "_next_up", "")

    def session_label(self) -> str:
        """The operator's active session, or the run's current one."""
        if self.attack_session:
            return self.attack_session
        if getattr(self, "active_session", ""):
            return self.active_session
        try:
            from . import sessionreg

            return sessionreg.active()
        except Exception:  # noqa: BLE001
            return ""

    def footer_fragments(self) -> FormattedText:
        scope = self.scope_label if (self.running and self.scope_label) else engagement.describe()
        fragments: list[tuple[str, str]] = [("class:footer", " ")]
        fragments.append(("class:footer", f"{self.mode}"))
        fragments.append(("class:footer", " │ "))
        fragments.append(("class:footer.warn" if scope == "no scope" else "class:footer", f"scope {scope}"))
        fragments.append(("class:footer", " │ "))
        fragments.append(
            (
                "class:footer.ok" if self.authorized else "class:footer.warn",
                f"auth {'on' if self.authorized else 'off'}",
            )
        )
        if self.phase:
            fragments.append(("class:footer", " │ "))
            fragments.append(("class:footer.ok", f"phase {self.phase}"))
        fragments.append(("class:footer", f" │ {self.model or 'mode model'} │ "))
        session_label = self.session_label() if hasattr(self, "session_label") else ""
        if session_label:
            fragments.append(("class:footer.ok", f"sess {session_label} │ "))
        if approval.is_auto():
            fragments.append(("class:footer.warn", "auto-approve │ "))
        marker = "" if self.selected == "input" else ("+" if self.follow.get(self.selected) else "↑")
        fragments.append(("class:footer.warn" if marker == "↑" else "class:footer",
                          f"[{self.selected}{marker}] "))
        if self.running:
            elapsed = int(time.time() - self.started)
            live = f" RUNNING {elapsed}s"
            if self.current_tool:
                live += f" · {self.current_tool[:34]}"
            live += " — type to STEER "
            fragments.append(("class:footer.live", live))
        else:
            fragments.append(("class:footer", " idle "))
        return FormattedText(fragments)

    def _residency(self) -> str:
        # Never make an HTTP call from the render path while a run is active:
        # /api/ps can stall under load and that stalls the whole interface.
        if self.running:
            return self._residency_cache[1] or "running"
        now = time.time()
        cached_at, cached = self._residency_cache
        if now - cached_at < 15 and cached:
            return cached
        resident = llm.loaded()
        if not resident:
            text = "cold"
        else:
            item = resident[0]
            text = f"{item['name'].split(':')[-1]} {item['size_gb']}G {'GPU' if item.get('on_gpu') else 'CPU'}"
        self._residency_cache = (now, text)
        return text

    # ----------------------------------------------------------------- layout
    def build_application(self) -> Application:
        # local nav bindings for the input control: a focused Buffer handles
        # scroll-up/scroll-down itself, and only a control-level binding beats it
        nav = KeyBindings()

        @nav.add("pageup", eager=True)
        def _(event):
            self._scroll(-10)

        @nav.add("pagedown", eager=True)
        def _(event):
            self._scroll(10)

        @nav.add("<scroll-up>", eager=True)
        def _(event):
            self._scroll(-3)

        @nav.add("<scroll-down>", eager=True)
        def _(event):
            self._scroll(3)

        @nav.add("c-e", eager=True)
        def _(event):
            # expand/collapse the detail of the newest execution line that has one
            self.toggle_last_detail()

        self.input_window = Window(
            content=BufferControl(buffer=self.input, key_bindings=nav),
            height=1,
            style="class:input",
        )
        # logo + box + a readable sheet: below this the text banner is the
        # honest choice, and the picture would cover the sheet
        if self.image_mode and self._columns() < (self.LOGO_W + self.ACRONYM_W
                                                  + self.MONITOR_W + 25):
            self.image_mode = False

        if self.image_mode:
            self.BANNER_ROWS = self.MONITOR_H + 2
            self.MONITOR_X = self._columns() - self.MONITOR_W - 1
            left_w, right_w = self._half_widths()
            combo = self.LOGO_W + 2 + self.ACRONYM_W
            pad = max(0, (left_w - combo) // 2)
            pad_right = max(0, left_w - combo - pad)
            sheet_w = self._sheet_width()
            right_pad = max(0, right_w - sheet_w - self.MONITOR_W - 1)
            self._breadcrumb(
                f"feed: cols={self._columns()} cell={imagery.cell_pixels()} "
                f"halves={left_w}/{right_w} logo={self.LOGO_W} "
                f"acronym={self.ACRONYM_W} sheet={self._sheet_width()} "
                f"box={self.MONITOR_W} origin={self.feed_origin()} "
                f"image={imagery.image_size(self.MONITOR_W - 2, self.MONITOR_H - 2)}"
            )
            left_half = VSplit(
                height=Dimension.exact(self.BANNER_ROWS),
                children=[
                    Window(width=Dimension.exact(pad)),
                    Window(
                        content=FormattedTextControl(self.logo_rows),
                        height=self.BANNER_ROWS,
                        wrap_lines=False,
                        width=Dimension.exact(self.LOGO_W),
                    ),
                    Window(width=2),
                    Window(
                        content=FormattedTextControl(self.acronym_rows),
                        height=self.BANNER_ROWS,
                        wrap_lines=False,
                        width=Dimension.exact(self.ACRONYM_W),
                    ),
                    Window(width=Dimension.exact(pad_right)),
                ],
                padding=0,
            )
            right_half = VSplit(
                height=Dimension.exact(self.BANNER_ROWS),
                children=[
                    Window(width=Dimension.exact(max(0, right_pad // 2))),
                    Window(
                        content=FormattedTextControl(
                            lambda: self.sheet_rows(self._sheet_width())
                        ),
                        height=self.BANNER_ROWS,
                        wrap_lines=False,
                        width=Dimension.exact(sheet_w),
                    ),
                    Window(width=1),
                    Window(
                        content=FormattedTextControl(self.monitor_rows),
                        height=self.BANNER_ROWS,
                        wrap_lines=False,
                        width=Dimension.exact(self.MONITOR_W),
                    ),
                    Window(width=Dimension.exact(max(0, right_pad - right_pad // 2))),
                ],
                padding=0,
            )
            header = VSplit(
                height=Dimension.exact(self.BANNER_ROWS),
                children=[left_half, Window(width=1), right_half],
                padding=0,
            )
            return self._layout(header, spacer=False)

        # Borderless on purpose: frame rows would cost the panels two lines.
        # The divider keeps the two areas reading as separate windows.
        header = VSplit(
            height=Dimension.exact(self.BANNER_ROWS),
            children=[
                Window(
                    content=FormattedTextControl(
                        lambda: self.wordmark_rows(self._sheet_width())
                    ),
                    height=self.BANNER_ROWS,
                    wrap_lines=False,
                    width=Dimension(weight=1),
                ),
                Window(width=1, char="\u2502", style="class:frame.border"),
                Window(
                    content=FormattedTextControl(
                        lambda: self.sheet_rows(self._panel_width())
                    ),
                    height=self.BANNER_ROWS,
                    wrap_lines=False,
                    width=Dimension(weight=1),
                ),
            ],
            padding=1,
        )
        return self._layout(header, spacer=True)

    def _layout(self, header, *, spacer: bool) -> Application:
        prompt_glyph = Window(
            content=FormattedTextControl([("class:prompt", f"{GLYPH} tera \u276f ")]),
            width=9,
            height=1,
            dont_extend_width=True,
        )
        console = Frame(
            HSplit(
                [
                    Window(
                        content=FormattedTextControl(
                            lambda: self._pane_fragments("console"),
                            # the cursor IS the scroll position (see _scroll_top)
                            get_cursor_position=lambda: Point(0, self._scroll_top("console")),
                        ),
                        wrap_lines=False,
                        get_vertical_scroll=lambda _w: self._scroll_top("console"),
                    ),
                    HSplit([VSplit([prompt_glyph, self.input_window])], height=1),
                ]
            ),
            title=FormattedText([("class:frame.label", " output ")]),
            style="class:frame.border",
            width=Dimension(weight=3),
        )
        def pane(name: str, title):
            return Frame(
                Window(
                    content=FormattedTextControl(
                        lambda: self._pane_fragments(name),
                        get_cursor_position=lambda: Point(0, self._scroll_top(name)),
                    ),
                    wrap_lines=False,
                    get_vertical_scroll=lambda _w: self._scroll_top(name),
                ),
                # a callable, or the title is frozen at the value it had on build
                title=title,
                style="class:frame.border",
            )

        thinking = pane(
            "thinking",
            lambda: FormattedText([("class:frame.label", " thinking ")]),
        )
        execution = pane("execution", lambda: FormattedText(self._execution_title()))
        right = HSplit([thinking, execution], padding=1, width=Dimension(weight=2))
        # output gets the wider half: the operator reads prose, the activity
        # column is scanned. 3:2 at 160 columns is ~95/64.
        body = VSplit([console, right], padding=1)
        footer = Window(content=FormattedTextControl(self.footer_fragments), height=1,
                        style="class:footer")
        parts = [header]
        if spacer:
            parts.append(Window(height=1))
        parts += [body, footer]
        self.app = Application(
            layout=Layout(HSplit(parts), focused_element=self.input_window),
            key_bindings=self.keys(),
            style=STYLE,
            full_screen=True,
            mouse_support=True,   # the wheel scrolls the panes
        )
        return self.app

    def keys(self) -> KeyBindings:
        bindings = KeyBindings()

        @bindings.add("c-c")
        def _(event):
            self.input.reset()
            if self.running:
                if self.cancelled:
                    # second press: leave now
                    self._shutdown("ctrl-c twice")
                else:
                    self._cancel_run("ctrl-c")
            else:
                self._push(self.chat_lines, "class:chat.dim", "  input cleared")

        @bindings.add("c-d")
        def _(event):
            self._shutdown("ctrl-d")

        @bindings.add("c-l")
        def _(event):
            self.chat_lines = []
            self.act_lines = []
            self._seed()

        @bindings.add("tab")
        def _(event):
            buffer = event.current_buffer
            if buffer.complete_state is not None:
                buffer.complete_next()
            elif buffer.text.startswith("/"):
                buffer.start_completion(select_first=False)
            else:
                self._cycle_pane()

        @bindings.add("s-tab")
        def _(event):
            index = (self.PANES.index(self.selected) - 1) % len(self.PANES)
            self.selected = self.PANES[index]

        @bindings.add("up")
        def _(event):
            if self.history:
                self._history_back()

        @bindings.add("down")
        def _(event):
            if self.history:
                self._history_forward()

        @bindings.add("<scroll-up>", eager=True)
        def _(event):
            self._scroll(-3)

        @bindings.add("<scroll-down>", eager=True)
        def _(event):
            self._scroll(3)

        @bindings.add("pageup", eager=True)
        def _(event):
            self._scroll(-10)

        @bindings.add("pagedown", eager=True)
        def _(event):
            self._scroll(10)

        @bindings.add("home", eager=True)
        def _(event):
            if self.input.text:
                self.input.cursor_position = 0
            else:
                self._to_edge(bottom=False)

        @bindings.add("end", eager=True)
        def _(event):
            if self.input.text:
                self.input.cursor_position = len(self.input.text)
            else:
                self._to_edge(bottom=True)

        return bindings

    # ------------------------------------------------------------------ scroll
    PANES = ("console", "thinking", "execution")

    def _cycle_pane(self) -> None:
        index = (self.PANES.index(self.selected) + 1) % len(self.PANES)
        self.selected = self.PANES[index]

    @staticmethod
    def _keytrace(name: str) -> None:
        """Diagnostic: TERA_KEYDEBUG=1 logs which scroll keys actually arrive."""
        import os

        if not os.environ.get("TERA_KEYDEBUG"):
            return
        try:
            with open("/tmp/tera-keys.log", "a", encoding="utf-8") as fh:
                fh.write(name + "\n")
        except OSError:
            pass

    def _scroll(self, step: int) -> None:
        """Scroll the selected pane. step > 0 moves down toward the tail."""
        self._keytrace(f"scroll({step}) selected={self.selected}")
        if self.selected not in self.scroll_back:
            return
        rows = len(self._rows_for(self.selected))
        back = self.scroll_back[self.selected] - step
        self.scroll_back[self.selected] = max(0, min(back, max(0, rows - 1)))
        self.follow[self.selected] = self.scroll_back[self.selected] == 0

    def _to_edge(self, bottom: bool) -> None:
        if self.selected not in self.scroll_back:
            return
        self.scroll_back[self.selected] = 0 if bottom else max(0, len(self._rows_for(self.selected)) - 1)
        self.follow[self.selected] = bottom

    # ---------------------------------------------------------------- submit
    def submit(self, buff: Buffer) -> bool:
        """Enter runs exactly what was typed - there is no completion menu."""
        raw = buff.text.strip()
        buff.reset()
        text = raw
        if not text:
            return False
        if text != (self.history[-1] if self.history else ""):
            self.history.append(text)
        self.history_at = len(self.history)
        self.user(text)

        if self.running:
            # A slash command is still a command mid-run; only free text steers.
            # Routing everything to steering meant /stop and /exit were silently
            # swallowed by the running job.
            name = text.split()[0].lower()
            # anything starting with / is a command attempt, even a misspelt
            # one: sending it to steering hides the typo
            if text.startswith("/"):
                try:
                    self.command(text)
                except Exception as exc:  # noqa: BLE001
                    self._crash("submit-running", exc)
                    self.say(f"error: {type(exc).__name__}: {exc}")
                self._sync()
                return False
            self.steering.append(text)
            self._push(self.chat_lines, "class:chat.warn", f"steer ▸ {text}")
            self._sync()
            return False
        try:
            if text.startswith("/"):
                self.command(text)
            else:
                # Small talk first: `persona.chatter` has always existed and was
                # never wired, so "hey" used to launch a run in whatever mode was
                # selected last.
                reply = persona.chatter(text)
                if reply is not None:
                    self.say(reply)
                elif not self.mode_forced and not persona.looks_like_task(text):
                    self.say("That reads like conversation, not a task.")
                    self.dim("  /chat <text> to talk it through, or give me a "
                             "goal or a target.")
                else:
                    self.start(text)
        except Exception as exc:  # noqa: BLE001
            self._crash("submit", exc)
            self.say(f"error: {type(exc).__name__}: {exc}")
        self._sync()
        return False

    # --------------------------------------------------------------- commands
    def _command_legacy(self, raw: str) -> None:
        parts = raw.split()
        name, args = parts[0].lower(), parts[1:]

        if name in ("/quit", "/exit", "/q"):
            self.app.exit()
            return
        if name == "/local":
            context = local.discover()
            self.say(context.describe())
            if args and args[0].lower() in ("confirm", "adopt", "yes"):
                scope, focus = context.suggest()
                if not scope:
                    self.say("nothing to adopt: no routable interface found")
                    return
                engagement.write(scope)
                engagement.set_focus()
                self.scope_label = engagement.describe()
                self.say(f"adopted scope {scope}")
                if focus:
                    self.dim(f"  gateway {focus}; /target {focus} to narrow to it")
            return
        if name == "/confirm":
            # No token approves the action in front of you; `all` clears a queue.
            if not args:
                self.say(approval.confirm())
            elif args[0].lower() in ("all", "*"):
                self.say(approval.confirm("all"))
            else:
                self.say(approval.confirm(args[0]))
            return
        if name == "/auto":
            value = args[0].lower() if args else ("off" if approval.is_auto() else "on")
            if value in ("on", "yes", "1", "true"):
                approval.set_auto(True)
                self._push(self.chat_lines, "class:chat.warn",
                           f"{GLYPH} auto-approve ON — high-blast actions run without asking")
                self.dim("  /auto off restores the prompt. Every grant is still logged.")
            else:
                approval.set_auto(False)
                self.say("auto-approve off — high-blast actions ask again.")
            return
        if name == "/focus":
            self.say(engagement.set_focus(*args) if args else engagement.set_focus())
            return
        if name == "/noise":
            if args:
                self.say(engagement.set_profile(args[0]))
            else:
                scope_now = engagement.current()
                self.say(f"profile: {scope_now.profile if scope_now else 'none'}")
            return
        if name == "/breadth":
            scope = engagement.current()
            if scope is None:
                self.say("no engagement; set a scope first with /scope")
            else:
                self.say(engagement.set_breadth(not scope.breadth))
            return
        if name == "/stop":
            if self.running:
                self.cancelled = True
                self._push(self.chat_lines, "class:chat.warn",
                           "    ⚡ stop requested — the current step has to finish")
            else:
                self._push(self.chat_lines, "class:chat.dim", "  nothing is running")
            return
        if name == "/clear":
            self.chat_lines, self.act_lines = [], []
            self._seed()
            return
        if name == "/scope":
            if not args:
                self.say(f"scope is {engagement.describe()}")
                return
            value = args[0]
            # "confirm" means "adopt what this machine sees", the same as
            # /local confirm. Taken literally it became a scope called
            # "confirm", which is how an invalid engagement note appeared.
            if value.lower() in ("confirm", "adopt", "local", "here"):
                context = local.discover()
                scope, focus = context.suggest()
                if not scope:
                    self.say("nothing to adopt: no routable interface found")
                    self.dim("  set it explicitly: /scope 192.168.1.0/24")
                    return
                engagement.write(scope)
                engagement.set_focus(focus)
                self.scope_label = engagement.describe()
                self.say(f"adopted {self.scope_label}"
                         + (f", focus {focus}" if focus else ""))
                if not self.authorized:
                    self.dim("  intrusive actions stay read-only until /auth")
                return
            import ipaddress

            try:
                normalised = str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                self.say(f"that is not a network: {value}")
                self.dim("  use a CIDR, e.g. /scope 192.168.1.0/24"
                         "  ·  or /local confirm to adopt this machine's network")
                return
            rel = engagement.write(normalised)
            self.scope_label = engagement.describe()
            self.say(f"scope {self.scope_label} ({rel})")
            if not self.authorized:
                self.dim("intrusive actions stay read-only until /auth")
            return
        if name == "/auth":
            self.authorized = (not self.authorized) if not args else args[0].lower() in ("on", "1", "yes")
            self.say(
                "Authorization on — credential tests and web logins allowed."
                if self.authorized
                else "Authorization off — read-only reconnaissance."
            )
            return
        if name == "/mode":
            value = args[0].lower() if args else ""
            if value in ("auto", "reset"):
                self.mode_forced = False
                self.say("Mode: auto (picked from each request).")
            elif value in MODES:
                self.mode = value
                self.mode_forced = True
                self.say(f"Mode: {value} (forced - requests will not change it).")
                self.dim("  /mode auto to go back to automatic selection")
                if value == "attack":
                    self._attack_readiness()
            else:
                self.say(f"Pick one of: {', '.join(MODES)}, or auto")
            return
        if name == "/model":
            self.model = None if (not args or args[0].lower() == "default") else args[0]
            self._residency_cache = (0.0, "")
            self.say(f"Model: {self.model or 'mode default'}.")
            return
        if name == "/iterations":
            try:
                self.iterations = int(args[0])
                self.say(f"Iterations: {self.iterations}")
            except (IndexError, ValueError):
                self.iterations = None
                self.say("Iterations: mode default")
            return
        if name == "/status":
            forced = " (forced)" if self.mode_forced else ""
            self.say(f"mode {self.mode}{forced} · scope {engagement.describe()} · "
                     f"auth {'on' if self.authorized else 'off'} · "
                     f"model {self.model or 'default'}")
            label = self.session_label()
            if label:
                self.dim(f"session {label}"
                         + (" (running)" if self.running else " (last)"))
                self.dim("  /sessions for the list")
            return
        if name == "/mac":
            from . import ifaces as ifaces_mod
            from . import mac as mac_mod

            sub = args[0].lower() if args else ""
            if sub == "auto":
                value = (args[1].lower() if len(args) > 1 else "")
                if value in ("on", "off"):
                    self.mac_auto = value == "on"
                    self.say(f"MAC rotation on isolation: {'on' if self.mac_auto else 'off'}.")
                    self.dim("  a sweep that reports isolation gets one or two fresh "
                             "MACs before the run gives up")
                else:
                    self.say(f"MAC rotation is {'on' if self.mac_auto else 'off'} "
                             f"- /mac auto on|off")
                return
            if sub in ("rotate", "random", "new"):
                wanted = args[1] if len(args) > 1 else ifaces_mod.lan_interface()
                if not wanted:
                    self.say("No dedicated radio to rotate: attach one or name an "
                             "interface, e.g. /mac rotate wlan1")
                    return
                if self.running:
                    self.say("Not while a run is active - it may be using that link.")
                    return
                self.say(f"Rotating {wanted}…")
                result = mac_mod.rotate(wanted, reason="operator request")
                if result.get("ok"):
                    self.say(f"MAC {result['old']} → {result['new']} "
                             f"on {wanted} ({result['connection']})")
                    self.dim("  logged in vault/_meta/mac.json")
                else:
                    self.say(f"Could not rotate: {result.get('error', 'unknown error')}")
                return
            if sub in ("restore", "hardware"):
                iface = args[1] if len(args) > 1 else ifaces_mod.lan_interface()
                result = mac_mod.restore(iface) if iface else {"ok": False,
                                                               "error": "no interface"}
                self.say("Back to the hardware address." if result.get("ok")
                         else f"Could not restore: {result.get('error', '')}")
                return
            # no argument: show what the radios are using
            self.say(f"MAC rotation on isolation: {'on' if self.mac_auto else 'off'}")
            for iface in ifaces_mod.all():
                if not iface.wireless:
                    continue
                connection = mac_mod.connection_for(iface.name) or "no NM connection"
                tag = " (attack radio)" if iface.name == ifaces_mod.lan_interface() else ""
                self.dim(f"  {iface.name:<12} {iface.mac}  {connection}{tag}")
            for entry in mac_mod.history(limit=3):
                self.dim(f"  last: {entry.get('time', '?')} {entry.get('iface')} "
                         f"{entry.get('old')} → {entry.get('new')} "
                         f"{'ok' if entry.get('ok') else 'failed'}")
            self.dim("  /mac rotate [iface] · /mac restore [iface] · /mac auto on|off")
            return
        if name == "/attack":
            if not args:
                self.mode = "attack"
                self.mode_forced = True
                self.say("Mode: attack (forced).")
                self._attack_readiness()
                return
            self.mode = "attack"
            self.mode_forced = True
            self.start(" ".join(args))
            return
        if name == "/chat":
            if not args:
                self.say("usage: /chat <text>  (one conversational turn, no tools)")
                return
            if self.running:
                self.say("Not while a run is active. /stop first.")
                return
            message = " ".join(args)
            self.user(message)
            self.thinking("chat")

            def work() -> None:
                from . import chat as chat_mod

                try:
                    answer = chat_mod.reply(message, self.model)
                except Exception as exc:  # noqa: BLE001
                    answer = f"(chat failed: {type(exc).__name__}: {exc})"
                self.queue.put(("say", answer, ""))

            import asyncio

            try:
                asyncio.get_running_loop().run_in_executor(None, work)
            except RuntimeError:
                work()
            return
        if name == "/sessions":
            from . import sessions as sessions_mod

            if args:
                session, candidates = sessions_mod.find(args[0])
                if session is not None:
                    for line in sessions_mod.detail(session).splitlines():
                        self.dim(line)
                elif candidates:
                    self.say(f"'{args[0]}' matches {len(candidates)} sessions:")
                    for item in candidates[:8]:
                        self.dim(item.line())
                else:
                    self.say(f"no session matches '{args[0]}'")
                return
            for line in sessions_mod.render().splitlines():
                self._push(self.chat_lines, "class:chat.dim", f"  {line}")
            self._push(self.chat_lines, "class:chat.dim",
                       "  /sessions <id> for one session's artifacts")
            return
        if name == "/templates":
            from . import planner as planner_mod

            chosen = planner_mod.load()
            rows = {row[0]: row for row in planner_mod.health()}
            self.say(f"templates {len(chosen)}  ·  tried {len(rows)}")
            for template in sorted(chosen, key=lambda t: (t.stage, t.id)):
                wins, tries, _note = rows.get(template.id, (0, 0, "untried"))
                if not tries:
                    self.dim(f"  {template.stage:<9} {template.id:<26} untried")
                else:
                    rate = f"{wins}/{tries}"
                    self.dim(f"  {template.stage:<9} {template.id:<26} {rate:<6} {_note}")
            for row in planner_mod.health():
                if row[0] not in {t.id for t in chosen}:
                    self.dim(f"  {'-':<9} {row[0]:<26} {row[1]}/{row[2]:<6} {row[3]} (not loaded)")
            return
        if name == "/promote":
            from . import planner as planner_mod

            if not args:
                self.dim("usage: /promote <file from vault/plans>")
                return
            written = planner_mod.promote(args[0])
            self.say(f"promoted -> {written}" if written
                     else f"could not promote {args[0]}")
            return
        if name == "/memory":
            self.say(resources.describe())
            reason = resources.guard()
            if reason:
                self.dim(reason)
                self.dim("free it with: ollama stop <model>   (or /model 4b)")
            return
        if name == "/report":
            from . import sessions as sessions_mod

            reference = args[0] if args else (self.task or "engagement")
            try:
                task = sessions_mod.resolve_task(reference)
            except ValueError as exc:
                self.say(str(exc))
                return
            written = report.write(task, session=(self.attack_session
                                                  or self.session_label()))
            self.say(f"Report: {written}")
            if task != reference:
                self.dim(f"  '{reference}' resolves to task {task}")
            return
        import difflib

        close = commands.suggest(name)
        hint = f" Did you mean {' or '.join('/' + item for item in close)}?" if close else ""
        self.say(f"Unknown command {name}.{hint}  /help for the list.")

    # --------------------------------------------------------------- commands
    def command(self, raw: str) -> None:
        """Resolve one line through the single command registry.

        Canonical names dispatch to a handler; names that still only exist in
        the old branch chain are forwarded there so nothing regresses while the
        surface is being moved over.
        """
        parsed = commands.parse(raw)
        if parsed is None:
            token = (raw.strip().split() or [""])[0].lstrip("/")
            close = commands.suggest(token)
            hint = (" Did you mean " + " or ".join("/" + item for item in close) + "?") \
                if close else ""
            self.say(f"Unknown command /{token}.{hint}")
            self.dim("  /help lists every command · type / for the palette")
            return
        command, args = parsed
        handler = getattr(self, f"_cmd_{command.name}", None)
        if handler is None:
            self._command_legacy(raw)
            return
        try:
            handler(args)
        except Exception as exc:  # noqa: BLE001
            self._crash(f"command /{command.name}", exc)
            self.say(f"/{command.name} failed: {type(exc).__name__}: {exc}")
        self._sync()

    # ---- interface -----------------------------------------------------
    def _cmd_help(self, args: list[str]) -> None:
        command = commands.resolve(args[0]) if args else None
        if args and command is None:
            self.say(f"no command '/{args[0]}'")
            self.dim("  /commands lists every one")
            return
        self.say(f"/{command.name}" if command else "commands")
        for line in commands.help_lines(command):
            if not line:
                self.dim("")
            elif line.isupper():
                self._push(self.chat_lines, "class:help.head", line)
            else:
                self.dim(line)

    def _cmd_commands(self, args: list[str]) -> None:
        needle = " ".join(args).lower()
        rows = [(command.name, command.summary) for command in commands.visible()
                if not needle or needle in command.name
                or needle in command.summary.lower()]
        self.say(f"{len(rows)} command(s)")
        for name, summary in rows:
            self.dim(f"  /{name:<11} {summary}")

    def _cmd_advanced(self, args: list[str]) -> None:
        self.say("operator tools")
        for command in commands.COMMANDS:
            if command.hidden:
                self.dim(f"  /{command.name:<11} {command.summary}")
        self.dim("  these are deliberately out of the fast path")

    def _cmd_detail(self, args: list[str]) -> None:
        levels = ("normal", "thinking", "verbose")
        if not args:
            self.say(f"detail: {self.detail}")
            self.dim("  /detail normal | thinking | verbose")
            return
        value = args[0].lower()
        if value not in levels:
            self.say(f"detail must be one of: {', '.join(levels)}")
            return
        self.detail = value
        self.say(f"detail: {value}")
        self.dim({
            "normal": "  answers and tool names only",
            "thinking": "  + the model's reasoning and live tokens",
            "verbose": "  + tool arguments and output previews",
        }[value])

    def _cmd_fresh(self, args: list[str]) -> None:
        if self.running:
            self.say("a run is active — /stop first, then /fresh")
            return
        if not args or args[0].lower() not in ("confirm", "yes", "now"):
            self.say("fresh install — the entire vault will be archived, not deleted")
            self.dim(f"  vault      {config.VAULT_DIR}")
            try:
                count = len(self._session_rows())
            except Exception:  # noqa: BLE001
                count = 0
            self.dim(f"  sessions   {count} (all archived)")
            self.dim("  kept       code, models, Kali container, SD-card backups")
            self.dim("  rebuilt    templates, skills, runbooks, empty KB/journal")
            self.dim("  type /fresh confirm to proceed")
            return
        try:
            from . import fresh as fresh_mod

            summary = fresh_mod.fresh_install()
        except Exception as exc:  # noqa: BLE001
            self._crash("fresh", exc)
            self.say(f"fresh install failed: {type(exc).__name__}: {exc}")
            self.dim("  the previous vault was restored where possible")
            return
        # reset every piece of in-process state that pointed at the old vault
        self.active_session = ""
        self.attack_session = ""
        self.task = None
        self.mode = "utility"
        self.mode_forced = False
        self.authorized = False
        self.iterations = None
        self.time_budget = None
        self.model = None
        self.scope_label = ""
        self.phase = ""
        self._facts = set()
        self._sheet_cache = None
        self.attack_iteration = (0, 0)
        self.current_tool = ""
        self.steering = []
        self.cancelled = False
        self.running = False
        self.history = []
        self.history_at = 0
        self.selected = "console"
        self._close_stream()
        self._seed()
        self.input.reset()
        self.say("fresh install ready")
        if summary.get("backup"):
            self.dim(f"  archived to {summary['backup']}")
        self.dim(f"  {summary.get('templates', 0)} templates · "
                 f"{summary.get('runbooks', 0)} runbooks · "
                 f"{summary.get('indexed', 0)} indexed notes")
        self.dim("  no scope, no session, no authorization, no approvals")

    def _cmd_clear(self, args: list[str]) -> None:
        self.chat_lines = []
        self.think_lines = []
        self.act_lines = []
        self.act_details = {}
        self.act_expanded = set()
        self.phase = ""
        self._seed()

    def _cmd_quit(self, args: list[str]) -> None:
        self.say("shutting down · cancelling jobs and freezing the workbench")
        self._shutdown("operator quit")

    # ---- run -----------------------------------------------------------
    def _cmd_start(self, args: list[str]) -> None:
        goal = " ".join(args).strip()
        if not goal:
            self.say("usage: /start <goal>")
            return
        if self.running:
            self.say("a run is active - type text to steer it, or /stop first")
            return
        self.start(goal)

    def _cmd_attack(self, args: list[str]) -> None:
        self.mode = "attack"
        self.mode_forced = True
        goal = " ".join(args).strip()
        if goal:
            if self.running:
                self.say("a run is active - /stop first")
                return
            self.start(goal)
        else:
            self.say("mode attack (forced)")
            self._attack_readiness()

    def _cmd_stop(self, args: list[str]) -> None:
        self._cancel_run("operator stop")

    def _cmd_status(self, args: list[str]) -> None:
        from . import sessionreg as _sessionreg

        entry = _sessionreg.get(self.active_session) if self.active_session else None
        last = _sessionreg.last_run(self.active_session) if self.active_session else {}
        mode = self.mode + ("" if self.mode_forced else " (auto)")
        scope = engagement.describe()
        focus = ""
        try:
            current = engagement.current()
            focus = ", ".join(str(net) for net in current.focus) if current else ""
        except Exception:  # noqa: BLE001
            pass
        limit = "mode default"
        if self.iterations is not None:
            limit = f"{self.iterations}" if self.iterations else "unlimited"
        clock = "off" if self.time_budget == 0 else (
            f"{int(self.time_budget // 60)}m" if self.time_budget else "default")
        self.say("status")
        self.dim(f"  session   {self.active_session or 'none'}"
                 + (f"  {entry.get('label')}" if entry and entry.get("label") else ""))
        self.dim(f"  mode      {mode}")
        self.dim(f"  scope     {scope}")
        self.dim(f"  target    {focus or 'whole scope'}")
        self.dim(f"  auth      {'on' if self.authorized else 'off'}"
                 f"   auto-approve {'on' if approval.is_auto() else 'off'}")
        if last:
            status = str(last.get("status") or "?")
            if status == "running" and not self.running:
                status = "interrupted"
            self.dim(f"            last {last.get('mode', '?')} · "
                     f"{status} · {last.get('goal', '')[:60]}")
        self.dim(f"  model     {self.model or 'mode default'}")
        self.dim(f"  limits    iterations {limit} · wall clock {clock}")
        self.dim(f"  detail    {self.detail}")
        self.dim(f"  memory    {resources.describe()}")
        try:
            free = shutil.disk_usage(config.PROJECT_ROOT).free // (1024 ** 3)
            self.dim(f"  disk      {free} GB free")
        except OSError:
            pass
        running = jobs_mod.active()
        if running:
            self.dim(f"  jobs      {len(running)} running")
        if not self.active_session:
            self.dim("  /session list to choose one · /session new for a fresh campaign")

    def _cmd_budget(self, args: list[str]) -> None:
        def seconds(text: str) -> int:
            text = text.strip().lower()
            units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
            if text[-1:] in units:
                return int(float(text[:-1]) * units[text[-1]])
            return int(float(text) * 60)      # bare number = minutes

        if not args:
            iteration_limit = ("unlimited" if self.iterations == 0 else
                               self.iterations if self.iterations is not None else
                               "mode default")
            clock = ("off" if self.time_budget == 0 else
                     f"{self.time_budget}s" if self.time_budget else "default")
            self.say(f"budget: iterations {iteration_limit} · wall clock {clock}")
            self.dim("  /budget iterations 40 · /budget time 8h · /budget off")
            return
        key = args[0].lower()
        if key == "off":
            self.iterations = 0
            self.time_budget = 0
            self.say("budget: iterations unlimited · wall clock off")
            return
        if key in ("iterations", "iteration", "iter"):
            value = args[1] if len(args) > 1 else "0"
            try:
                self.iterations = max(0, int(value))
            except ValueError:
                self.say("iterations must be a number (0 = unlimited)")
                return
            self.say(f"iterations: {'unlimited' if not self.iterations else self.iterations}")
            return
        if key == "time":
            value = args[1] if len(args) > 1 else "0"
            try:
                self.time_budget = max(0, seconds(value))
            except (ValueError, IndexError):
                self.say("time must look like 30m, 8h or 0")
                return
            self.say(f"wall clock: {'off' if not self.time_budget else str(self.time_budget) + 's'}")
            return
        try:
            self.iterations = max(0, int(key))
            self.say(f"iterations: {'unlimited' if not self.iterations else self.iterations}")
        except ValueError:
            self.say("usage: /budget iterations N | time 8h | off")

    def _cmd_jobs(self, args: list[str]) -> None:
        if args and args[0].lower() in ("cancel", "stop", "kill"):
            if len(args) < 2:
                self.say("usage: /jobs cancel <id>")
                return
            job = jobs_mod.get(args[1])
            if job is None:
                self.say(f"no job {args[1]}")
                return
            jobs_mod.cancel(job)
            self.say(f"job {job.id} cancelled")
            return
        running = jobs_mod.active()
        if not running:
            self.say("no background jobs running")
            return
        self.say(f"{len(running)} job(s) running")
        for job in running:
            self.dim(f"  {job.id:<12} {job.label[:28]:<28} {job.script}")

    def _cmd_approve(self, args: list[str]) -> None:
        if not args:
            self.say(approval.confirm())
        elif args[0].lower() in ("all", "*"):
            self.say(approval.confirm("all"))
        else:
            self.say(approval.confirm(args[0]))

    # ---- engagement ----------------------------------------------------
    def _cmd_scope(self, args: list[str]) -> None:
        if not args:
            self.say(f"scope is {engagement.describe()}")
            self.dim("  /scope 192.168.1.0/24 · /scope local")
            return
        value = args[0]
        if value.lower() in ("local", "confirm", "adopt", "here"):
            context = local.discover()
            scope, focus = context.suggest()
            if not scope:
                self.say("nothing to adopt: no routable interface found")
                self.dim("  set it explicitly: /scope 192.168.1.0/24")
                return
            engagement.write(scope)
            # A scope is the network; focus is a deliberate narrowing. Setting
            # the gateway as focus here silently turned every "all hosts" goal
            # into a one-host run.
            engagement.set_focus()
            self.scope_label = engagement.describe()
            self.active_session = ""
            self.task = None
            self.say(f"adopted {self.scope_label}")
            if focus:
                self.dim(f"  gateway {focus}; use /target {focus} to narrow to it")
            self.dim("  /authorize on, then give me a goal")
            return
        import ipaddress

        try:
            normalised = str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            self.say(f"that is not a network: {value}")
            self.dim("  use a CIDR, e.g. /scope 192.168.1.0/24 · or /scope local")
            return
        rel = engagement.write(normalised)
        self.scope_label = engagement.describe()
        self.active_session = ""
        self.task = None
        self.say(f"scope {self.scope_label}")
        self.dim(f"  {rel}")
        if not self.authorized:
            self.dim("  intrusive actions stay read-only until /authorize on")

    def _cmd_target(self, args: list[str]) -> None:
        if not args:
            current = engagement.current()
            focus = ", ".join(str(net) for net in current.focus) if current else ""
            self.say(f"target: {focus or 'whole scope'}")
            return
        if args[0].lower() in ("any", "all", "none", "clear", "off"):
            self.say(engagement.set_focus())
            return
        import ipaddress

        for value in args:
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                self.say(f"not an address: {value}")
                return
        self.say(engagement.set_focus(*args))

    def _cmd_exclude(self, args: list[str]) -> None:
        if not args:
            current = engagement.current()
            rows = [str(net) for net in (current.excluded if current else ())]
            self.say("excluded: " + (", ".join(rows) or "none"))
            return
        if args[0].lower() in ("none", "clear", "off"):
            self.say(engagement.set_excluded())
            return
        self.say(engagement.set_excluded(*args))

    def _cmd_authorize(self, args: list[str]) -> None:
        if args:
            value = args[0].lower()
            if value not in ("on", "off", "yes", "no", "1", "0", "true", "false"):
                self.say("usage: /authorize on|off")
                return
            self.authorized = value in ("on", "yes", "1", "true")
        else:
            self.authorized = not self.authorized
        if self.authorized:
            self.say("authorization on — intrusive actions inside the scope are allowed")
            self.dim("  attack mode still needs a scope; /mode attack then a goal")
        else:
            self.say("authorization off — read-only reconnaissance")

    def _cmd_auto(self, args: list[str]) -> None:
        if args:
            value = args[0].lower()
            if value not in ("on", "off", "yes", "no", "1", "0", "true", "false"):
                self.say("usage: /auto on|off")
                return
            enabled = value in ("on", "yes", "1", "true")
        else:
            enabled = not approval.is_auto()
        approval.set_auto(enabled)
        if enabled:
            self._push(self.chat_lines, "class:chat.warn",
                       f"{GLYPH} auto-approve ON — high-blast actions run without asking")
            self.dim("  every grant is still logged; /auto off restores the prompt")
        else:
            self.say("auto-approve off — high-blast actions ask again")

    def _cmd_noise(self, args: list[str]) -> None:
        if not args:
            current = engagement.current()
            self.say(f"noise: {current.profile if current else 'no engagement'}")
            return
        self.say(engagement.set_profile(args[0]))

    def _cmd_breadth(self, args: list[str]) -> None:
        scope = engagement.current()
        if scope is None:
            self.say("no engagement; set a scope first with /scope")
            return
        if args:
            enabled = args[0].lower() in ("on", "yes", "1", "true")
        else:
            enabled = not scope.breadth
        self.say(engagement.set_breadth(enabled))

    # ---- sessions ------------------------------------------------------
    def _session_rows(self):
        from . import sessionreg as _sessionreg

        return _sessionreg.entries()

    def _cmd_session(self, args: list[str]) -> None:
        from . import sessionreg as _sessionreg
        from . import sessions as sessions_mod

        sub = args[0].lower() if args else "list"
        rest = args[1:]
        if sub in ("list", "ls", ""):
            rows = self._session_rows()
            if not rows:
                self.say("no sessions yet — a run creates one")
                return
            self.say(f"sessions ({len(rows)})")
            for index, entry in enumerate(rows[:15], 1):
                last = (entry.get("runs") or [{}])[-1]
                mark = "*" if entry.get("id") == self.active_session else " "
                label = entry.get("label") or ""
                networks = entry.get("networks") or _sessionreg.networks_of(
                    str(entry.get("scope") or ""))
                where = ", ".join(networks) or str(entry.get("scope") or "?")
                status = str(last.get("status") or "-")
                if status == "running" and not (
                        self.running and entry.get("id") == self.active_session):
                    status = "interrupted"
                self.dim(f" {mark}{index:>2}. {entry.get('id', '?')}  "
                         f"{str(last.get('mode') or '-'):<7} {status:<11} {where[:38]}")
                if label:
                    self.dim(f"       {label[:64]}")
                elif last.get("goal"):
                    self.dim(f"       {str(last.get('goal'))[:64]}")
            self.dim("  /session use <n> · show <n> · resume · new · rename <n> <label>")
            return
        if sub in ("show", "detail"):
            if not rest:
                self.say("usage: /session show <n|id>")
                return
            session, candidates = sessions_mod.find(rest[0])
            if session is None:
                self._session_not_found(rest[0], candidates)
                return
            for line in sessions_mod.detail(session).splitlines():
                self.dim(f"  {line}")
            return
        if sub in ("use", "switch", "open"):
            if not rest:
                self.say("usage: /session use <n|id>")
                return
            if self.running:
                self.say("a run is active — /stop first, then switch")
                return
            session = self._resolve_session(rest[0])
            if not session:
                return
            entry = _sessionreg.get(session) or {}
            networks = entry.get("networks") or _sessionreg.networks_of(
                str(entry.get("scope") or ""))
            if networks:
                engagement.write(networks[0])
            self.scope_label = engagement.describe()
            self.active_session = session
            _sessionreg.activate(session)
            self.task = str(entry.get("task") or "") or None
            last = _sessionreg.last_run(session)
            if last.get("mode") in MODES:
                self.mode = str(last["mode"])
                self.mode_forced = True
            self._load_session_transcript(session)
            self.say(f"session {session}" + (f" · {entry.get('label')}" if entry.get("label") else ""))
            self.dim(f"  scope {self.scope_label}")
            if last:
                last_status = str(last.get("status") or "?")
                if last_status == "running" and not self.running:
                    last_status = "interrupted"
                self.dim(f"  last {last.get('mode', '?')} · {last_status}"
                         f" · {str(last.get('goal', ''))[:70]}")
            self.dim("  /session resume to continue it · /session show for artifacts")
            return
        if sub in ("new", "create"):
            if self.running:
                self.say("a run is active — /stop first")
                return
            scope = engagement.describe()
            if scope == "no scope":
                self.say("set a scope first: /scope local or /scope <cidr>")
                return
            label = " ".join(rest)
            session = _sessionreg.create_for_scope(scope, label)
            self.active_session = session
            self.task = _sessionreg.task_for(scope)
            self._load_session_transcript(session, empty=True)
            self.say(f"new session {session} on {scope}")
            self.dim("  give me a goal when ready")
            return
        if sub in ("resume", "continue"):
            if self.running:
                self.say("a run is active — /stop first")
                return
            session = self._resolve_session(rest[0]) if rest else self.active_session
            if not session:
                self.say("no active session — /session list and /session use <n>")
                return
            last = _sessionreg.last_run(session)
            if not last.get("goal"):
                self.say(f"session {session} has no previous run to resume")
                return
            entry = _sessionreg.get(session) or {}
            networks = entry.get("networks") or _sessionreg.networks_of(
                str(entry.get("scope") or ""))
            if networks:
                engagement.write(networks[0])
                self.scope_label = engagement.describe()
            self.active_session = session
            _sessionreg.activate(session)
            self.task = str(entry.get("task") or "") or None
            mode_name = str(last.get("mode") or "attack")
            if mode_name in MODES:
                self.mode = mode_name
                self.mode_forced = True
            if mode_name == "attack" and not self.authorized:
                self.say("that session was an attack run — /authorize on first")
                return
            self.say(f"resuming session {session}")
            self.start(str(last.get("goal")))
            return
        if sub in ("rename", "label"):
            if len(rest) < 2:
                self.say("usage: /session rename <n|id> <label>")
                return
            session = self._resolve_session(rest[0])
            if not session:
                return
            label = _sessionreg.set_label(session, " ".join(rest[1:]))
            self.say(f"session {session} → {label}")
            return
        # `/sessions 00001` (the old spelling) means "show that session"
        session, candidates = sessions_mod.find(sub)
        if session is not None:
            for line in sessions_mod.detail(session).splitlines():
                self.dim(f"  {line}")
            return
        if candidates:
            self._session_not_found(sub, candidates)
            return
        self.say("usage: /session list|use <n>|show <n>|new|resume|rename <n> <label>")

    def _resolve_session(self, reference: str) -> str:
        from . import sessionreg as _sessionreg

        rows = self._session_rows()
        # `/session use 3` is an index; `/session use 00003` is an id.
        if (reference.isdigit() and not reference.startswith("0")
                and 1 <= int(reference) <= len(rows)):
            return str(rows[int(reference) - 1].get("id") or "")
        session = _sessionreg.resolve(reference)
        if not session:
            self.say(f"no session matches '{reference}'")
            self.dim("  /session list shows the numbered list")
        return session

    def _session_not_found(self, reference: str, candidates) -> None:
        self.say(f"no session matches '{reference}'")
        for item in candidates[:6]:
            self.dim(f"  {item.id}  {item.goal[:60]}")

    def _load_session_transcript(self, session: str, empty: bool = False) -> None:
        """Show the journal tail in the output pane, and clear the activity."""
        from . import vault as vault_mod

        self.chat_lines = [
            ("class:chat.tera", f"{GLYPH} tera"),
            ("class:chat.dim", f"  session {session}"),
            ("class:chat.dim", ""),
        ]
        self.think_lines = [("class:act.dim", "waiting for the next run")]
        self.act_lines = [("class:act.dim", "tool calls appear here")]
        self.act_details = {}
        self.act_expanded = set()
        if empty:
            return
        note = vault_mod.read(f"sessions/{session}/journal.md")
        if note is None:
            self.dim("  (no journal yet)")
            return
        lines = [line for line in note.body.splitlines() if line.strip()]
        tail = lines[-24:]
        if len(lines) > len(tail):
            self.dim(f"  … {len(lines) - len(tail)} earlier lines in the journal")
        for line in tail:
            if line.startswith("#"):
                self._push(self.chat_lines, "class:chat.attack", line[:110])
            else:
                self.dim(f"  {line[:120]}")
        self.dim("")

    # ---- knowledge -----------------------------------------------------
    def _cmd_vault(self, args: list[str]) -> None:
        query = " ".join(args).strip()
        if not query:
            self.say("usage: /vault <query>")
            return
        from . import index as index_mod

        hits = index_mod.search(query, limit=8)
        if not hits:
            self.say(f"vault: nothing for '{query}'")
            return
        self.say(f"vault: {len(hits)} hit(s)")
        for hit in hits:
            self.dim(f"  {hit.rel}  {getattr(hit, 'title', '')[:60]}")

    def _cmd_research(self, args: list[str]) -> None:
        query = " ".join(args).strip()
        if not query:
            self.say("usage: /research <query>")
            return
        try:
            from . import research as research_mod

            self.say(f"researching: {query}")
            self.thinking("web research")
            result = research_mod.quick(query)
        except Exception as exc:  # noqa: BLE001
            self.say(f"research failed: {type(exc).__name__}: {exc}")
            return
        if not result:
            self.say("no results")
            return
        for line in str(result).splitlines()[:20]:
            self.dim(f"  {line[:120]}")

    def _cmd_evidence(self, args: list[str]) -> None:
        import json

        reference = args[0] if args else (self.active_session or "")
        session = self._resolve_session(reference) if reference else ""
        if not session:
            self.say("no active session — /session use <n>")
            return
        path = config.VAULT_DIR / "sessions" / session / "tasks" / "campaign.json"
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.say(f"session {session}: no campaign state")
            return
        rows = []
        for host in (state.get("hosts") or {}).values():
            evidence = host.get("access_evidence") or {}
            if not host.get("access"):
                continue
            if not evidence:
                rows.append(f"{host.get('address')}: claimed {host.get('access')} "
                            "but no evidence — RETRACTED")
                continue
            rows.append(f"{host.get('address')}: {host.get('access')} via "
                        f"{evidence.get('tool')} at {evidence.get('at')}")
            if evidence.get("command"):
                rows.append(f"  command: {evidence['command'][:400]}")
            if evidence.get("output"):
                rows.append("  observed: " + " ".join(
                    str(evidence["output"]).split())[:600])
            rows.append("  confirm: " + str(evidence.get("confirm") or "re-run it"))
        self.say(f"evidence · session {session}")
        for row in rows or ["no access claim with evidence"]:
            self.dim(f"  {row}")

    def _cmd_report(self, args: list[str]) -> None:
        from . import sessions as sessions_mod

        reference = args[0] if args else (self.active_session or "engagement")
        try:
            task = sessions_mod.resolve_task(reference)
        except ValueError as exc:
            self.say(str(exc))
            return
        written = report.write(task, session=self.active_session or None)
        self.say(f"report: {written}")

    # ---- shutdown ------------------------------------------------------
    def _cancel_run(self, why: str) -> None:
        if not self.running:
            self.say("nothing is running")
            return
        self.cancelled = True
        try:
            approval.clear_waiters()
        except Exception:  # noqa: BLE001
            pass
        cancelled = []
        try:
            cancelled = jobs_mod.cancel_all()
        except Exception:  # noqa: BLE001
            pass
        self._push(self.chat_lines, "class:chat.warn",
                   f"    ⚡ {why} — cancelling"
                   + (f" {len(cancelled)} job(s)" if cancelled else ""))
        self.dim("  the current model step must return; the loop stops at the next boundary")
        self._shutting_down = False

    def _shutdown(self, why: str) -> None:
        if getattr(self, "_shutting_down", False):
            return
        self._shutting_down = True
        self.cancelled = True
        try:
            approval.clear_waiters()
        except Exception:  # noqa: BLE001
            pass
        try:
            jobs_mod.cancel_all()
        except Exception:  # noqa: BLE001
            pass
        self._breadcrumb(f"shutdown: {why}")
        try:
            if self.app is not None:
                self.app.exit()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------- run
    def choose_mode(self, goal: str) -> tuple[str, str]:
        """The mode this run will use, and why.

        An explicit /mode wins outright. Before this, `/mode utility` followed by
        any goal containing a word like "scan" or "exploit" silently ran as
        attack - which is exactly what the console showed.
        """
        if self.mode_forced:
            return self.mode, "chosen with /mode"
        classified = persona.classify(goal, self.mode)
        if classified != self.mode:
            return classified, "classified from the request"
        if classified == "utility":
            return classified, "nothing to act on"
        return classified, "kept from the last run"

    def start(self, goal: str) -> None:
        mode_name, why = self.choose_mode(goal)
        self.mode = mode_name
        mode = get_mode(mode_name)
        if self.model:
            mode.model_key = self.model
        # None = the mode's default; 0 = deliberately unlimited
        if self.iterations is not None:
            mode.max_iterations = self.iterations

        if mode_name == "attack":
            scope = engagement.current()
            if scope is None or not scope.networks:
                self._push(self.chat_lines, "class:chat.warn",
                           f"{GLYPH} nothing started: attack mode needs a scope")
                self.dim("  /local confirm  (or /scope 192.168.1.0/24)")
                return
            from . import sessionreg

            mode.task = self.task or sessionreg.task_for(scope.describe())
            mode.objective = getattr(mode, "objective", "") or goal
            if not self.authorized:
                # Say it plainly and stop: the run would refuse at preflight
                # anyway, and a round trip through the model to learn that
                # costs the operator minutes.
                self._push(self.chat_lines, "class:chat.warn",
                           f"{GLYPH} nothing started: attack mode needs /auth")
                self.dim("  type /auth, then send the goal again. "
                         "No scan runs without it.")
                return

        self.running = True
        self.cancelled = False
        self._run_started = time.time()
        self._next_up = ""
        self.current_goal = goal
        self.started = time.time()
        self.steering = []
        self.current_tool = ""
        self.phase = ""
        self._stream_open = False
        self._stream_buf = ""
        self._open_tool: int | None = None
        # attack run state: the iteration counter shown in the pane title
        self.attack_iteration: tuple[int, int] = (0, 0)
        self.cancelled = False
        self._run_name = mode_name
        self.think_lines = [("class:act.dim", "waiting for the model…")]
        self.act_lines = [("class:act.iter", f"── {mode_name} · starting ─────────────")]
        self.act_details = {}
        self.act_expanded = set()
        self._start_attack_pane(mode)
        self.avatar.set_state("working")
        self.scroll_back["console"] = 0
        self.scroll_back["thinking"] = 0
        self.scroll_back["execution"] = 0
        self.follow["console"] = True
        self.follow["thinking"] = True
        self.follow["execution"] = True
        if mode_name != "attack":
            self._push(self.chat_lines, "class:chat.run", f"    {GLYPH} {mode_name}")
        else:
            self._push(self.chat_lines, "class:chat.dim", f"    mode attack ({why})")
        limit = int(mode.max_iterations or 0)
        budget = f" · {limit} pass{'es' if limit != 1 else ''}" if limit else " · unattended"
        self._push(self.chat_lines, "class:chat.step",
                   f"         starting {mode_name} run{budget}…")
        self._sync()
        # A DAEMON worker, not the default executor: asyncio.run joins executor
        # threads on exit, which is why /quit used to hang until the current
        # model call finished. A daemon thread is abandoned at process exit
        # after _shutdown has cancelled jobs and the worker has had time to
        # close its journal.
        self._worker = threading.Thread(
            target=self._run_blocking, args=(mode, goal),
            name="tera-run", daemon=True)
        self._worker.start()

    def _attack_readiness(self) -> None:
        """What attack mode still needs before it can start."""
        try:
            scope = engagement.current()
        except Exception:  # noqa: BLE001
            scope = None
        ready = True
        if scope is None or not scope.networks:
            self.dim("  needs a scope: /local confirm or /scope 192.168.1.0/24")
            ready = False
        else:
            self.dim(f"  scope {', '.join(str(n) for n in scope.networks)}")
        if not self.authorized:
            self.dim("  needs authorization: /auth")
            ready = False
        if ready:
            self.dim("  ready - give me a goal and I will start")
        else:
            self.dim("  give me a goal once those are set")

    def _start_attack_pane(self, mode) -> None:
        """A run owns the execution pane: the placeholder goes, the feed starts."""
        if self.mode != "attack":
            return
        self.act_lines = []
        self.act_details = {}
        self.act_expanded = set()
        self.scroll_back["execution"] = 0
        self.follow["execution"] = True
        self.attack_iteration = (1, mode.max_iterations)
        try:
            self.scope_label = engagement.describe()
        except Exception:  # noqa: BLE001
            self.scope_label = ""
        self._sync()

    def _drain_steering(self) -> list[str]:
        """Take whatever the Operator typed while the run was active."""
        drained = list(self.steering)
        self.steering.clear()
        return drained

    def _run_blocking(self, mode, goal: str) -> None:
        """Worker thread. Never touches the UI directly — only the queue."""

        def on_event(tool: str, detail: str) -> None:
            self.queue.put(("tool", tool, detail))

        def on_reasoning(text: str) -> None:
            self.queue.put(("reason", text, ""))

        def on_token(text: str) -> None:
            self.queue.put(("token", text, ""))

        def on_tool_call(name: str, arguments: str) -> None:
            self.queue.put(("tool_call", str(name), str(arguments or "")))

        def on_tool_result(name: str, output: str) -> None:
            self.queue.put(("tool_result", str(output or ""), name))

        def echo(message: str) -> None:
            self.queue.put(("echo", str(message), ""))

        def on_session(session: str) -> None:
            self.queue.put(("session", session, ""))

        def on_stage(iteration: int, total: int, text: str) -> None:
            self.queue.put(("stage", (iteration, total), text))

        def on_approval(tool: str, detail: str, token: str, wait: float) -> None:
            self.queue.put(("approval", (tool, detail, token, wait), ""))

        def steering() -> list[str]:
            return self._drain_steering()

        def on_phase(name: str) -> None:
            self.queue.put(("phase", name, ""))

        self._facts = set()

        def on_facts(facts: set[str]) -> None:
            self.queue.put(("facts", facts, ""))

        self._run_mode = mode
        try:
            runner = Runner(
                mode,
                authorized=self.authorized,
                echo=echo,
                on_event=on_event,
                on_reasoning=on_reasoning,
                steering=steering,
                should_stop=lambda: self.cancelled,
                on_phase=on_phase,
                on_facts=on_facts,
                on_stage=on_stage,
                on_session=on_session,
                on_approval=on_approval,
                on_token=on_token,
                on_tool_call=on_tool_call,
                on_tool_result=on_tool_result,
                interactive=True,
                session=self.active_session or None,
                time_budget=self.time_budget,
            )
            result = runner.run(goal)
            self.queue.put(("done", result, ""))
        except Exception as exc:  # noqa: BLE001
            self._crash("run", exc)
            self.queue.put(("crash", f"{type(exc).__name__}: {exc}", ""))

    # ------------------------------------------------------------------ feed
    def paint_feed(self, force: bool = False) -> None:
        """Draw the filtered emote inside the monitor box.

        The box itself is text drawn by prompt_toolkit; the picture is painted
        over the blank interior with a graphics escape sequence, then the cursor
        is put back. Repainting is driven by the expression changing and by a
        slow heartbeat, which also heals a full-screen redraw.
        """
        if not self.image_mode:
            return
        try:
            emote = self.avatar.current_expression()
            now = time.time()
            if not force and emote == self._painted_emote and now - self._paint_clock < 2.0:
                return
            row, col, cols, rows = self.feed_origin()
            picture = imagery.load_emote_box(emote, cols, rows)
            if picture is None:
                return
            if self.image_protocol == "kitty":
                data = imagery.kitty_data(picture)
            else:
                data = imagery.sixel_data(picture)
            if not data:
                return
            # centre the picture inside the interior; it is narrower than the box
            cell_w, _cell_h = imagery.cell_pixels()
            picture_cells = max(1, picture.width // max(1, cell_w))
            left = col + max(0, (cols - picture_cells) // 2)
            # prompt_toolkit's Output takes STR, not bytes: passing bytes made
            # the paint raise inside the try below, the catch quietly disabled
            # images, and the box stayed empty. latin-1 keeps every byte intact.
            output = self.app.output
            output.write_raw("\x1b7")                      # remember the cursor
            output.write_raw(f"\x1b[{row + 1};{left + 1}H")
            output.write_raw(data.decode("latin-1"))
            output.write_raw("\x1b8")                      # put it back
            output.flush()
            self._painted_emote = emote
            self._paint_clock = now
        except Exception as exc:  # noqa: BLE001
            # a terminal that cannot draw pictures must not lose the interface,
            # but this must never be silent again - the empty box was invisible
            self.image_mode = False
            self._feed_error = f"{type(exc).__name__}: {exc}"
            self._breadcrumb(f"feed disabled: {self._feed_error}")

    # ------------------------------------------------------------------ pump
    async def pump(self, app: Application) -> None:
        while True:
            # 10 Hz was enough to burn ~60% of a core while idle after a run.
            # 6 Hz still feels live, and invalidate only when something changed
            # or the clock/avatar heartbeat is due.
            await asyncio.sleep(0.15)
            # the picture is a bitmap: repaint it only when the expression
            # changes or the heartbeat says the screen may have been redrawn,
            # never on every frame, or a sixel image flickers
            self.paint_feed()
            if self.image_mode:
                second = int(time.time())
                if second != getattr(self, "_clock_second", -1):
                    self._clock_second = second
                    try:
                        self.app.invalidate()
                    except Exception:  # noqa: BLE001
                        pass
            dirty = False
            while True:
                try:
                    kind, payload, extra = self.queue.get_nowait()
                except queue.Empty:
                    break
                dirty = True
                try:
                    self._consume(kind, payload, extra)
                except Exception as exc:  # noqa: BLE001
                    self._crash("consume", exc)
            if self.image_mode:
                self._tick_count = getattr(self, "_tick_count", 0) + 1
                if self._tick_count % 25 == 0:      # every ~2.5s, not 0.6s
                    self.avatar.tick()
            else:
                self.avatar.tick()
            if dirty:
                self._sync()
            now = time.time()
            if dirty or now - getattr(self, "_last_invalidate", 0.0) >= 0.5:
                self._last_invalidate = now
                app.invalidate()

    def _consume_stage(self, payload, detail: str) -> None:
        """Live workflow progress: the iteration banner and each stage as it lands."""
        import json as _json

        iteration, total = payload
        iteration, total = int(iteration), int(total)
        self.attack_iteration = (iteration, total)

        if detail == "start":
            label = f"{iteration}/{total}" if total else f"{iteration}"
            self._close_stream()
            self._push(self.act_lines, "class:act.iter",
                       f"── pass {label} " + "─" * 20)
            self._push(self.act_lines, "class:act.dim", "")
            self.follow["execution"] = True
            self.scroll_back["execution"] = 0
            return

        try:
            stage = _json.loads(detail)
        except (ValueError, TypeError):
            stage = {"name": str(detail), "ok": True, "detail": ""}

        name = str(stage.get("name") or "")
        ok = bool(stage.get("ok", True))
        text = str(stage.get("detail") or "")

        if name == "recap":
            # the operator's summary: what this pass found, in plain sentences,
            # in the console where conversation lives
            self._push(self.chat_lines, "class:chat.tera", f"{GLYPH} {text}")
            self._push(self.chat_lines, "class:chat.dim", "")
            self.avatar.set_state("working")
            return
        if name == "think":
            self._close_stream()
            self._push(self.think_lines, "class:act.think", f"   · {text[:150]}")
            self.avatar.set_state("thinking")
            return
        if name in ("execute", "monitor", "recon"):
            self.avatar.set_state("working")
        elif name in ("completion", "review"):
            self.avatar.set_state("thinking" if ok else "blocked")
        mark = "✓" if ok else "✗"
        style = "class:act.ok" if ok else "class:act.fail"
        index = len(self.act_lines)
        self._push(self.act_lines, style, f" {mark} {name:<11} {text[:110]}")

        # a stage that ran a command keeps the full output for expanding
        output = str(stage.get("output") or "")
        if output:
            self.act_details[index] = [
                ("class:act.detailhead", f"   {name} — details"),
                *[("class:act.detail", f"   {line[:160]}")
                  for line in output.splitlines()[:14]],
            ]

    def _consume(self, kind: str, payload, extra: str) -> None:
        """Console = run progress and status. Execution = commands and reasoning."""
        if kind in ("tool", "reason", "echo") and self.running:
            self._feed_started = True
        self.avatar.set_state("working")

        if kind == "tool_call":
            # final_answer is the finish contract, not a tool on the target:
            # do not bury the pane in its JSON argument
            if str(payload) == "final_answer":
                self._close_stream()
                self._push(self.think_lines, "class:act.ok", "   ✓ final answer")
                return
            # the model is about to call a tool: open its card before the tool
            # returns, so a 40-second scan is visible while it runs
            self.current_tool = f"{payload} {str(extra)[:50]}"
            self._close_stream()
            self._open_tool = len(self.act_lines)
            self.act_lines.append(("class:act.tool", f"▸ {payload}"))
            if str(extra).strip():
                self.act_lines.append(("class:act.dim", f"  → {str(extra)[:110]}"))
                self.act_details.setdefault(self._open_tool, []).append(
                    ("class:act.detailhead", f"   {payload} — call"))
                self.act_details[self._open_tool].extend(
                    ("class:act.detail", f"   {line[:160]}")
                    for line in str(extra).splitlines()[:10])
        elif kind == "tool":
            self.current_tool = f"{payload} {extra[:60]}"
            self._close_stream()
            index = getattr(self, "_open_tool", None)
            if index is None or index >= len(self.act_lines) \
                    or not self.act_lines[index][1].startswith(f"▸ {payload}"):
                index = len(self.act_lines)
                self.act_lines.append(("class:act.tool", f"▸ {payload}"))
                if str(extra).strip():
                    self.act_lines.append(("class:act.dim", f"  {str(extra)[:96]}"))
            self._open_tool = None
            # keep the raw call/args for Ctrl-E, but only when there is enough
            # of it to be worth a second look
            if str(extra).strip() and (len(str(extra)) > 96 or "\n" in str(extra)):
                self.act_details[index] = [
                    ("class:act.detailhead", f"   {payload} — call"),
                    *[("class:act.detail", f"   {line[:160]}")
                      for line in str(extra).splitlines()[:12]],
                ]
        elif kind == "tool_result":
            # the model's tool returned; the card is already there. Keep the
            # first lines for expansion instead of dumping them in the pane.
            text = str(payload or "").strip()
            if text and extra == "final_answer":
                return
            if text:
                for index in range(len(self.act_lines) - 1, -1, -1):
                    style, _line = self.act_lines[index]
                    if style == "class:act.tool":
                        self.act_details.setdefault(index, []).extend([
                            ("class:act.detailhead", "   result"),
                            *[("class:act.detail", f"   {line[:160]}")
                              for line in text.splitlines()[:14]],
                        ])
                        lowered = text.lower()
                        bad = lowered.startswith(("error", "blocked", "failed", "refused")) \
                            or "error:" in lowered[:40]
                        mark = "✗" if bad else "✓"
                        style = "class:act.fail" if bad else "class:act.ok"
                        self.act_lines.append((style, f"  {mark} {text.splitlines()[0][:90]}"))
                        break
        elif kind == "token":
            if self.detail != "normal":
                self._stream(str(payload or ""))
        elif kind == "session":
            # the run's identity, so the operator can reference it later
            self.attack_session = str(payload)
            started = getattr(getattr(self, "_run_mode", None), "name", "run")
            self._push(self.chat_lines, "class:chat.attack",
                       f"{GLYPH} {started} started")
            self._push(self.chat_lines, "class:chat.dim",
                       f"  session {self.attack_session}")
            self._push(self.chat_lines, "class:chat.dim", "")
        elif kind == "stage":
            self._consume_stage(payload, extra)
        elif kind == "say":
            self.avatar.set_state("idle")
            self.say(str(payload))
        elif kind == "approval":
            tool, detail, token, wait = payload
            seconds = int(wait) if wait else 0
            self._push(self.chat_lines, "class:chat.warn",
                       f"{GLYPH} approval needed: {tool} {detail}".rstrip())
            self._push(self.chat_lines, "class:chat.ok",
                       f"  /approve {token}   — or just /approve   (token {token})"
                       + (f"   {seconds}s left" if seconds else
                          "   (no wait in this mode)"))
            self._push(self.chat_lines, "class:chat.dim",
                       "  /auto on stops asking for the rest of the session")
            self._push(self.chat_lines, "class:chat.dim", "")
            self._push(self.act_lines, "class:act.fail",
                       f" ! approval needed: {tool} -> /approve {token}")
            self.avatar.set_state("alert")
        elif kind == "wait":
            # the container is still working on the same command: say so
            self.current_tool = f"waiting {payload}"
            self.avatar.set_state("working")
        elif kind == "reason":
            text = str(payload or "").strip()
            lowered = text.lower()
            if not text or "calling tools" in lowered or "{'id':" in lowered:
                return
            status, _sep, detail = text.partition(":")
            status = status.strip().lower()
            style, mark = {
                "progress": ("class:chat.ok", "✓"),
                "vuln": ("class:chat.ok", "✓"),
                "done": ("class:chat.ok", "✓"),
                "dead_end": ("class:chat.warn", "✗"),
                "error": ("class:chat.err", "✗"),
                "blocked": ("class:chat.err", "✗"),
            }.get(status, ("class:chat.step", "·"))
            body = detail.strip() or status
            self._close_stream()
            self._push(self.think_lines, style, f"   {mark} {body}")
        elif kind == "echo":
            text = str(payload).strip()
            if text and not text.lower().startswith(("model:", "scope ")):
                self._push(self.act_lines, "class:act.dim", f"  {text[:120]}")
        elif kind == "phase":
            self.phase = str(payload or "")
        elif kind == "facts":
            self._facts = set(payload or ())
            self._sheet_cache = None
        elif kind == "crash":
            self.running = False
            self._close_stream()
            self.avatar.set_state("blocked")
            self._push(self.chat_lines, "class:chat.err", f"{GLYPH} crash · {payload[:150]}")
        elif kind == "done":
            result = payload
            self._breadcrumb(f"run end {result.status} iter={result.iterations} "
                             f"{resources.describe()}")
            self.running = False
            self._close_stream()
            if getattr(result, "session", ""):
                self.active_session = result.session
                try:
                    from . import sessionreg as _sessionreg
                    _sessionreg.activate(result.session)
                except Exception:  # noqa: BLE001
                    pass
            self.phase = ""
            self.avatar.set_state("done" if result.done else "blocked")
            style = "class:chat.ok" if result.done else "class:chat.warn"
            self.phase = ""
            self.avatar.set_state("done" if result.done else "blocked")
            self._push(self.chat_lines, style, f"{GLYPH} complete" if result.done else f"{GLYPH} stopped")
            self._push(self.chat_lines, "class:chat.dim",
                       f"  {result.status} · {result.iterations} iter · {result.seconds:.0f}s")
            if result.verdict.summary:
                self._push(self.chat_lines, "class:chat.dim", f"  {result.verdict.summary[:300]}")
            if result.done and result.verdict.evidence:
                self._push(self.chat_lines, "class:chat.ok", "  PROOF")
                for item in result.verdict.evidence[:10]:
                    self._push(self.chat_lines, "class:chat.dim", f"    {item[:300]}")
            elif result.done and self.mode in ("attack",):
                self._push(self.chat_lines, "class:chat.warn",
                           "  no proof chain was recorded — treat the win as unconfirmed")
            self._push(self.chat_lines, "class:chat.tera", f"{GLYPH} tera")
            self._push(self.chat_lines, "class:chat.dim", f"  {persona.summarise(result)}")
            self.follow["console"] = True
            self.scroll_back["console"] = 0

    # ------------------------------------------------------------------- main
    async def main_async(self) -> int:
        # the workbench is frozen between sessions: thaw it for this one
        from . import container

        note = container.wake()
        if note:
            self.dim(f"  {note}")
        app = self.build_application()
        pump = asyncio.ensure_future(self.pump(app))
        # A closed terminal sends SIGHUP/SIGTERM, not a key: without a handler
        # the process died and left scans running inside the container. Route
        # both to the same shutdown path as /quit.
        previous = {}
        for sig in (signal.SIGTERM, signal.SIGHUP):
            try:
                previous[sig] = signal.getsignal(sig)
                signal.signal(
                    sig,
                    lambda number, _frame: app.loop.call_soon_threadsafe(
                        self._shutdown, f"signal {number}"),
                )
            except (ValueError, OSError):
                pass
        try:
            await app.run_async()
        except SystemExit:
            pass
        finally:
            for sig, handler in previous.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass
            self.cancelled = True
            try:
                approval.clear_waiters()
            except Exception:  # noqa: BLE001
                pass
            # stop scripts first, then wait briefly for the worker to close its
            # journal; freeze only when nothing is still writing
            try:
                jobs_mod.cancel_all()
            except Exception:  # noqa: BLE001
                pass
            try:
                pump.cancel()
            except Exception:  # noqa: BLE001
                pass
            worker = self._worker
            if worker is not None and worker.is_alive():
                worker.join(timeout=3.0)
            if worker is not None and worker.is_alive():
                self._breadcrumb("shutdown: worker still running; workbench left thawed")
            else:
                try:
                    frozen = container.freeze()
                except Exception as exc:  # noqa: BLE001
                    frozen = ""
                    self._breadcrumb(f"freeze failed: {type(exc).__name__}: {exc}")
                if frozen:
                    self._breadcrumb(frozen)
        return 0

    def run(self) -> int:
        try:
            return asyncio.run(self.main_async())
        except (KeyboardInterrupt, SystemExit):
            return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    model = None
    for index, item in enumerate(argv):
        if item == "--model" and index + 1 < len(argv):
            model = argv[index + 1]

    if not sys.stdin.isatty():
        print("TERA needs an interactive terminal. Run ./tera from a real shell.")
        return 2
    return Tera(model=model).run()


if __name__ == "__main__":
    raise SystemExit(main())
