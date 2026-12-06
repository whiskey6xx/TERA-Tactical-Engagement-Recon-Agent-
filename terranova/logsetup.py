"""Keep library logging out of the terminal.

A full-screen TUI owns every cell on the screen. When litellm, httpx or
smolagents log to stderr - one retry warning, one stack trace on a failed model
call - the text lands at the bottom of the frame and eats the interface. That is
what "a bunch of litellm errors down at the bottom" was.

So: when the interface starts, every noisy logger is pointed at
`vault/sessions/_system/tera.log` and the stderr handlers are removed. The file is the
place to look after a bad run, and the screen stays intact.
"""

from __future__ import annotations

import logging
from pathlib import Path

NOISY = ("LiteLLM", "LiteLLM Router", "LiteLLM Proxy", "httpx", "httpcore",
         "openai", "smolagents", "urllib3", "asyncio")


def to_file(path: str | Path | None = None, level: int = logging.WARNING) -> Path:
    """Route library logging to a file; return the log path."""
    from . import config

    log_path = Path(path) if path else config.VAULT_DIR / "sessions" / "_system" / "tera.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()

    # drop anything that would write to the terminal
    for handler in list(root.handlers):
        if isinstance(handler, logging.StreamHandler) and not isinstance(
                handler, logging.FileHandler):
            root.removeHandler(handler)

    already = any(isinstance(handler, logging.FileHandler)
                  and Path(getattr(handler, "baseFilename", "")) == log_path
                  for handler in root.handlers)
    if not already:
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(file_handler)
    root.setLevel(level)

    for name in NOISY:
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = True
        logger.setLevel(level)

    try:
        import litellm

        litellm.suppress_debug_info = True           # no banner printing
        litellm.set_verbose = False
    except Exception:  # noqa: BLE001
        pass
    return log_path


__all__ = ["NOISY", "to_file"]
