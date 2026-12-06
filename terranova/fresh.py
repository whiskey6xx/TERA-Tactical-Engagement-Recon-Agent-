"""Return the vault to a factory state, safely.

`/fresh` is the only destructive command in the interface. It archives the
entire current vault next to it, then rebuilds the shipped layout: templates,
internal skills, scenario runbooks, an empty KB/journal, and an empty session
registry. The index is rebuilt from the new files.

The code, the container, the model and the SD-card library survive. Only the
engagement state is reset.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import config


def _backup_path(root: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    candidate = root.with_name(f"{root.name}.fresh-backup-{stamp}")
    index = 1
    while candidate.exists():
        candidate = root.with_name(f"{root.name}.fresh-backup-{stamp}-{index}")
        index += 1
    return candidate


def _seed_runbooks() -> None:
    script = Path(__file__).resolve().parent.parent / "scripts" / "seed-runbooks.py"
    if not script.is_file():
        return
    env = dict(os.environ)
    env["TERANOVA_VAULT"] = str(config.VAULT_DIR)
    proc = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(script.parent.parent), env=env, capture_output=True,
        text=True, timeout=120, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "runbook seed failed: "
            + (proc.stderr or proc.stdout or f"exit {proc.returncode}")[:300])


_LIBRARY_KB = (
    "enterprise-firewalls", "enterprise-switching", "consumer-routers",
    "appliances", "enterprise-identity", "techniques",
)


def _restore_library(backup: Path | None, root: Path) -> list[str]:
    """Keep the shipped/class knowledge library; reset only engagement state.

    The base seed has 37 templates and 35 runbooks. The class library is larger
    and was authored into the vault, so a fresh install restores those folders
    from the archive instead of throwing them away. Learned root-level
    templates, drafts and generated research notes are deliberately not kept.
    """
    if backup is None or not backup.is_dir():
        return []
    restored: list[str] = []
    for area, source in (("templates", backup / "templates"),
                         ("runbooks", backup / "runbooks")):
        if not source.is_dir():
            continue
        for child in sorted(source.iterdir()):
            if not child.is_dir() or child.name in ("_drafts",):
                continue
            if area == "runbooks" and not (child / "RUNBOOK.md").is_file() \
                    and not any(child.rglob("RUNBOOK.md")):
                continue
            target = root / area / child.name
            try:
                shutil.copytree(child, target, dirs_exist_ok=True)
                restored.append(f"{area}/{child.name}")
            except OSError:
                continue
    for name in _LIBRARY_KB:
        source = backup / "kb" / name
        if not source.is_dir():
            continue
        try:
            shutil.copytree(source, root / "kb" / name, dirs_exist_ok=True)
            restored.append(f"kb/{name}")
        except OSError:
            continue
    return restored


def fresh_install() -> dict:
    """Archive the vault and rebuild a clean one. Returns a summary dict.

    Raises on failure; the previous vault is restored if the rebuild fails.
    """
    from . import approval, index, jobs, sessionctx, vault

    try:
        jobs.cancel_all()
    except Exception:  # noqa: BLE001
        pass
    try:
        approval.clear_waiters()
    except Exception:  # noqa: BLE001
        approval.set_auto(False)
    approval.set_auto(False)
    sessionctx.reset()

    root = config.VAULT_DIR
    backup = _backup_path(root) if root.exists() else None
    if backup is not None:
        shutil.move(str(root), str(backup))
    try:
        vault.ensure_layout()
        _seed_runbooks()
        restored = _restore_library(backup, root)
        changed = index.reindex(force=True)
    except Exception:
        # Never leave the operator with a half-built vault.
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)
        if backup is not None and backup.exists():
            shutil.move(str(backup), str(root))
        raise
    from . import planner, runbooks

    return {
        "backup": str(backup) if backup is not None else "",
        "indexed": changed,
        "templates": len(planner.load()),
        "runbooks": len(runbooks.catalog(refresh=True)),
        "restored": restored,
    }


__all__ = ["fresh_install"]
