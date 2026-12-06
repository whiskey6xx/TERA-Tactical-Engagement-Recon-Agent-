"""Background automation scripts that run in the container.

A template step can be a *script* rather than a command: TERA writes a bash file,
starts it in the workbench, and moves on. The script can run for minutes - a
full nmap sweep, nuclei run, or a generated orchestration - while the interface
and the model stay responsive. Results are read back from the job's log, so a
megabyte of scan output never lands in the model's context.

This is also what lets the agent author its own automation instead of firing
single commands: `run_script` takes a body, saves it under
`vault/scripts/<task>/`, and starts it as a job.

State is on disk (`sessions/_system/jobs.json`) so a restarted interface can still
find a job that is out there running, tail it, or kill it.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import config, sandbox, workspace

EXIT_MARK = "JOB-EXIT:"
_SCRIPT_DIR = "scripts"


@dataclass
class Job:
    id: str
    task: str
    label: str
    script: str
    log: str
    pid: int
    started: str
    status: str = "running"        # running | done | failed | lost | cancelled
    exit_code: int | None = None
    host: bool = False

    def to_dict(self) -> dict:
        return {
            "id": self.id, "task": self.task, "label": self.label,
            "script": self.script, "log": self.log, "pid": self.pid,
            "started": self.started, "status": self.status,
            "exit_code": self.exit_code, "host": self.host,
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "Job":
        return cls(
            id=str(raw.get("id")), task=str(raw.get("task") or ""),
            label=str(raw.get("label") or ""), script=str(raw.get("script") or ""),
            log=str(raw.get("log") or ""), pid=int(raw.get("pid") or 0),
            started=str(raw.get("started") or ""),
            status=str(raw.get("status") or "running"),
            exit_code=raw.get("exit_code"),
            host=bool(raw.get("host")),
        )


def _state_path() -> Path:
    return config.VAULT_DIR / "sessions" / "_system" / "jobs.json"


def _load() -> list[Job]:
    try:
        raw = json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    return [Job.from_dict(item) for item in raw if isinstance(item, dict)]


def _save(jobs: list[Job]) -> None:
    path = _state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps([job.to_dict() for job in jobs], indent=1),
                       encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _update(job: Job) -> None:
    jobs = _load()
    for index, existing in enumerate(jobs):
        if existing.id == job.id:
            jobs[index] = job
            break
    else:
        jobs.append(job)
    _save(jobs)


def _script_root(task: str, session: str = "") -> Path:
    if session:
        return workspace.scripts(session)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", task or "engagement")[:60]
    root = config.VAULT_DIR / _SCRIPT_DIR / safe
    root.mkdir(parents=True, exist_ok=True)
    return root


def _alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _tail_text(path: Path, limit: int = 6000) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[-limit:]


def _exit_from_log(path: Path) -> int | None:
    match = None
    for match in re.finditer(rf"{re.escape(EXIT_MARK)}(\d+)", _tail_text(path, 20000)):
        pass
    return int(match.group(1)) if match else None


def refresh(job: Job) -> Job:
    """Read the log and process table; settle running -> done/failed."""
    if job.status not in ("running",):
        return job
    log_path = Path(job.log) if job.log else None
    code = _exit_from_log(log_path) if log_path else None
    if code is not None:
        job.exit_code = code
        job.status = "done" if code == 0 else "failed"
    elif not _alive(job.pid):
        job.status = "lost"          # wrapper died without writing its marker
    if job.status != "running":
        _update(job)
    return job


def _dry() -> bool:
    return os.environ.get("TERANOVA_JOBS", "").strip().lower() in ("0", "off", "dry")


def spawn(body: str, *, task: str = "engagement", label: str = "",
          host: bool = False, session: str = "") -> Job:
    """Write a script and start it detached. Returns immediately."""
    root = _script_root(task, session=session)
    job_id = f"{datetime.now().strftime('%H%M%S')}-{secrets.token_hex(2)}"
    script_path = root / f"{job_id}.sh"
    log_path = root / f"{job_id}.log"
    script = ("#!/bin/bash\n"
              "# Generated by TERA. Exit marker is appended automatically.\n"
              "set -o pipefail\n"
              f"{body.rstrip()}\n"
              f"echo \"{EXIT_MARK}$?\"\n")
    script_path.write_text(script, encoding="utf-8")
    script_path.chmod(0o755)

    log_path.write_text(
        f"# job {job_id} - {label or 'automation'}\n"
        f"# script: {script_path}\n"
        f"# started: {vault_stamp()}\n"
        f"# {'=' * 60}\n",
        encoding="utf-8",
    )
    if _dry():
        log_path.write_text(f"# dry run; script {script_path}\nJOB-EXIT:0\n",
                            encoding="utf-8")
        job = Job(id=job_id, task=task, label=label, script=str(script_path),
                  log=str(log_path), pid=0, started=vault_stamp(), status="done",
                  exit_code=0, host=host)
        _update(job)
        return job
    argv = (["bash", "-lc", f"bash {script_path}"] if host
            else sandbox.backend().wrap(["bash", str(script_path)]))
    try:
        log_handle = log_path.open("a", encoding="utf-8")
        proc = subprocess.Popen(
            argv, stdout=log_handle, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True, cwd=str(config.VAULT_DIR),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log_path.write_text(f"# job failed to start: {exc}\n", encoding="utf-8")
        job = Job(id=job_id, task=task, label=label, script=str(script_path),
                  log=str(log_path), pid=0, started=vault_stamp(), status="failed",
                  host=host)
        _update(job)
        return job
    job = Job(id=job_id, task=task, label=label, script=str(script_path),
              log=str(log_path), pid=proc.pid, started=vault_stamp(), host=host)
    _update(job)
    return job


def vault_stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get(job_id: str) -> Job | None:
    for job in _load():
        if job.id == job_id:
            return refresh(job)
    return None


def active(task: str = "") -> list[Job]:
    jobs = [refresh(job) for job in _load() if job.status == "running"]
    return [job for job in jobs if not task or job.task == task]


def tail(job: Job, limit: int = 6000) -> str:
    return _tail_text(Path(job.log), limit)


def wait(job: Job, timeout: float = 0) -> Job:
    deadline = time.time() + timeout if timeout else 0
    while True:
        job = refresh(job)
        if job.status != "running":
            return job
        if deadline and time.time() >= deadline:
            return job
        time.sleep(1.5)


def cancel(job: Job) -> Job:
    """Stop a job: the process group on the host, and the script in the container."""
    if job.status == "running":
        try:
            os.killpg(job.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            name = Path(job.script).name
            argv = sandbox.backend().wrap(
                ["sh", "-lc", f"pkill -f {shlex.quote(name)} || true"])
            subprocess.run(argv, capture_output=True, timeout=15, check=False,
                           stdin=subprocess.DEVNULL)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
        try:
            os.killpg(job.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        job.status = "cancelled"
        _update(job)
    return job


def cancel_all(task: str = "") -> list[Job]:
    return [cancel(job) for job in active(task)]


def prune(keep: int = 100) -> int:
    """Forget old finished jobs; their logs stay on disk."""
    jobs = _load()
    finished = [job for job in jobs if job.status != "running"]
    running = [job for job in jobs if job.status == "running"]
    drop = len(finished) - keep
    if drop <= 0:
        return 0
    finished = finished[drop:]
    _save(running + finished)
    return drop


__all__ = ["Job", "active", "cancel", "cancel_all", "get", "prune", "refresh",
           "spawn", "tail", "wait", "EXIT_MARK"]
