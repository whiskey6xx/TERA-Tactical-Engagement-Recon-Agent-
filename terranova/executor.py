"""Run a rendered attack plan and review what came back.

The executor is deliberately dull: it walks the plan's steps, calls the tool or
runs the shell command, collects output, and hands the text to the perceptor so
the result becomes facts rather than an opinion. The model is not in this path
at all - that is the point.

Review is a set of checks, not a vibe:

    did the step run at all?
    did it produce the facts the template was after?
    is the template's success condition met?

If not, the plan failed, and the loop goes back to picking a different template
with the extra facts it just learned.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

from . import percept, planner, sandbox

# A single shell step may not run longer than this, whatever the template says.
STEP_TIMEOUT = 180


@dataclass
class StepResult:
    name: str
    ok: bool
    output: str = ""
    facts: set[str] = field(default_factory=set)
    skipped: str = ""
    job: str = ""                 # a background job started by this step


@dataclass
class Report:
    template: str
    target: str
    steps: list[StepResult] = field(default_factory=list)
    facts: set[str] = field(default_factory=set)
    succeeded: bool = False

    @property
    def failures(self) -> list[StepResult]:
        return [step for step in self.steps if not step.ok and not step.skipped]

    def summary(self) -> str:
        done = sum(1 for step in self.steps if step.ok)
        lines = [
            f"plan {self.template} on {self.target}: "
            f"{done}/{len(self.steps)} steps ran"
            f"{' · SUCCESS' if self.succeeded else ' · no success condition met'}"
        ]
        for step in self.steps:
            if step.skipped:
                lines.append(f"  - {step.name}: skipped ({step.skipped})")
                continue
            mark = "ok" if step.ok else "FAILED"
            detail = " ".join(step.output.split())[:110]
            lines.append(f"  - {step.name}: {mark} {detail}")
        if self.facts:
            lines.append(f"  facts: {', '.join(sorted(self.facts)[:12])}")
        return "\n".join(lines)


def run(plan: planner.Plan, ctx, facts: set[str] | None = None) -> Report:
    """Execute the plan in order. A step may depend on a fact being present."""
    known = set(facts or ())
    report = Report(template=plan.template.id, target=plan.target)

    for step, rendered in plan.steps:
        if step.depends_on and step.depends_on not in known:
            report.steps.append(StepResult(step.name, ok=False, skipped=step.depends_on))
            continue
        if isinstance(rendered, str) and step.background:
            result = _background(step.name, rendered, ctx, host=step.host)
        elif isinstance(rendered, str):
            result = _shell(step.name, rendered, host=step.host)
        else:
            result = _tool(step, rendered, ctx)
        report.steps.append(result)
        try:
            ctx.recent_outputs = (list(getattr(ctx, "recent_outputs", []) or [])
                                  + [result.output[:4000]])[-12:]
        except AttributeError:
            pass
        known |= result.facts
        report.facts |= result.facts
        if not result.ok and not step.keep_going:
            break

    # A template may carry an automation script: it runs after the fact-finding
    # steps, as a job, with the session's workspace holding the script and log.
    script = getattr(plan.template, "script", "") or ""
    if script:
        result = _run_script_step(plan, report.facts | known, ctx)
        report.steps.append(result)
        report.facts |= result.facts
        known |= result.facts

    report.succeeded = any(_holds(need, known) for need in plan.template.success)
    return report


def _run_script_step(plan, facts: set[str], ctx) -> StepResult:
    """Render the template's automation body and start it as a session job."""
    from . import jobs, planner

    name = f"{plan.template.id} automation"
    try:
        body = planner.render_script(plan.template, plan.target, facts,
                                     net=(getattr(ctx, "scope", None).describe()
                                          if getattr(ctx, "scope", None) else ""))
        job = jobs.spawn(body, task=getattr(ctx, "task", "") or "engagement",
                         label=plan.template.id, session=getattr(ctx, "session", ""))
    except Exception as exc:  # noqa: BLE001
        return StepResult(name, ok=False, output=f"{type(exc).__name__}: {exc}")
    return StepResult(name, ok=True, job=job.id,
                      output=(f"automation script {job.script} started as job "
                              f"{job.id}; log {job.log}"))


def _background(name: str, command: str, ctx, host: bool = False) -> StepResult:
    """Start a long script as a job instead of blocking on it."""
    from . import jobs

    try:
        job = jobs.spawn(command, task=getattr(ctx, "task", "") or "engagement",
                         label=name, host=host)
    except Exception as exc:  # noqa: BLE001
        return StepResult(name, ok=False, output=f"{type(exc).__name__}: {exc}")
    if job.status in ("failed",):
        return StepResult(name, ok=False, output=f"background job failed to start")
    return StepResult(
        name, ok=True,
        output=(f"background job {job.id} started ({job.label}); "
                f"script {job.script}; log {job.log}"),
        job=job.id,
    )


def _host_shell(name: str, command: str) -> StepResult:
    """A shell step on the host itself: no container, no extra privileges."""
    import subprocess

    try:
        proc = subprocess.run(["bash", "-lc", command], capture_output=True, text=True,
                              timeout=STEP_TIMEOUT, check=False,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(name, ok=False, output=f"{type(exc).__name__}: {exc}")
    output = (proc.stdout or "") + (proc.stderr or "")
    blocked = output.upper().startswith(("BLOCKED", "ERROR"))
    return StepResult(name, ok=proc.returncode == 0 and not blocked, output=output[:4000])


def _holds(need: str, facts: set[str]) -> bool:
    return need in facts or any(fact.startswith(need + "=") for fact in facts)


def _tool(step, args: dict, ctx) -> StepResult:
    """Run one of TERA's own tools in-process."""
    name, tool_name = step.name, step.tool
    if not tool_name:
        return StepResult(name, ok=False, output="no tool named")
    try:
        from . import tools as tools_mod

        bound = {tool.name: tool for tool in tools_mod.build((tool_name,), ctx)}
        tool = bound[tool_name]
    except (KeyError, ImportError) as exc:
        return StepResult(name, ok=False, output=f"{tool_name}: {exc}")
    # the tool is called with the rendered keyword arguments
    try:
        output = tool.forward(**{key: value for key, value in args.items()})
    except Exception as exc:  # noqa: BLE001
        return StepResult(name, ok=False, output=f"{tool_name}: {type(exc).__name__}: {exc}")
    text = str(output or "")
    blocked = text.upper().startswith(("BLOCKED", "ERROR"))
    facts = percept.extract(tool_name, text)
    try:
        percept.record(ctx, tool_name, text)
    except Exception:  # noqa: BLE001
        pass
    return StepResult(name, ok=not blocked, output=text, facts=facts)


def _shell(name: str, command: str, host: bool = False) -> StepResult:
    """Run one shell step, in the container or (for radio work) on the host.

    NetworkManager, `iw` and routing live on the host; the container shares the
    host's network namespace but not its privileges, so a link operation that
    works with `nmcli` as the operator's user would fail inside the container.
    """
    if host:
        return _host_shell(name, command)
    # The step is a small script (loops, pipelines), so let bash parse the whole
    # thing and enforce the timeout in the sandbox. Wrapping it as
    # `timeout N for p in ...` was a syntax error that killed the step.
    argv = ["bash", "-lc", command]
    try:
        proc = sandbox.run(argv, timeout=STEP_TIMEOUT + 30)
    except Exception as exc:  # noqa: BLE001
        return StepResult(name, ok=False, output=f"{type(exc).__name__}: {exc}")
    output = (getattr(proc, "stdout", "") or "") + (getattr(proc, "stderr", "") or "")
    code = int(getattr(proc, "returncode", 0) or 0)
    return StepResult(name, ok=code == 0, output=output[:4000])


__all__ = ["Report", "StepResult", "run"]
