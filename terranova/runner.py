"""The bounded mode loop.

This is the piece the original `utility_mode()` was reaching for. It runs
each mode the same way:

    assemble a brief -> one bounded agent call -> parse a verdict
    -> journal it -> check the stop condition -> repeat or stop

Why the loop lives here and not in the model: a small model cannot reliably
decide "am I done?", count its own attempts, or remember a stop condition
across calls. Python can. So the model is asked for one bounded decision per
iteration, and the runtime owns the schedule.
"""

from __future__ import annotations

import json
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime

from smolagents import ToolCallingAgent

try:  # pragma: no cover - depends on smolagents version
    from smolagents.monitoring import LogLevel
except ImportError:  # pragma: no cover
    LogLevel = None

from . import brief as brief_mod
from . import sessionreg
from . import workspace
from . import resources
from . import config, events, index, llm, noise, policy, tools as tools_mod, tree, vault
from .context import Ctx, Event
from .modes.base import ModeSpec

VERDICT_EVIDENCE_HINT = (
    "Finish by calling final_answer with JSON: "
    '{"status":"done|continue|blocked","summary":"...","evidence":["path"],"next":"..."}'
)


_NOISE = (
    "calling tools:",
    "call_",
    "{'id':",
    '[{"type"',
    "tool_call",
    '"name":',
    '"arguments":',
    "action:",
)


def _looks_like_tool_call(text: str) -> bool:
    """True when the model emitted a tool call instead of an answer."""
    low = text.lower()
    return ('"arguments"' in low or "'arguments'" in low
            or ('"name"' in low and ('"path"' in low or '"target"' in low)))


def _clean_summary(text: str) -> str:
    """Drop raw tool-call dumps a small model emits instead of a summary.

    A 9B often answers with `Calling tools: [{'id': ...}]` when it fails to
    call final_answer. That is machine noise, not a conclusion, and it must not
    reach the interface as if it were reasoning.
    """
    cleaned = " ".join(str(text or "").split())
    lowered = cleaned.lower()
    if not cleaned:
        return ""
    if any(token in lowered for token in _NOISE):
        return ""
    if cleaned.startswith("[{") or cleaned.startswith("{'"):
        return ""
    # a tool call emitted as prose is not a conclusion either
    if _looks_like_tool_call(cleaned):
        return ""
    return cleaned[:280]


@dataclass
class RunResult:
    session: str
    mode: str
    goal: str
    done: bool
    status: str
    verdict: brief_mod.Verdict
    iterations: int
    journal: str
    events: list[Event] = field(default_factory=list)
    error: str = ""
    seconds: float = 0.0


class Runner:
    def __init__(
        self,
        mode: ModeSpec,
        *,
        authorized: bool = False,
        dry: bool = False,
        verbose: bool = False,
        time_budget: int | None = None,
        echo=None,
        on_event=None,
        on_reasoning=None,
        steering=None,
        should_stop=None,
        on_phase=None,
        on_facts=None,
        on_stage=None,
        on_session=None,
        on_approval=None,
        on_token=None,
        on_tool_call=None,
        on_tool_result=None,
        interactive: bool = False,
        mac_rotate: bool = True,
        session: str | None = None,
    ):
        self.mode = mode
        self.authorized = authorized
        self.dry = dry
        self.verbose = verbose
        # 0 means "no wall clock"; None means "use the configured default"
        self.time_budget = (
            int(getattr(mode, "max_seconds", config.Budget.max_seconds))
            if time_budget is None else int(time_budget)
        )
        self._session = session or None
        self._echo = echo or (lambda _msg: None)
        self._on_event = on_event
        self._on_reasoning = on_reasoning
        self._steering = steering
        self._should_stop = should_stop
        self._on_phase = on_phase
        self._on_facts = on_facts
        self._on_stage = on_stage
        self._on_session = on_session
        self._on_approval = on_approval
        self._on_token = on_token
        self._on_tool_call = on_tool_call
        self._on_tool_result = on_tool_result
        self._interactive = interactive
        self._mac_rotate = mac_rotate

    # ------------------------------------------------------------------
    def _scope(self) -> policy.Scope | None:
        note = tree.engagement_note()
        return policy.Scope.from_note(note) if note else None

    def run(self, goal: str) -> RunResult:
        """Run once, appending to the session for the current engagement."""
        goal = (goal or "").strip()
        if not goal:
            raise ValueError("a goal is required")

        vault.ensure_layout()
        index.reindex(force=False)
        try:
            from . import container

            note = container.wake()
            if note:
                self._echo(f"  {note}")
        except Exception:  # noqa: BLE001
            pass
        scope = self._scope()
        if self._session:
            session = sessionreg.resolve(self._session) or self._session
            if sessionreg.get(session) is None:
                raise ValueError(f"session {self._session!r} does not exist")
            entry = sessionreg.get(session) or {}
            # a resumed session keeps the task/objective it was working on
            if hasattr(self.mode, "task") and not getattr(self.mode, "task", None):
                self.mode.task = str(entry.get("task") or "") or None
            sessionreg.activate(session)
        else:
            session = sessionreg.current(scope.describe() if scope else "")
        workspace.ensure(session)
        workspace.adopt(session)
        from . import sessionctx

        sessionctx.set_session(session)
        sessionreg.start_run(session, self.mode.name, goal)
        try:
            from . import sandbox as sandbox_mod
            sandbox_mod.set_cancel_check(
                (lambda: self._should_stop()) if self._should_stop else None)
        except Exception:  # noqa: BLE001
            pass
        try:
            result = self._run_body(goal, session)
        except Exception:
            sessionreg.finish_run(session, "crashed", 0)
            from . import sessionctx as ctx_mod

            ctx_mod.reset()
            raise
        finally:
            try:
                from . import sandbox as sandbox_mod
                sandbox_mod.set_cancel_check(None)
            except Exception:  # noqa: BLE001
                pass
        sessionreg.finish_run(session, result.status, result.iterations, result.done)
        _personal_journal(session, result)
        from . import sessionctx

        sessionctx.reset()
        return result

    def _run_body(self, goal: str, session: str) -> RunResult:
        started = time.time()
        ctx = Ctx(
            session=session,
            mode=self.mode.name,
            goal=goal,
            scope=self._scope(),
            authorized=self.authorized,
            write_scope=self.mode.write_scope,
        )
        ctx.mac_rotate = bool(self._mac_rotate)
        ctx.task = getattr(self.mode, "task", None) or sessionreg.task_for(
            ctx.scope.describe() if ctx.scope else "")
        if hasattr(self.mode, "task") and not self.mode.task:
            self.mode.task = ctx.task
        if self._on_session is not None:
            self._on_session(session)
        noise.configure(ctx.scope.profile if ctx.scope else None)
        ctx.on_event = self._on_event

        # The operator gate: surface each high-blast request and, when someone
        # is at the keyboard, wait for the decision instead of failing the call.
        from . import approval as approval_mod

        approval_mod.set_wait_seconds(config.Budget.approval_wait if self._interactive else 0)
        approval_mod.set_notifier(self._approval_prompt)

        blocked = self.mode.preflight(ctx)
        if blocked:
            return RunResult(
                session=session,
                mode=self.mode.name,
                goal=goal,
                done=False,
                status="blocked",
                verdict=brief_mod.Verdict(status="blocked", summary=blocked),
                iterations=0,
                journal="",
                error=blocked,
            )

        if not self.dry:
            ok, detail = llm.check(self.mode.model_key)
            if not ok:
                return RunResult(
                    session=session,
                    mode=self.mode.name,
                    goal=goal,
                    done=False,
                    status="blocked",
                    verdict=brief_mod.Verdict(status="blocked", summary=detail),
                    iterations=0,
                    journal="",
                    error=detail,
                )
            self._echo(f"  model: {detail}")

        journal = self.mode.bootstrap(ctx)
        trace_path = workspace.trace(session)
        agent = None if self.dry else self._make_agent(ctx)
        active_phase = None

        verdict = brief_mod.Verdict(status="continue")
        outcome = None
        logged_events = 0
        done = False
        pushback = ""
        status = "incomplete"
        error = ""

        turn = 0
        warned = False
        active_tools: tuple[str, ...] = ()
        self._auto_done: set[str] = set()
        while True:
            if self._should_stop is not None and self._should_stop():
                status = "cancelled"
                verdict = brief_mod.Verdict(
                    status="cancelled",
                    summary="cancelled by operator before the objective was proven",
                )
                self._echo("  cancelled by operator")
                break
            spent = time.time() - started
            # one warning at 80%: a run that dies at the wall clock should have
            # told the operator it was running out, not surprised them
            if not warned and self.time_budget and spent > self.time_budget * 0.8:
                warned = True
                left = int(self.time_budget - spent)
                self._echo(f"  budget: {left}s left of {self.time_budget}s")
                try:
                    ctx.log("budget", f"{left}s remaining", ok=True)
                except (AttributeError, TypeError):
                    pass
            if self.time_budget and time.time() - started > self.time_budget:
                pushback = (
                    f"wall-clock budget of {self.time_budget}s exhausted. "
                    "Raise it with --time-budget or narrow the goal."
                )
                self._echo(f"  {pushback}")
                status = "timeout"
                break

            # QUIESCENCE. The planner dispatches 0 => there is no uncovered
            # direction left. That, not an iteration counter, ends the run.
            # Workflow modes do not have a plan frontier: their stop conditions
            # are the objective and the iteration budget, below.
            if not getattr(self.mode, "workflow", False) and not self.mode.has_work(ctx):
                self._echo("  no uncovered direction left")
                done, pushback = self.mode.accept(ctx, verdict)
                status = "complete" if done else "quiescent"
                break

            # MEMORY. The kernel kills this process outright when the pool runs
            # dry, which leaves the terminal mid-frame and looks like a crash in
            # the interface. Stop cleanly instead, with the plan saved.
            shortfall = resources.guard()
            if shortfall:
                pushback = f"stopping to stay alive: {shortfall}"
                self._echo(f"  {pushback}")
                ctx.log("memory", shortfall[:160], ok=False)
                status = "memory"
                break
            disk_full = resources.disk_guard()
            if disk_full:
                pushback = f"stopping before the disk fills: {disk_full}"
                self._echo(f"  {pushback}")
                ctx.log("disk", disk_full[:160], ok=False)
                status = "disk"
                break

            # The turn ceiling is a safety rail, not the plan: it only fires
            # when work remains that the budget cannot pay for.
            # 0 (or None) is deliberately unlimited: attack is a campaign, not
            # a fixed number of turns. Progress and safety are enforced by the
            # workflow's own guards, not by a counter.
            limit = int(self.mode.max_iterations or 0)
            if limit and turn >= limit:
                if getattr(self.mode, "workflow", False):
                    self._echo(f"  out of iterations ({limit}/{limit}) - objective not proven")
                    pushback = (
                        f"all {limit} iterations used without proving the objective. "
                        "Raise it with /budget iterations or narrow the scope."
                    )
                else:
                    self._echo(f"  turn ceiling reached ({limit})")
                    pushback = (
                        f"turn ceiling of {limit} reached with work outstanding. "
                        "Raise it with /budget iterations or narrow the scope."
                    )
                status = "turn-limit"
                break

            # The operator may re-scope mid-run (moved networks, narrowed the
            # engagement). Read it again each pass so scans do not keep aiming
            # at the network they just left.
            refreshed = self._scope()
            if refreshed is not None and refreshed.describe() != (
                    ctx.scope.describe() if ctx.scope else ""):
                old = ctx.scope.describe() if ctx.scope else "none"
                ctx.scope = refreshed
                self._echo(f"  scope changed: {old} -> {refreshed.describe()}")

            turn += 1
            iteration = turn
            ctx.iteration = iteration

            # ATTACK MODE: one iteration is the whole workflow - recon, plan,
            # execute, review, improve - not one model decision. It ends when
            # the objective is proven or the iteration budget is gone.
            if getattr(self.mode, "workflow", False):
                if self._on_stage is not None:
                    try:
                        self._on_stage(iteration, self.mode.max_iterations, "start")
                    except Exception:  # noqa: BLE001
                        pass
                outcome = self._run_workflow_iteration(ctx, iteration)
                if outcome is not None:
                    # the stages were already reported live; this is the record
                    for stage in outcome.stages:
                        ctx.log("stage", stage.line()[:150], ok=stage.ok)
                        self._trace(trace_path, {
                            "iter": iteration, "event": "stage",
                            "stage": stage.name, "ok": bool(stage.ok),
                            "detail": str(stage.detail)[:500],
                        })
                    if getattr(outcome, "bounced", None):
                        self._trace(trace_path, {
                            "iter": iteration, "event": "bounce",
                            "bounce": outcome.bounced,
                        })
                    if getattr(outcome, "recap", ""):
                        ctx.log("recap", outcome.recap[:400], ok=True)
                        if journal:
                            try:
                                vault.append(journal,
                                             f"What pass {iteration} found",
                                             outcome.recap + "\n",
                                             {"iteration": iteration})
                                vault.append(
                                    journal, f"Diary — {vault.stamp()}",
                                    f"*I ran* {outcome.template or 'a pass'}. "
                                    f"{outcome.recap}\n\n"
                                    f"Next: {(outcome.next_template or 'keep working the plan')}.\n",
                                    {"type": "diary", "iteration": iteration})
                            except (OSError, ValueError):
                                pass
                        self._trace(trace_path, {"iter": iteration, "event": "recap",
                                                 "text": outcome.recap})
                if outcome is not None and self._on_stage is None:
                    # CLI: there is no live pane, so print the pass
                    for stage in outcome.stages:
                        self._echo(f"  {stage.line()}")
                if outcome is not None and outcome.complete:
                    done = True
                    status = "complete"
                    verdict = brief_mod.Verdict(
                        status="done",
                        summary=outcome.summary or "objective proven",
                        evidence=list(getattr(outcome, "evidence", ()) or ()),
                    )
                    self._echo(f"  complete: {outcome.summary}")
                    break
                if outcome is not None and getattr(outcome, "stop", False):
                    # the campaign has exhausted its own ideas and says so.
                    # This is a stop with a report, not a crash and not a win.
                    status = "exhausted"
                    verdict = brief_mod.Verdict(
                        status="exhausted",
                        summary=outcome.summary or "campaign stopped: no new direction",
                    )
                    self._echo(f"  stopped: {verdict.summary}")
                    break
                # DEBOUNCE. ARTEX's loop ends when a pass produces no graph
                # change: no new assets, no new exploration node means there is
                # no uncovered direction left to dispatch. That, not a stall
                # counter, is the stop condition; the report is written below.
                changed = bool(outcome is not None and (
                    getattr(outcome, "asset_changed", False)
                    or getattr(outcome, "exploration_changed", False)))
                if outcome is not None and not changed:
                    # GOAL REVIEW: quiet graphs are not a proven objective.
                    # Give the workflow a bounded chance to re-read the goal,
                    # re-sweep, port the unserved hosts and run nuclei.
                    engine = getattr(self, "_workflow_engine", None)
                    reviewed = None
                    if engine is not None and hasattr(engine, "review"):
                        try:
                            reviewed = engine.review(outcome)
                        except Exception as exc:  # noqa: BLE001
                            self._trace(trace_path, {
                                "iter": iteration, "event": "review-error",
                                "detail": f"{type(exc).__name__}: {exc}",
                            })
                    if reviewed is not None:
                        for stage in reviewed.stages:
                            ctx.log("stage", stage.line()[:150], ok=stage.ok)
                            self._trace(trace_path, {
                                "iter": iteration, "event": "stage",
                                "stage": stage.name, "ok": bool(stage.ok),
                                "detail": str(stage.detail)[:500],
                            })
                        self._trace(trace_path, {
                            "iter": iteration, "event": "review",
                            "summary": reviewed.summary,
                            "asset_changed": bool(reviewed.asset_changed),
                            "exploration_changed": bool(reviewed.exploration_changed),
                        })
                        if reviewed.complete:
                            done = True
                            status = "complete"
                            verdict = brief_mod.Verdict(
                                status="done",
                                summary=reviewed.summary or "objective proven",
                            )
                            self._echo(f"  review complete: {reviewed.summary}")
                            break
                        if reviewed.asset_changed or reviewed.exploration_changed:
                            self._echo(f"  review: {reviewed.summary} - going again")
                            pushback = ""
                            continue
                        pushback = (
                            "Reviewed the goal after both graphs went quiet: "
                            f"{reviewed.summary}. The objective is not proven and "
                            "there is no new direction on this target/network."
                        )
                    status = "exhausted"
                    if not pushback:
                        pushback = (
                            "Debounced: neither graph changed this pass ("
                            + (outcome.summary or "no new direction")
                            + "). Write the report and stop."
                        )
                    self._trace(trace_path, {
                        "iter": iteration, "event": "debounce",
                        "asset_revision": int(getattr(outcome, "asset_revision", 0)),
                        "exploration_revision": int(
                            getattr(outcome, "exploration_revision", 0)),
                        "reason": pushback,
                    })
                    self._echo(f"  {pushback}")
                    self._echo("  (the asset and exploration graphs were quiet - "
                               "this is the ARTEX debounce, not an error)")
                    verdict = brief_mod.Verdict(status="exhausted",
                                                summary=pushback)
                    if journal:
                        try:
                            vault.append(
                                journal, f"Diary — {vault.stamp()}",
                                f"*I stopped because both graphs went quiet.* "
                                f"{pushback}\n",
                                {"type": "diary", "iteration": iteration})
                        except (OSError, ValueError):
                            pass
                    break
                if changed:
                    self._trace(trace_path, {
                        "iter": iteration, "event": "graph-change",
                        "asset_changed": bool(getattr(outcome, "asset_changed", False)),
                        "exploration_changed": bool(
                            getattr(outcome, "exploration_changed", False)),
                        "asset_revision": int(getattr(outcome, "asset_revision", 0)),
                        "exploration_revision": int(
                            getattr(outcome, "exploration_revision", 0)),
                    })
                    self._echo(f"  graphs moved · assets "
                               f"rev {getattr(outcome, 'asset_revision', 0)} · "
                               f"exploration {getattr(outcome, 'exploration_revision', 0)} node(s)")
                if outcome is not None and outcome.next_template:
                    self._echo(f"  next: {outcome.next_template}")
                saver = getattr(self.mode, "save_history", None)
                if saver is not None:
                    try:
                        saver()
                    except Exception:  # noqa: BLE001
                        pass
                pushback = ""
                continue

            # Phase first: the brief describes it and the tool surface follows.
            phase = self.mode.phase(ctx)
            if phase is not active_phase:
                if active_phase is not None:
                    self._echo(f"  phase -> {phase.label}")
                if self._on_phase is not None:
                    self._on_phase(phase.value)
                active_phase = phase
                ctx.phase = phase.value

            steer = list(self._steering() or []) if self._steering else []
            # The brief CLAIMS the step. Build it before the agent, or the tool
            # surface is built from the previous iteration's step - and on the
            # first iteration from no step at all, offering every phase tool.
            prompt = self.mode.build_brief(ctx, pushback, steer)
            wanted = tuple(self.mode.active_tools(ctx))
            if agent is not None and wanted != active_tools:
                agent = self._make_agent(ctx)
            active_tools = wanted
            self._trace(trace_path, {"iter": iteration, "event": "prompt", "text": prompt})
            limit = int(self.mode.max_iterations or 0)
            where = f"{iteration}/{limit}" if limit else f"{iteration}"
            self._echo(f"  [{where}] {self.mode.name} → model")

            try:
                if self.dry:
                    answer, run_state = self._dry_answer(ctx), "success"
                else:
                    answer, run_state = self._run_agent_stream(agent, prompt)
            except Exception as exc:  # model failure, bad tool call, timeout
                error = f"{type(exc).__name__}: {exc}"
                self._trace(
                    trace_path,
                    {"iter": iteration, "event": "error", "text": error, "tb": traceback.format_exc()[-2000:]},
                )
                ctx.log("runner", error, ok=False)
                self._echo(f"  model error: {error}")
                status = "error"
                break

            # The plan knows the action. If the model spent the iteration on
            # bookkeeping - reading a runbook, searching the vault - run the
            # action here instead of losing the iteration. Waiting on a 9B to
            # pick the right tool already cost several whole runs.
            call = self.mode.expected_call(ctx)
            if call is not None:
                performed = {
                    event.tool for event in ctx.events if event.iteration == iteration
                }
                if call[0] not in performed and call[0] not in self._auto_done:
                    self._auto_done.add(call[0])
                    self._auto_execute(ctx, call)

            verdict = brief_mod.parse_verdict(answer)
            # A small model often answers a plain utility question in prose
            # instead of the finish JSON. The answer is still the answer: for
            # utility only, accept it with the tool output as the evidence.
            # Attack never gets this shortcut - access must be proven.
            if (not getattr(verdict, "parsed", False)
                    and self.mode.name == "utility"
                    and str(answer or "").strip()
                    and not brief_mod.looks_like_refusal(str(answer))
                    and verdict.status == "continue"):
                verdict.status = "done"
                verdict.summary = str(answer).strip()[:600]
                verdict.evidence = [(ctx.last_output or "tool output")[:200]]
                verdict.parsed = True
            if not verdict.summary and ctx.last_output:
                # The model hit the step limit without a summary; give history
                # something concrete instead of "(no summary)".
                verdict.summary = ctx.last_output[:300]
            self._trace(
                trace_path,
                {
                    "iter": iteration,
                    "event": "answer",
                    "state": run_state,
                    "text": str(answer)[:4000],
                    "verdict": verdict.status,
                },
            )

            if self._on_facts is not None:
                try:
                    self._on_facts(set(getattr(ctx, "facts", ()) or ()))
                except Exception:  # noqa: BLE001
                    pass
            if self._on_reasoning is not None:
                try:
                    summary = _clean_summary(
                        verdict.summary or (verdict.next[:280] if verdict.next else "")
                    )
                    if summary:
                        self._on_reasoning(f"{verdict.status}: {summary}")
                except Exception:
                    pass
            self._journal_iteration(ctx, journal, verdict, answer, run_state,
                                    recap=getattr(outcome, "recap", "") if outcome else "")
            try:
                events.append(session, ctx.events[logged_events:])
                logged_events = len(ctx.events)
            except Exception:
                pass

            used_tools = [event for event in ctx.events if event.iteration == iteration]
            if not used_tools and brief_mod.looks_like_refusal(str(answer)):
                error = (
                    f"model '{self.mode.model_key}' refused the task without acting. "
                    "Switch models with --model <name> (an uncensored or abliterated "
                    "build), or rewrite the goal."
                )
                self._trace(trace_path, {"iter": iteration, "event": "refusal", "text": error})
                ctx.log("runner", error, ok=False)
                verdict.status = "refused"
                verdict.summary = str(answer)[:300]
                status = "refused"
                self._echo(f"  refusal detected: {error}")
                break

            if run_state == "max_steps_error":
                self.mode.after_iteration(ctx, verdict)
                # Still evaluate the stop condition: the plan may have been
                # finished by the tools even though the model never got to
                # call final_answer. Skipping this made completion impossible.
                done, pushback = self.mode.accept(ctx, verdict)
                if done:
                    status = "complete"
                    break
                pushback = pushback or (
                    "You hit the step limit without finishing. On this iteration call "
                    "final_answer FIRST with what you already know, and only run a tool "
                    "afterwards if it is genuinely essential. Do not re-record findings."
                )
                continue

            self.mode.after_iteration(ctx, verdict)
            done, pushback = self.mode.accept(ctx, verdict)
            if done:
                status = "complete"
                break
            if verdict.status == "blocked":
                status = "blocked"
                break
            # TERMINATION CONTRACT: if the answer was prose, the next turn gets
            # one explicit repair instruction instead of guessing at state.
            if not done and not getattr(verdict, "parsed", False):
                repair = (
                    "Your last answer did not contain the finish JSON. Next turn, "
                    "when you stop, call final_answer with exactly one JSON object: "
                    '{"status": "done" | "blocked" | "continue", "summary": "...", '
                    '"evidence": ["..."], "next": "..."} and no prose around it.'
                )
                pushback = (pushback + "\n" + repair).strip() if pushback else repair
        # Every terminal state gets a report, not just "proven": a debounced or
        # budget-stopped engagement is exactly when the operator needs the
        # write-up of what was and was not achieved.
        if getattr(self.mode, "workflow", False):
            try:
                self._write_report(ctx)
            except Exception as exc:  # noqa: BLE001
                self._echo(f"  report failed: {type(exc).__name__}: {exc}")
        ctx.status = status
        self.mode.finish(ctx, verdict, done, journal)
        if done and status == "complete":
            index.reindex(force=False)

        return RunResult(
            session=session,
            mode=self.mode.name,
            goal=goal,
            done=done,
            status=status,
            verdict=verdict,
            iterations=ctx.iteration,
            journal=journal,
            events=list(ctx.events),
            error=error or ("" if done else pushback),
            seconds=time.time() - started,
        )

    # ------------------------------------------------------------------
    def _write_report(self, ctx: Ctx) -> None:
        """Proven objective: write the engagement report before stopping."""
        try:
            from . import report as report_mod

            path = report_mod.write(ctx.task or ctx.session, session=ctx.session)
            if path:
                self._echo(f"  report: {path}")
                ctx.log("report", str(path), ok=True)
        except Exception as exc:  # noqa: BLE001
            self._echo(f"  report failed: {type(exc).__name__}: {exc}")

    def _approval_prompt(self, tool: str, detail: str, token: str,
                         wait: float) -> None:
        """Called from the gate when a high-blast action needs a decision."""
        if self._on_approval is not None:
            try:
                self._on_approval(tool, detail, token, wait)
            except Exception:  # noqa: BLE001
                pass
        self._echo(f"  approval needed: {tool} {detail} -> /confirm {token}")

    def _run_workflow_iteration(self, ctx: Ctx, iteration: int):
        """Run one full workflow pass, reporting each stage as it lands."""
        from . import workflow as workflow_mod

        maker = getattr(self.mode, "make_workflow", None)
        if maker is None:
            return None

        def live(stage) -> None:
            if self._on_stage is None:
                return
            import json as _json

            if getattr(stage, "name", "") == "think":
                self._on_stage(iteration, self.mode.max_iterations,
                               _json.dumps({"name": "think", "ok": True,
                                            "detail": stage.detail}))
                return
            self._on_stage(
                iteration, self.mode.max_iterations,
                _json.dumps({
                    "name": stage.name,
                    "ok": bool(stage.ok),
                    "detail": stage.detail,
                    "output": getattr(stage, "output", ""),
                }),
            )

        # One engine per RUN, not per pass. Rebuilding it reset the review
        # budget, the MAC rotation counter and the debouncer every iteration,
        # so "two reviews per run" was really two per pass.
        engine = getattr(self, "_workflow_engine", None)
        if engine is None:
            try:
                engine = maker(ctx, self._echo, live)
            except Exception as exc:  # noqa: BLE001
                self._crash("workflow-setup", exc)
                return None
            if engine is None:
                return None
            self._workflow_engine = engine
        try:
            return engine.run(iteration)
        except Exception as exc:  # noqa: BLE001
            self._crash("workflow", exc)
            self._echo(f"  iteration {iteration} failed: {type(exc).__name__}: {exc}")
            return None

    def _make_agent(self, ctx: Ctx) -> ToolCallingAgent:
        spec = llm.resolve(self.mode.model_key)
        model = llm.build_model(spec)
        bound = tools_mod.build(self.mode.active_tools(ctx), ctx)
        kwargs = {}
        if LogLevel is not None:
            kwargs["verbosity_level"] = LogLevel.DEBUG if self.verbose else LogLevel.OFF
        agent = ToolCallingAgent(
            tools=bound,
            model=model,
            max_steps=self.mode.max_steps,
            instructions=self.mode.instructions,
            # One tool at a time: Playwright's sync API cannot be entered from two
            # threads at once, and serial tools make the trace readable.
            max_tool_threads=1,
            # token streaming is what makes a 3 tok/s model usable: the operator
            # sees the reasoning arrive instead of a frozen pane
            stream_outputs=self._on_token is not None,
            **kwargs,
        )
        # smolagents' Live display writes to the terminal. The interface owns
        # every cell, so point its console at a buffer; the logger level is OFF
        # and nothing should reach the screen.
        try:
            import io as _io
            from rich.console import Console as _Console

            agent.logger.console = _Console(file=_io.StringIO(), force_terminal=False,
                                           width=100, color_system=None)
        except Exception:  # noqa: BLE001
            pass
        return agent

    def _run_agent_stream(self, agent, prompt: str) -> tuple[str, str]:
        """Consume smolagents' stream, forwarding tokens and tool results.

        `agent.run(stream=True)` yields ChatMessageStreamDelta, ToolCall,
        ToolOutput, ActionOutput and ActionStep objects. Collecting them here
        is what gives the interface a live thinking pane without a second model
        call or a growing transcript.
        """
        final = ""
        state = "success"
        last_error = None
        try:
            stream = agent.run(prompt, max_steps=self.mode.max_steps,
                               reset=True, stream=True)
        except Exception:
            raise
        for event in stream:
            name = type(event).__name__
            if name == "ChatMessageStreamDelta":
                if self._on_token is not None and getattr(event, "content", None):
                    try:
                        self._on_token(str(event.content))
                    except Exception:  # noqa: BLE001
                        pass
            elif name == "ToolCall":
                if self._on_tool_call is not None:
                    try:
                        arguments = getattr(event, "arguments", "")
                        self._on_tool_call(str(getattr(event, "name", "tool")),
                                           str(arguments)[:400])
                    except Exception:  # noqa: BLE001
                        pass
            elif name == "ToolOutput":
                if self._on_tool_result is not None:
                    try:
                        self._on_tool_result(
                            str(getattr(getattr(event, "tool_call", None), "name", "tool")),
                            str(getattr(event, "observation", "") or ""))
                    except Exception:  # noqa: BLE001
                        pass
            elif name == "ActionOutput":
                if getattr(event, "is_final_answer", False):
                    final = event.output
            elif name == "FinalAnswerStep":
                final = event.output
            elif name == "ActionStep":
                last_error = getattr(event, "error", None)
                if last_error is not None:
                    state = "max_steps_error" if "MaxSteps" in type(last_error).__name__ else "error"
        if isinstance(final, (dict, list)):
            import json as _json

            final = _json.dumps(final)
        if last_error is not None and not final:
            state = "max_steps_error" if "MaxSteps" in type(last_error).__name__ else "error"
        return str(final or ""), state

    def _auto_execute(self, ctx: Ctx, call: tuple[str, dict]) -> None:
        """Run the step's action directly. Approval gates still apply."""
        name, arguments = call
        try:
            tool = tools_mod.build([name], ctx)[0]
            output = tool.forward(**arguments)
        except Exception as exc:  # noqa: BLE001
            ctx.log(name, f"auto-execute failed: {type(exc).__name__}: {exc}"[:200], ok=False)
            return
        text = str(output or "")
        ctx.last_output = text[:2000]
        if not any(event.tool == name for event in ctx.events):
            ctx.log(name, f"auto: {text[:120]}", ok=not text.upper().startswith(("BLOCKED", "ERROR")))
        self._echo(f"  auto: {name}")

    def _dry_answer(self, ctx: Ctx) -> str:
        return json.dumps(
            {
                "status": "done",
                "summary": "dry run: no model was called",
                "evidence": ["dry-run"],
                "next": "",
            }
        )

    def _journal_iteration(self, ctx: Ctx, journal: str, verdict: brief_mod.Verdict,
                           answer, state: str, recap: str = "") -> None:
        used = [e.tool for e in ctx.events if e.iteration == ctx.iteration]
        counts: dict[str, int] = {}
        for name in used:
            counts[name] = counts.get(name, 0) + 1
        tools_used = ", ".join(f"{name}x{count}" if count > 1 else name for name, count in counts.items()) or "(none)"
        lines = [
            f"**Tools:** {tools_used}",
            f"**State:** {state}",
            f"**Verdict:** `{verdict.status}` — {verdict.summary or '(no summary)'}",
        ]
        if verdict.next:
            lines.append(f"**Next:** {verdict.next}")
        if verdict.evidence:
            lines.append("**Evidence:** " + ", ".join(verdict.evidence[:6]))
        try:
            vault.append(journal, f"Iteration {ctx.iteration} — {vault.stamp()}",
                         "\n\n".join(lines), {"iteration": ctx.iteration})
            diary = recap.strip() or str(verdict.summary or "").strip() or \
                "nothing conclusive this pass"
            vault.append(
                journal, f"Diary — {vault.stamp()}",
                f"*I ran* {tools_used}. {diary}\n\n"
                f"Next: {verdict.next or 'keep working the plan'}.\n",
                {"type": "diary", "iteration": ctx.iteration})
        except (OSError, ValueError):
            pass

    @staticmethod
    def _crash(where: str, exc: BaseException) -> None:
        """Record a workflow failure without replacing it with an AttributeError.

        A traceback inside a full-screen app is invisible, and the previous
        call site used a method that did not exist, so the real exception was
        lost. This writes the traceback and lets the caller report it.
        """
        import traceback

        try:
            path = config.VAULT_DIR / "sessions" / "_system" / "tera.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(f"\n=== {datetime.now().isoformat()} {where} ===\n")
                handle.write("".join(traceback.format_exception(
                    type(exc), exc, exc.__traceback__)))
        except OSError:
            pass

    @staticmethod
    def _trace(path, record: dict) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # one campaign can run for days; a trace that grows without bound
            # is how the SD card fills in the middle of the night
            try:
                if path.exists() and path.stat().st_size > 20 * 1024 * 1024:
                    path.replace(path.with_suffix(".jsonl.1"))
            except OSError:
                pass
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass


def _personal_journal(session: str, result) -> None:
    """Tera's own journal: short, first person, about the work, not the log."""
    import datetime as _dt

    try:
        month = _dt.datetime.now().strftime("%Y-%m")
        rel = f"journal/{month}.md"
        meta = {"type": "journal", "title": f"Tera — {month}",
                "created": vault.now_iso(), "tags": ["journal", "personal"]}
        if vault.read(rel) is None:
            vault.write(rel, meta,
                        f"# Tera — {month}\n\n## Entries\n\n")
        vault.append(
            rel, f"{vault.stamp()} — session {session}",
            f"Ran session {session}: **{result.status}** after "
            f"{result.iterations} pass(es). "
            f"{(result.verdict.summary or '')[:300]}\n",
            {"type": "journal"},
        )
    except (OSError, ValueError):
        pass
