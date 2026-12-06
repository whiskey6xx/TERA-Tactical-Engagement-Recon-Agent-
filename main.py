#!/usr/bin/env python3
"""TERA-NOVA command line.

    python main.py --doctor
    python main.py --mode utility --goal "check what is listening on this host"
    python main.py --mode attack --scope 192.168.1.0/24 --authorized
    python main.py --mode thinking
    python main.py --mode dream
    python main.py                       # interactive

Modes are policy presets over one runtime; see terranova/modes/.
"""

from __future__ import annotations

import argparse
import pathlib
import shutil
import sys
from pathlib import Path

try:
    from terranova import config, engagement, index, llm, sandbox, tree, vault
    from terranova.modes import MODES, get as get_mode
    from terranova.runner import Runner
except ModuleNotFoundError as exc:
    # Almost always: run with the system python instead of the project venv,
    # or an activation script left stale by moving the folder.
    if exc.name in {"smolagents", "litellm", "yaml", "rich", "requests", "impacket"}:
        sys.exit(
            f"TERA-NOVA is running on the wrong interpreter (missing '{exc.name}').\n\n"
            f"  current:  {sys.executable}\n\n"
            "  use one of:\n"
            "    ./tn --help                     # wrapper, always correct\n"
            "    ./venv/bin/python main.py ...   # explicit interpreter\n"
            "    source venv/bin/activate && python main.py ...\n\n"
            "  If activation looked fine but 'which python' is /usr/bin/python,\n"
            "  the venv was moved: rerun  /usr/bin/python3 -m venv venv"
        )
    raise

try:
    from rich.console import Console
    from rich.panel import Panel

    console = Console()
    HAS_RICH = True
except ImportError:  # pragma: no cover
    console = None
    HAS_RICH = False


def say(message: str = "", style: str = "", markup: bool = False) -> None:
    """Print a line.

    markup is off by default on purpose: this tool prints vault paths,
    wikilinks and bracketed states like `[proven]`, and rich would otherwise
    swallow those as style tags (turning `[[host-1]]` into `[host-1]`).
    """
    if HAS_RICH:
        console.print(message, style=style or None, highlight=False, markup=markup)
    else:
        print(message)


def banner() -> None:
    text = (
        "[bold]TERA-NOVA[/bold] [dim]0.2[/dim]\n"
        "[dim]vault-first network operator · utility / attack / thinking / dream[/dim]"
    )
    if HAS_RICH:
        console.print(Panel.fit(text, border_style="cyan"))
    else:
        print("TERA-NOVA 0.2 — utility / attack / thinking / dream\n")


# --------------------------------------------------------------------------
# doctor
# --------------------------------------------------------------------------
def doctor() -> int:
    vault.ensure_layout()
    problems = 0
    say("[bold]environment[/bold]" if HAS_RICH else "environment", markup=HAS_RICH)

    versions = {
        "python": sys.version.split()[0],
        "vault": str(config.VAULT_DIR),
    }
    for name, value in versions.items():
        say(f"  {name:<10} {value}")

    if config.LLM_BASE:
        say(f"  {'llm':<10} OpenAI-compatible at {config.LLM_BASE}")
    models = llm.catalog()
    if models:
        say(f"  {'ollama':<10} up at {config.OLLAMA_BASE} ({len(models)} models)")
        for item in sorted(models, key=lambda m: m.get("details", {}).get("parameter_size", "")):
            name = item.get("name", "")
            meta = llm.info(name) or {}
            caps = "tools" if meta.get("tools") else "NO-TOOLS"
            say(f"    {meta.get('params', '?'):>6} {meta.get('quant', '?'):>6} {meta.get('size_gb', 0):>5}GB  {caps:<9} {name}")
        if not any((llm.info(item.get('name', '')) or {}).get("tools") for item in models):
            problems += 1
            say("    [red]no tools-capable model[/red]" if HAS_RICH else "    no tools-capable model", markup=HAS_RICH)
        fleet = {key: llm.resolve(key).model_id.split("/", 1)[-1] for key in config.FLEET}
        missing = [key for key, target in fleet.items() if target not in llm.installed()]
        if missing:
            say(f"    fleet keys missing: {', '.join(missing)} (use --model <name> instead)")
        pick = llm.recommend()
        if pick:
            say(f"    recommended: big={pick.get('big')}  small={pick.get('small')}")
    else:
        problems += 1
        say(f"  {'ollama':<10} [red]unreachable[/red] at {config.OLLAMA_BASE}" if HAS_RICH else "  ollama     UNREACHABLE", markup=HAS_RICH)

    # --- where tools execute: the container is the real toolset ---
    current = sandbox.backend(refresh=True)
    say(f"  {'sandbox':<10} {sandbox.describe()}")
    if current.name == "host":
        problems += 1
        say("    [yellow]scanners unavailable: vuln_scan/content_discovery need the container[/yellow]"
            if HAS_RICH else "    WARNING: scanners need the container")

    for binary in ("nmap", "curl", "ssh", "nc"):
        if current.name == "kali":
            try:
                # `command` is a shell builtin, so it needs a shell
                proc = sandbox.run(["sh", "-lc", f"command -v {binary}"], timeout=25)
                found = proc.stdout.strip() or "not installed"
            except Exception:
                found = "not installed"
        else:
            found = shutil.which(binary) or "not installed"
        say(f"  {binary:<10} {found}")
        if binary == "nmap" and found == "not installed":
            problems += 1

    try:
        index.reindex(force=False)
        stats = index.stats()
        say(f"  {'index':<10} {stats['notes']} notes")
    except Exception as exc:
        problems += 1
        say(f"  {'index':<10} ERROR {exc}")

    resident = llm.loaded()
    if len(resident) > 1:
        total = sum(item["size_gb"] for item in resident)
        say(f"  {'loaded':<10} {len(resident)} models resident ({total:.1f} GB) — set OLLAMA_MAX_LOADED_MODELS=1")
        for item in resident:
            say(f"    {item['size_gb']:>5} GB  {item['name']}")
    elif resident:
        say(f"  {'loaded':<10} {resident[0]['size_gb']} GB {resident[0]['name']}")

    say(f"  {'hosts':<10} {len(tree.hosts())} in asset tree")
    usage = shutil.disk_usage(config.PROJECT_ROOT)
    say(f"  {'disk':<10} {usage.free // (1024**3)} GB free (project)")
    workbench = pathlib.Path("/mnt/tera")
    if workbench.is_mount():
        wb = shutil.disk_usage(workbench)
        say(f"  {'workbench':<10} /mnt/tera {wb.free // (1024**3)} GB free (SD card)")

    say("")
    say("[green]ready[/green]" if problems == 0 and HAS_RICH else ("ready" if problems == 0 else f"{problems} problem(s)"), markup=HAS_RICH)
    return 0 if problems == 0 else 1


# --------------------------------------------------------------------------
# scope bootstrap
# --------------------------------------------------------------------------
def write_engagement(scope: str, authorizing: str = "operator-declared") -> str:
    """CLI scope bootstrap: same normalised engagement store the agent reads."""
    rel = engagement.write(scope, authorizing)
    index.reindex(force=False)
    return rel


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------
def run_once(args, goal: str) -> int:
    mode = get_mode(args.mode)
    if args.model:
        mode.model_key = args.model
    if args.verify and hasattr(mode, "verify"):
        mode.verify = args.verify
    if args.steps:
        mode.max_steps = args.steps
    if args.iterations is not None:
        mode.max_iterations = args.iterations
    if mode.name == "attack":
        mode.task = getattr(args, "task", None)
        mode.resume = getattr(args, "resume", False)
        mode.objective = getattr(args, "objective", "") or goal

    if args.scope:
        rel = write_engagement(args.scope)
        say(f"engagement written: {rel}")
    if mode.name == "attack" and not args.authorized:
        say("note: attack mode runs read-only until you pass --authorized")

    banner()
    spec = llm.resolve(mode.model_key)
    say(f"mode={mode.name}  model={spec.model_id.split('/', 1)[-1]}  ctx={spec.num_ctx}  vault={config.VAULT_DIR}")
    say(f"goal={goal}")
    say("")

    runner = Runner(
        mode,
        authorized=args.authorized,
        dry=args.dry_run,
        verbose=args.verbose,
        time_budget=getattr(args, "time_budget", None),
        echo=say,
    )
    result = runner.run(goal)

    say("")
    style = "green" if result.done else "yellow"
    say(f"[{style}]status={result.status}  iterations={result.iterations}  {result.seconds:.0f}s[/{style}]" if HAS_RICH else
        f"status={result.status}  iterations={result.iterations}  {result.seconds:.0f}s", markup=HAS_RICH)
    if result.verdict.summary:
        say(f"summary: {result.verdict.summary}")
    if result.verdict.evidence:
        say("evidence: " + ", ".join(result.verdict.evidence))
    if result.error and not result.done:
        say(f"reason: {result.error}")
    if result.journal:
        say(f"journal: {result.journal}")
    from terranova import workspace as _workspace
    say(f"trace:   {_workspace.rel(_workspace.trace(result.session))}")
    return 0 if result.done else 2


# --------------------------------------------------------------------------
# interactive
# --------------------------------------------------------------------------
HELP = """commands
  /mode <utility|attack|thinking|dream>   switch mode
  /scope <cidr>                           set engagement scope
  /authorized on|off                      allow intrusive actions
  /models                                 show the model fleet
  /status                                 vault + tree summary
  /help                                   this list
  /quit                                   exit
anything else is sent to the current mode as a goal."""


def repl(args) -> int:
    banner()
    mode_name = args.mode
    say(f"mode={mode_name}. type /help for commands.\n")
    while True:
        try:
            line = input("tera> ").strip()
        except (EOFError, KeyboardInterrupt):
            say("\nbye")
            return 0
        if not line:
            continue
        if line in {"/quit", "/exit"}:
            say("bye")
            return 0
        if line == "/help":
            say(HELP)
            continue
        if line == "/models":
            for key, spec in config.FLEET.items():
                say(f"  {key:<4} {spec.model_id} ctx={spec.num_ctx}")
            continue
        if line == "/status":
            index.reindex(force=False)
            say(f"  vault={config.VAULT_DIR}")
            say(f"  notes={index.stats()['notes']} hosts={len(tree.hosts())} findings={len(tree.findings())}")
            continue
        if line.startswith("/mode"):
            _, _, value = line.partition(" ")
            value = value.strip().lower()
            if value in MODES:
                mode_name = value
                say(f"mode={mode_name}")
            else:
                say(f"unknown mode. choose: {', '.join(MODES)}")
            continue
        if line.startswith("/scope "):
            rel = write_engagement(line.split(" ", 1)[1].strip())
            say(f"engagement written: {rel}")
            continue
        if line.startswith("/authorized"):
            args.authorized = line.strip().endswith("on")
            say(f"authorized={args.authorized}")
            continue

        args.mode = mode_name
        try:
            run_once(args, line)
        except KeyboardInterrupt:
            say("\ninterrupted")
        except Exception as exc:
            say(f"error: {type(exc).__name__}: {exc}")
        say("")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tera-nova",
        description="Small-model network operations agent with a vault-first memory.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=HELP,
    )
    parser.add_argument("goal", nargs="?", help="what to do; omit for interactive mode")
    parser.add_argument("--goal", dest="goal_text", help="same as the positional goal")
    parser.add_argument("--mode", "-m", default="utility", choices=sorted(MODES))
    parser.add_argument("--model", help="fleet key (9b/4b/2b) or any installed Ollama model name")
    parser.add_argument("--list-models", action="store_true", help="show installed models and exit")
    parser.add_argument("--scope", help="engagement CIDR, e.g. 192.168.1.0/24 (writes an engagement note)")
    parser.add_argument("--authorized", action="store_true", help="allow intrusive actions inside scope")
    parser.add_argument(
        "--local",
        action="store_true",
        help="show this machine's network and the engagement it suggests",
    )
    parser.add_argument(
        "--allow-high-blast",
        action="store_true",
        help="pre-approve high-blast actions for this session (cred_test, sqlmap_scan, ADCS)",
    )
    parser.add_argument("--verify", help="utility only: command that must exit 0 before completion is accepted")
    parser.add_argument("--steps", type=int, help="override max model steps per iteration")
    parser.add_argument("--iterations", type=int, help="override max outer iterations")
    parser.add_argument("--time-budget", type=int, help="wall-clock seconds for the whole session")
    parser.add_argument("--task", help="attack: task id, so the todolist persists across runs")
    parser.add_argument("--resume", action="store_true", help="attack: continue an existing task's plan")
    parser.add_argument("--objective", default="", help="attack: the planning objective, e.g. 'domain admin'")
    parser.add_argument("--dry-run", action="store_true", help="skip the model, exercise the plumbing")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--doctor", action="store_true", help="check environment and exit")
    parser.add_argument("--reindex", action="store_true", help="rebuild the vault index and exit")
    parser.add_argument("--sessions", action="store_true", help="list the runs the vault knows about and exit")
    parser.add_argument("--session", metavar="ID", help="show one session (id or unique prefix) and exit")
    parser.add_argument("--report", metavar="TASK", help="write an engagement report for TASK and exit")
    parser.add_argument(
        "--attackpath",
        "--path",
        dest="attackpath",
        action="store_true",
        help="show the path from current access to the objective (alias: --path)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    from terranova import approval

    approval.set_auto(getattr(args, "allow_high_blast", False))
    if approval.active().auto:
        say("high-blast actions pre-approved for this session (--allow-high-blast)")

    if getattr(args, "local", False):
        from terranova import local

        say(local.render())
        return 0
    if args.doctor:
        return doctor()
    if args.sessions or args.session:
        vault.ensure_layout()
        index.reindex(force=False)
        from terranova import sessions

        if args.session:
            session, candidates = sessions.find(args.session)
            if session is None:
                if candidates:
                    say(f"'{args.session}' matches {len(candidates)} sessions:")
                    for item in candidates[:10]:
                        say(f"  {item.line()}")
                else:
                    say(f"no session matches '{args.session}'")
                return 1
            say(sessions.detail(session))
            return 0
        say(sessions.render())
        return 0

    if args.report:
        vault.ensure_layout()
        from terranova import report, sessions

        try:
            task = sessions.resolve_task(args.report)
        except ValueError as exc:
            say(str(exc))
            return 1
        say(f"wrote {report.write(task)}")
        return 0
    if args.attackpath:
        from terranova import attackpath

        say(attackpath.render())
        return 0
    if args.list_models:
        models = llm.catalog()
        if config.LLM_BASE:
            say(f"  llm        OpenAI-compatible at {config.LLM_BASE}")
        if not models:
            say(f"Ollama unreachable at {config.OLLAMA_BASE}")
            return 1
        for item in sorted(models, key=lambda m: m.get("details", {}).get("parameter_size", "")):
            name = item.get("name", "")
            meta = llm.info(name) or {}
            caps = "tools" if meta.get("tools") else "NO-TOOLS"
            say(f"{meta.get('params', '?'):>6} {meta.get('quant', '?'):>6} {meta.get('size_gb', 0):>5}GB "
                f"{caps:<9} {name}  -> ctx {config.guess_ctx(meta.get('params_b', 8))}")
        return 0
    if args.reindex:
        vault.ensure_layout()
        changed = index.reindex(force=True)
        say(f"reindexed {changed} notes ({index.stats()['notes']} total)")
        return 0

    vault.ensure_layout()
    goal = args.goal_text or args.goal
    if goal:
        return run_once(args, goal)
    return repl(args)


if __name__ == "__main__":
    raise SystemExit(main())
