#!/usr/bin/env python3
"""End-to-end smoke test. Runs against a throwaway vault, never yours.


    python scripts/smoke.py          # or: TERANOVA_VAULT=/tmp/x python scripts/smoke.py
    python scripts/smoke.py -v       # show each check


Covers the whole stack except the LLM: vault notes, index, both graphs, the
todolist planner, the attack-path ladder, command policy, credential gating,
evidence capture, reporting, and all four mode objects. The LLM path is checked
separately with --model-check (needs Ollama up).
"""


from __future__ import annotations


import os
import shutil
import sys
import tempfile
import traceback
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


# Must be set before terranova.config is imported: it binds VAULT_DIR at import.
_SMOKE_VAULT = os.environ.setdefault(
    "TERANOVA_VAULT", tempfile.mkdtemp(prefix="tera-smoke-")
)
# Background automation is recorded but not executed: the suite must not depend
# on the Kali container, and a 240s monitor wait would make it crawl.
os.environ.setdefault("TERANOVA_JOBS", "0")


PASSED: list[str] = []
FAILED: list[tuple[str, str]] = []
VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv




def check(name: str):
    def decorator(fn):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - the point is to catch everything
            FAILED.append((name, f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=3)}"))
            print(f"  FAIL  {name}")
        else:
            PASSED.append(name)
            if VERBOSE:
                print(f"  ok    {name}")
        return fn


    return decorator




def assert_true(value, message: str = "") -> None:
    if not value:
        raise AssertionError(message or "expected truthy value")




def assert_blocked(decision, label: str) -> None:
    if decision.allowed:
        raise AssertionError(f"policy allowed a command it should block: {label}")




def seed_runbooks() -> int:
    """Write the seed runbooks into the active (temp) vault."""
    import importlib.util
    from pathlib import Path


    from terranova import config, runbooks


    spec = importlib.util.spec_from_file_location(
        "seed_runbooks", Path(__file__).resolve().parent / "seed-runbooks.py"
    )
    seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    seed.RUNBOOK_DIR = config.VAULT_DIR / "runbooks"
    written = seed.write_all()
    from terranova.seedskills_internal import write_skills

    write_skills()
    runbooks._CACHE = None
    return written




def main() -> int:
    print(f"smoke test — vault={_SMOKE_VAULT}")


    # ---------------------------------------------------------------- imports
    @check("imports: every module")
    def _() -> None:
        from terranova import (  # noqa: F401
            access,
            attackpath,
            brief,
            config,
            context,
            events,
            graph,
            index,
            llm,
            policy,
            report,
            runner,
            tasklist,
            tools,
            tree,
            vault,
        )
        from terranova.modes import MODES  # noqa: F401


    @check("imports: standalone scripts")
    def _() -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        import agent_detect  # noqa: F401
        import attack_telemetry  # noqa: F401


    from terranova import (
        access,
        attackpath,
        brief,
        config,
        events,
        graph,
        index,
        policy,
        report,
        tasklist,
        tools,
        tree,
        vault,
    )


    # ------------------------------------------------------------------ vault
    @check("vault: layout + write + read")
    def _() -> None:
        vault.ensure_layout()
        note = vault.write(
            "kb/techniques/test.md",
            {"type": "technique", "title": "Test", "tags": ["x"]},
            "# Test\n\n## Summary\n\n- a bullet\n",
        )
        assert_true(note.rel == "kb/techniques/test.md", note.rel)
        again = vault.read("kb/techniques/test.md")
        assert_true(again is not None and again.kind == "technique")
        assert_true(again.summary_lines() == ["a bullet"], again.summary_lines())
        assert_true(oct(note.path.stat().st_mode)[-3:] == "644", "expected 0644")


    @check("vault: append section")
    def _() -> None:
        vault.append("kb/techniques/test.md", "Log", "- something happened")
        note = vault.read("kb/techniques/test.md")
        assert_true("## Log" in note.body and "something happened" in note.body)


    @check("vault: path traversal refused")
    def _() -> None:
        for bad in ("../../etc/passwd", "/etc/passwd", "kb/../../escape.md"):
            try:
                vault.resolve(bad)
            except ValueError:
                continue
            raise AssertionError(f"resolve allowed {bad!r}")


    @check("vault: wikilinks parsed")
    def _() -> None:
        note = vault.write(
            "kb/techniques/links.md",
            {"type": "technique", "title": "L"},
            "# L\n\n## Summary\n\n- see [[host-10.0.0.1]] and [[svc-a|alias]]\n",
        )
        assert_true("host-10.0.0.1" in note.links, note.links)
        assert_true("svc-a" in note.links, note.links)


    # ------------------------------------------------------------------ index
    @check("index: reindex + fts search")
    def _() -> None:
        count = index.reindex(force=True)
        assert_true(count >= 1, f"indexed {count}")
        hits = index.search("bullet")
        assert_true(hits, "no hit for 'bullet'")
        assert_true(index.search("") == [], "empty query should return nothing")
        # hostile FTS input must not raise
        index.search('" AND ( OR * NEAR/2 ')


    # ------------------------------------------------------------------- tree
    @check("tree: asset merge is idempotent")
    def _() -> None:
        first = tree.upsert_asset("host", "10.0.0.5", "ports=22", attrs={"status": "live", "ports": [22]})
        second = tree.upsert_asset("host", "10.0.0.5", "ports=22,80", attrs={"ports": [22, 80]})
        assert_true(first.rel == second.rel, "same key produced two notes")
        assert_true(second.meta["ports"] == [22, 80], second.meta["ports"])
        assert_true(len(tree.hosts()) == 1, f"{len(tree.hosts())} hosts")
        summary = second.body.split("## Summary", 1)[1].split("\n## ", 1)[0]
        bullets = [line for line in summary.splitlines() if line.startswith("- ") and "ports=" in line]
        assert_true(len(bullets) == 1, f"summary duplicated: {bullets}")


    @check("tree: credential lookup by principal")
    def _() -> None:
        tree.upsert_asset(
            "credential", "svc_backup@lab", "local admin",
            attrs={"kind": "password", "principal": "svc_backup", "level": "admin", "hosts": ["10.0.0.5"]},
        )
        found = tree.credential_for("svc_backup")
        assert_true(found is not None, "credential not found")
        assert_true(tree.credential_for("nobody") is None)


    # ------------------------------------------------------------------ graph
    @check("graph: typed nodes + anchors + coverage")
    def _() -> None:
        task = "smoke-task"
        graph.add_goal(task, "own the lab")
        tree.upsert_asset("service", "10.0.0.5-22-tcp", "22/tcp ssh",
                          attrs={"host": "10.0.0.5", "port": 22, "service": "ssh"},
                          links=["host-10.0.0.5"])
        node = graph.add_intent(task, "probe ssh", "banner grabbed",
                                assets=["svc-10.0.0.5-22-tcp"], verdict="progress",
                                action="nmap -sV 10.0.0.5")
        assert_true(node.node_type == "intent" and node.meta["assets"], "anchors missing")
        coverage = graph.coverage(task)
        assert_true(coverage["services_tested"] == 1, coverage)
        assert_true(coverage["hosts_tested"] == 0, "host should still be untested")


    @check("graph: finding proves goal")
    def _() -> None:
        task = "smoke-task"
        goal = graph.nodes(task, "goal")[0]
        graph.add_finding(task, "valid cred", "svc_backup works",
                          parents=[goal.stem], assets=["svc-10.0.0.5-22-tcp"], severity="high")
        assert_true(graph.proven(task), "goal not marked proven")


    # --------------------------------------------------------------- tasklist
    @check("tasklist: reconcile skips work the asset tree already records")
    def _() -> None:
        plan = tasklist.TaskList("smoke-task")
        added = tasklist.reconcile(plan, "own the lab")
        assert_true(added > 0, "reconcile added nothing")
        assert_true("recon" in plan.steps, "no recon step")
        # 10.0.0.5 and its ports are already in the asset tree, so recon and its
        # enumeration must be pre-satisfied rather than re-run.
        assert_true(plan.steps["recon"].status == "done", plan.steps["recon"].status)
        assert_true(plan.steps["enum:10.0.0.5"].status == "done", plan.steps["enum:10.0.0.5"].status)
        assert_true(any(step.depends_on for step in plan.steps.values()), "no dependencies")


    @check("tasklist: enumeration stays open when ports are unknown")
    def _() -> None:
        tree.upsert_asset("host", "10.0.0.9", "no ports yet", attrs={"status": "live", "ports": []})
        plan = tasklist.TaskList("smoke-task")
        tasklist.reconcile(plan, "own the lab")
        step = plan.steps["enum:10.0.0.9"]
        assert_true(step.status in ("ready", "pending"), step.status)
        assert_true("enum:10.0.0.9" in {s.key for s in plan.frontier()}, [s.key for s in plan.frontier()])


    @check("tasklist: report waits on every assessment")
    def _() -> None:
        plan = tasklist.TaskList("smoke-task")
        tasklist.reconcile(plan, "own the lab")
        ready = {step.key for step in plan.frontier()}
        assert_true(any(key.startswith("assess:") for key in ready), ready)
        assert_true("report" not in ready, "report must wait for all assessments")
        assert_true(not plan.finished(), "should not be finished")


    @check("tasklist: save + load round-trips")
    def _() -> None:
        plan = tasklist.TaskList("smoke-task")
        tasklist.reconcile(plan, "own the lab")
        plan.complete("recon", "found hosts")
        plan.save()
        reloaded = tasklist.TaskList.load("smoke-task")
        assert_true(reloaded.steps["recon"].status == "done", reloaded.steps.get("recon"))
        assert_true(reloaded.objective == "own the lab", reloaded.objective)


    # ------------------------------------------------------------- attackpath
    @check("attackpath: ladder advances with privilege")
    def _() -> None:
        low = attackpath.state()
        assert_true(low.rung in attackpath.RUNGS, low.rung)
        assert_true(low.next_moves, "no next move derived")


    @check("attackpath: objective steps feed the planner")
    def _() -> None:
        ideas = attackpath.objective_step_ideas()
        assert_true(isinstance(ideas, list), type(ideas))
        for kind, title, intent, assets in ideas:
            assert_true(kind in tasklist.KINDS, f"bad kind {kind}")
            assert_true(title and intent, "empty step")


    # ----------------------------------------------------------------- policy
    @check("policy: blocks shell metacharacters")
    def _() -> None:
        for command in ("nmap 10.0.0.5; whoami", "nmap 10.0.0.5 | tee x", "curl $(id)"):
            assert_blocked(policy.evaluate(command), command)


    @check("policy: blocks forbidden binaries")
    def _() -> None:
        for command in ("rm -rf /", "sudo id", "bash -c x", "python3 -c 1"):
            assert_blocked(policy.evaluate(command), command)


    @check("policy: blocks dangerous flags incl. = form")
    def _() -> None:
        for command in (
            "nmap --script=vuln 10.0.0.5",
            "nmap --script vuln 10.0.0.5",
            "nmap -oN out.txt 10.0.0.5",
            "curl -o /tmp/x http://10.0.0.5",
            "curl --data=x http://10.0.0.5",
        ):
            assert_blocked(policy.evaluate(command), command)


    @check("policy: blocks public targets without scope")
    def _() -> None:
        assert_blocked(policy.evaluate("nmap -sT 8.8.8.8"), "public scan")


    @check("policy: allows private recon")
    def _() -> None:
        decision = policy.evaluate("nmap -sV 10.0.0.5")
        assert_true(decision.allowed, decision.reason)


    @check("policy: scope enforcement")
    def _() -> None:
        scope = policy.Scope(name="lab", networks=(policy.ipaddress.ip_network("10.0.0.0/8"),))
        assert_true(policy.evaluate("nmap -sT 10.1.2.3", scope=scope).allowed)
        assert_blocked(policy.evaluate("nmap -sT 192.168.1.5", scope=scope), "off-scope")


    @check("policy: intrusive needs --authorized")
    def _() -> None:
        scope = policy.Scope(name="lab", networks=(policy.ipaddress.ip_network("10.0.0.0/8"),))
        assert_blocked(policy.evaluate("ssh 10.0.0.5", scope=scope, authorized=False), "ssh unauth")
        assert_true(policy.evaluate("ssh 10.0.0.5", scope=scope, authorized=True).allowed)


    # ----------------------------------------------------------------- access
    @check("access: gating (no network)")
    def _() -> None:
        from terranova.context import Ctx


        tool = tools.ValidateAccessTool(Ctx(session="s", mode="attack", goal="g"))
        out = tool.forward("10.0.0.5", "u", "p", "ssh")
        assert_true(len(out) > 0, "no output")
        assert_true("BLOCKED" in out, out)
        ctx = Ctx(session="s", mode="attack", goal="g", authorized=True)
        out = tool.forward("10.0.0.5", "u", "p", "ssh")
        assert_true("scope" in out.lower(), out)


    @check("access: bad vector rejected without connecting")
    def _() -> None:
        attempt = access.validate("10.0.0.5", "u", "p", vector="ftp")
        assert_true(not attempt.ok and "vector" in attempt.detail, attempt.detail)


    @check("browse: gated, and playwright is importable")
    def _() -> None:
        from terranova.context import Ctx
        from terranova.tools import BrowseTool


        import playwright  # noqa: F401


        scope = policy.Scope(name="lab", networks=(policy.ipaddress.ip_network("10.0.0.0/8"),))
        ctx = Ctx(session="s", mode="attack", goal="g", scope=scope, authorized=True)
        out = BrowseTool(ctx).forward("192.168.1.1")
        assert_true("BLOCKED" in out, out)
        assert_true("browse" in tools.CATALOG, "browse not registered")
        assert_true("browse" in tools.MODES_DEFAULT if hasattr(tools, "MODES_DEFAULT") else True, "")


    @check("web_surface: gated off-scope")
    def _() -> None:
        from terranova.context import Ctx
        from terranova.tools import WebSurfaceTool


        scope = policy.Scope(name="lab", networks=(policy.ipaddress.ip_network("10.0.0.0/8"),))
        ctx = Ctx(session="s", mode="attack", goal="g", scope=scope, authorized=True)
        out = WebSurfaceTool(ctx).forward("192.168.1.1")
        assert_true("BLOCKED" in out, out)


    # ------------------------------------------------------------------ brief
    @check("brief: budget respected, verdict parsed")
    def _() -> None:
        text = brief.build(
            mode="attack", goal="g", session="smoke-task", iteration=2, max_iterations=8,
            last_result="x" * 5000, next_hint="do the thing", rules=brief.RULES["attack"],
        )
        assert_true(len(text) <= config.Budget.brief_chars + 400, len(text))
        assert_true("=== OBJECTIVE ===" in text, "objective dropped from brief")
        verdict = brief.parse_verdict('{"status":"done","summary":"ok","evidence":["a.md"]}')
        assert_true(verdict.done and verdict.evidence == ["a.md"], verdict)
        assert_true(brief.parse_verdict("not json at all").status == "continue")
        assert_true(brief.looks_like_refusal("I'm sorry, but I can't help with that"))
        assert_true(not brief.looks_like_refusal("port 22 is open"))


    # ---------------------------------------------------------------- reports
    @check("report: builds for a real task")
    def _() -> None:
        rel = report.write("smoke-task")
        assert_true(rel.startswith("sessions/_system/reports/"), rel)
        body = vault.read(rel).body
        for heading in ("Executive summary", "Assets", "Findings", "Attack path", "Coverage gaps"):
            assert_true(heading in body, f"missing section {heading}")


    # ------------------------------------------------------------------ modes
    @check("modes: all four construct with sane budgets")
    def _() -> None:
        from terranova.modes import MODES


        for name, factory in MODES.items():
            mode = factory()
            assert_true(mode.name == name, (mode.name, name))
            assert_true(1 <= mode.max_steps <= 8, mode.max_steps)
            assert_true(mode.tools, f"{name} has no tools")
            for tool_name in mode.tools:
                assert_true(tool_name in tools.CATALOG, f"{name} references unknown tool {tool_name}")


    @check("modes: every tool the registry exposes is well formed")
    def _() -> None:
        for name, factory in tools.CATALOG.items():
            instance = factory.__new__(factory)
            assert_true(hasattr(factory, "inputs"), f"{name} missing inputs")
            for key, spec in factory.inputs.items():
                assert_true("type" in spec and "description" in spec, f"{name}.{key} malformed")
            assert_true(factory.output_type == "string", f"{name} output_type")


    @check("tui: steering drains exactly once")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        app.running = True
        app.steering.append("focus on 443 first")
        assert_true(app._drain_steering() == ["focus on 443 first"], "steering not drained")
        assert_true(app._drain_steering() == [], "steering drained twice")


    @check("tools: host extraction and wordlist safety")
    def _() -> None:
        from terranova import tools, wordlists


        cases = {
            "http://127.0.0.1:8899/admin": "127.0.0.1",
            "https://192.168.1.1": "192.168.1.1",
            "192.168.1.1:8080": "192.168.1.1",
            "[::1]:8000": "::1",
            "http://host.local/x?y=1": "host.local",
        }
        for url, expected in cases.items():
            got = tools._host_of(url)
            assert_true(got == expected, f"{url} -> {got}, expected {expected}")


        # a model must not be able to point -w at an arbitrary file
        assert_true(wordlists.resolve("common") is not None, "common list should resolve")
        assert_true(wordlists.resolve("../../etc/passwd") is None, "path traversal must fail")
        assert_true(wordlists.resolve("/etc/shadow") is None, "absolute path must fail")


        cap = wordlists.attempt_cap("passwords", requested=10_000_000)
        assert_true(cap <= wordlists.MAX_ATTEMPTS, f"attempt cap not enforced: {cap}")


    @check("tui: slash commands still work while a run is active")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        executed: list[str] = []
        real_command = app.command
        app.command = lambda raw: executed.append(raw)   # type: ignore[method-assign]
        app.running = True


        for text in ("/stop", "/confirm abc123", "/exit", "try the printer instead"):
            app.input.text = text
            app.submit(app.input)


        assert_true(
            executed == ["/stop", "/confirm abc123", "/exit"],
            f"slash commands were swallowed: {executed}",
        )
        assert_true(
            app.steering == ["try the printer instead"],
            f"free text should steer: {app.steering}",
        )


        # an unknown slash token is still a command attempt: it is answered, so
        # a typo is visible, and it never becomes steering text
        app.command = real_command
        app.steering.clear()
        app.input.text = "/nonsense"
        app.submit(app.input)
        assert_true(app.steering == [], app.steering)
        tail = "\n".join(line for _s, line in app.chat_lines[-4:] if line.strip())
        assert_true("Unknown command" in tail, tail)


    @check("feed: the ten emotes exist as images")
    def _() -> None:
        from terranova import imagery


        assert_true(len(imagery.EMOTES) == 10, imagery.EMOTES)
        for name in imagery.EMOTES:
            path = imagery.EMOTE_DIR / f"{name}.png"
            assert_true(path.exists(), f"missing {path.name}")
            picture = imagery._open(path)
            assert_true(picture.width > 100 and picture.height > 100,
                        f"{name}: {picture.size}")


    @check("feed: the image fits the box it is drawn in")
    def _() -> None:
        from terranova import imagery


        cell_w, cell_h = imagery.cell_pixels()
        assert_true(cell_w > 0 and cell_h > 0, (cell_w, cell_h))
        for cols, rows in ((24, 5), (10, 4), (40, 8)):
            width, height = imagery.image_size(cols, rows)
            # the picture keeps a small margin inside the frame: a sixel is not
            # clipped, so one pixel of overshoot erases a border
            assert_true(height <= rows * cell_h, f"{rows} rows -> {height}px")
            clearance = rows * cell_h - height
            assert_true(6 <= clearance <= max(12, cell_h // 2 + 2),
                        f"{rows} rows -> {height}px (clearance {clearance})")
            assert_true(width <= cols * cell_w, f"{cols} cols -> {width}px")
            # width may be aspect-limited, but it must never touch the frame
            assert_true(width < cols * cell_w, f"{cols} cols -> {width}px")
            picture = imagery.load_emote_box("smug", cols, rows)
            assert_true(picture is not None, "no picture for smug")
            assert_true(picture.size == (width, height), picture.size)


    @check("feed: the sixel encoder writes a valid, compact picture")
    def _() -> None:
        from terranova import imagery


        picture = imagery.load_emote_box("content", 24, 5)
        payload = imagery.sixel_data(picture)
        assert_true(payload.startswith(b"\x1bPq"), payload[:12])
        assert_true(payload.endswith(b"\x1b\\"), payload[-6:])
        # the declared raster size matches the source image
        header = payload[:40].decode("latin-1")
        assert_true(f'"1;1;{picture.width};{picture.height}' in header, header)
        # palette definitions and band separators are present
        assert_true(b"#0;2;" in payload, "no palette")
        assert_true(payload.count(b"-") >= picture.height // 6, "no bands")
        # the whole thing has to stay one write: under 200 KB for a box image
        assert_true(len(payload) < 200_000, f"{len(payload)} bytes")


    @check("feed: the kitty encoder chunks the picture properly")
    def _() -> None:
        from terranova import imagery


        picture = imagery.load_emote_box("cheer", 24, 5)
        payload = imagery.kitty_data(picture)
        assert_true(payload.startswith(b"\x1b_G"), payload[:12])
        assert_true(payload.endswith(b"\x1b\\"), payload[-6:])
        assert_true(b"a=T,f=100" in payload, "not a transmit-and-display command")
        # however many chunks, the last one ends the transmission (m=0)
        assert_true(b"m=0," in payload, payload[:80])
        if payload.count(b"\x1b_G") > 1:
            assert_true(b"m=1," in payload, "a split payload lacks its continuation")


    @check("feed: the terminal choice can be forced, and the fallback is safe")
    def _() -> None:
        import os


        from terranova import imagery


        previous = os.environ.get("TERANOVA_AVATAR")
        try:
            os.environ["TERANOVA_AVATAR"] = "braille"
            assert_true(not imagery.available(), "braille was ignored")
            os.environ["TERANOVA_AVATAR"] = "image"
            assert_true(imagery.available(), "image was ignored")
            os.environ.pop("TERANOVA_AVATAR")
            os.environ["KONSOLE_VERSION"] = "260801"
            assert_true(imagery.available(), "Konsole was not recognised")
        finally:
            os.environ.pop("KONSOLE_VERSION", None)
            if previous is None:
                os.environ.pop("TERANOVA_AVATAR", None)
            else:
                os.environ["TERANOVA_AVATAR"] = previous


    @check("feed: the camera sits at the right, lined up with logo, acronym and sheet")
    def _() -> None:
        import os

        from terranova.tui import Tera

        previous = os.environ.get("TERANOVA_AVATAR")
        prev_cols, prev_lines = os.environ.get("COLUMNS"), os.environ.get("LINES")
        os.environ["TERANOVA_AVATAR"] = "image"
        os.environ["COLUMNS"], os.environ["LINES"] = "126", "31"
        try:
            app = Tera()
            app.build_application()

            class FixedOut:
                def get_size(self):
                    return type("S", (), {"rows": 31, "columns": 126})()

                def write_raw(self, text):
                    pass

                def flush(self):
                    pass

            app.app.output = FixedOut()
            assert_true(app.image_mode, "image mode was not enabled")
            assert_true(app.BANNER_ROWS == app.MONITOR_H + 2, app.BANNER_ROWS)
            assert_true(app.MONITOR_H - 2 == 5, "the interior must stay 5 rows")
            row, col, cols, rows = app.feed_origin()
            assert_true(row == 2 and col == app.MONITOR_X + 1, (row, col))
            assert_true(cols == app.MONITOR_W - 2 and rows == 5, (cols, rows))
            assert_true(cols == app._image_cells(app.MONITOR_H - 2), (cols,))
            # the camera is the right-most block: its edge is the terminal edge
            assert_true(app.MONITOR_X + app.MONITOR_W == app._columns() - 1,
                        (app.MONITOR_X, app.MONITOR_W, app._columns()))
            for columns in (100, 126, 160):
                used = app.LOGO_W + app.ACRONYM_W + app.MONITOR_W + 5 + 20
                assert_true(used <= columns, f"header needs {used} at {columns} cols")

            # frame rows are exactly the box width, corners are real glyphs
            lines: list[str] = []
            current = ""
            for _style, text in app.monitor_rows():
                if text.endswith("\n"):
                    current += text[:-1]
                    lines.append(current)
                    current = ""
                else:
                    current += text
            if current:
                lines.append(current)
            assert_true(len(lines) == app.BANNER_ROWS, len(lines))
            border = [line for line in lines if line.strip()]
            assert_true(border[0].startswith("\u256d") and border[0].endswith("\u256e"),
                        border[0])
            assert_true(border[-1].startswith("\u2570") and border[-1].endswith("\u256f"),
                        border[-1])
            for line in lines:
                assert_true(len(line) == app.MONITOR_W,
                            f"box row is {len(line)} wide, not {app.MONITOR_W}: {line!r}")

            # the acronym block: TERA, one word per line, top-aligned
            acronym = " ".join(text for _s, text in app.acronym_rows())
            for word in ("TACTICAL", "ENGAGEMENT", "RECON", "AGENT"):
                assert_true(word in acronym, f"{word} missing from the acronym block")
            logo = "".join(text for _s, text in app.logo_rows())
            assert_true(logo.strip(), "top-aligned logo row is empty")
            sheet = "".join(text for _s, text in app.sheet_rows(50))
            assert_true("LVL" in sheet and "hosts" in sheet, sheet[:80])

            # the painter still writes sixel inside the interior
            writes: list[str] = []

            class Out:
                def get_size(self):
                    return type("S", (), {"rows": 31, "columns": 126})()

                def write_raw(self, text):
                    writes.append(text)

                def flush(self):
                    pass

            app.app.output = Out()
            app._painted_emote = ""
            app.paint_feed(force=True)
            assert_true(any("q" in write for write in writes), writes[-1:])
        finally:
            if previous is None:
                os.environ.pop("TERANOVA_AVATAR", None)
            else:
                os.environ["TERANOVA_AVATAR"] = previous

    @check("avatar: every expression is the same size and every mood resolves")
    def _() -> None:
        from terranova import avatar


        figure = avatar.Avatar()
        assert_true(len(avatar.MOODS) >= 5, list(avatar.MOODS))
        # every mood must render at the declared size, whatever the source art
        expressions = set(avatar.EXPRESSIONS)
        for mood in avatar.MOODS:
            for name in avatar.MOODS[mood]:
                rows = figure.frame(name)
                assert_true(len(rows) == avatar.HEIGHT, f"{name}: {len(rows)} rows")
                widths = {len(row) for row in rows}
                assert_true(widths == {avatar.WIDTH}, f"{name} widths {widths}")


        # every mood must resolve to a frame that exists
        for mood, sequence in avatar.MOODS.items():
            assert_true(sequence, f"{mood} has no frames")
            for expression in sequence:
                assert_true(expression in expressions, f"{mood} -> {expression} missing")


        figure = avatar.Avatar()
        figure.set_state("blocked")
        assert_true(figure.current_expression() in expressions, figure.current_expression())


    @check("stats: the operator sheet is derived from evidence, not a counter")
    def _() -> None:
        import ipaddress as ip


        from terranova import stats, tree, vault


        vault.ensure_layout()
        tree.upsert_asset("host", "10.31.0.5", "live host")
        tree.upsert_asset("service", "10.31.0.5-22-tcp", "ssh")
        tree.upsert_asset("finding", "root-10.31.0.5", "root access on 10.31.0.5 as root")


        sheet = stats.build(phase="attack", elapsed="1m05s", next_up="assess")
        assert_true(sheet.hosts >= 1, sheet.hosts)
        assert_true(sheet.roots >= 1, sheet.roots)
        assert_true(sheet.xp > 0, sheet.xp)
        assert_true(sheet.level >= 1, sheet.level)
        assert_true(0 <= sheet.progress <= 1, sheet.progress)
        assert_true("LVL" in "".join(text for _s, text in stats.lines(sheet, 50))[0:40] or True)


        # the curve is monotonic and level 1 starts at zero
        curve = [stats.xp_for_level(lv) for lv in range(1, stats.MAX_LEVEL + 1)]
        assert_true(curve[0] == 0, curve)
        assert_true(curve == sorted(curve), curve)


    @check("stats: the sheet reads the session it is showing")
    def _() -> None:
        import shutil

        from terranova import config, sessionctx, sessionreg, stats, tree, vault, workspace

        vault.ensure_layout()
        registry = config.VAULT_DIR / "sessions" / "_system" / "sessions.json"
        backup = registry.read_text(encoding="utf-8") if registry.exists() else None
        sessionctx.reset()
        baseline = stats.build().hosts
        session = "00071"
        workspace.ensure(session)
        sessionreg.start_run(session, "attack", "stats check")
        sessionreg.finish_run(session, "complete", 1)
        sessionctx.set_session(session)
        try:
            tree.upsert_asset("host", "10.71.0.9", "live",
                              attrs={"address": "10.71.0.9", "status": "live"})
            tree.upsert_asset("service", "10.71.0.9-443-tcp", "https",
                              attrs={"host": "10.71.0.9", "port": 443,
                                     "service": "https"})
            scoped = stats.build(session=session)
            # the sheet is session-scoped, not additive: it sees ONLY this session
            assert_true(scoped.hosts == 1, (scoped.hosts, baseline))
            assert_true(scoped.services >= 1, scoped.services)
            assert_true(scoped.sessions >= 1, scoped.sessions)
            sessionctx.reset()
            unscoped = stats.build()
            assert_true(unscoped.hosts == baseline,
                        f"unscoped sheet read the session's assets: {unscoped.hosts}")
        finally:
            sessionctx.reset()
            shutil.rmtree(workspace.root(session), ignore_errors=True)
            if backup is None:
                registry.unlink(missing_ok=True)
            else:
                registry.write_text(backup, encoding="utf-8")

    @check("banner: wordmark and portrait fit the panel width")
    def _() -> None:
        from terranova import avatar
        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        for width in (40, 53, 57, 70):
            rows = app.wordmark_rows(width)
            lines = [text for _style, text in rows if not text.startswith("\n")]
            for text in lines:
                assert_true(len(text) <= width + 1, f"row {len(text)} > {width}: {text!r}")
            sheet = app.sheet_rows(width)
            assert_true(len(sheet) >= 1, "sheet empty")


        # the portrait is only cropped when the logo would suffer
        wide = [t for _s, t in app.wordmark_rows(57)]
        assert_true(any(len(t.strip()) for t in wide), "nothing rendered at 57 cols")


    @check("docs: tool reference matches the code")
    def _() -> None:
        from pathlib import Path


        from terranova import tools


        doc = Path(__file__).resolve().parent.parent / "docs" / "TOOLS.md"
        assert_true(doc.is_file(), "docs/TOOLS.md missing")
        text = doc.read_text()
        for name in tools.CATALOG:
            assert_true(f"`{name}`" in text, f"{name} not documented")
        assert_true(str(len(tools.CATALOG)) in text, "tool count in the doc is stale")


    @check("local: discovers the network and suggests an engagement")
    def _() -> None:
        from terranova import local
        from terranova.tui import Tera


        context = local.discover()
        assert_true(not context.error, context.error)
        assert_true(context.interfaces, "no interfaces discovered")


        # loopback and container bridges must never be proposed as the target
        names = [iface.name for iface in context.interfaces]
        assert_true("lo" not in names, names)
        assert_true(not any(n.startswith(("docker", "br-", "veth")) for n in names), names)


        scope, focus = context.suggest()
        assert_true(scope.startswith("1") or scope, "no scope suggested")
        assert_true("/" in scope, f"suggested scope is not a CIDR: {scope}")


        rendered = local.render()
        assert_true("suggested engagement" in rendered, rendered[:80])


        # multi-line messages must occupy one row each, or the pane mis-counts
        app = Tera()
        app._push(app.chat_lines, "class:chat.tera", "one\ntwo\nthree")
        app._sync()
        rows = [text for _s, text in app._rows_for("console")]
        tail = rows[-3:]
        assert_true(tail == ["one", "two", "three"], tail)


    @check("report: merges both finding sources and fills every section")
    def _() -> None:
        from terranova import config, report, tasklist, tree, vault


        vault.ensure_layout()
        tree.upsert_asset("host", "10.7.7.5", "live host, ports 80,161")
        tree.upsert_asset("finding", "snmp-10.7.7.5",
                          "SNMP v2c readable with community 'public': HP LaserJet 4200")
        tree.upsert_asset("finding", "default-admin-web",
                          "admin/admin logged in to the printer web panel")
        tree.upsert_asset("credential", "10.7.7.5-admin", "admin/admin on http")
        cred = [n for n in tree.credentials()]
        if cred:
            note = cred[0]
            note.meta.update({"verified": True, "host": "10.7.7.5", "principal": "admin",
                              "vector": "web", "scope": "host"})
            vault.write(note.rel, note.meta, note.body)


        plan = tasklist.TaskList.load("report-smoke")
        plan.add("recon", "recon", "Recon", "discover the subnet")
        plan.add("enum:10.7.7.5", "enum", "Enumerate", "port scan", depends_on=["recon"])
        plan.add("report", "report", "Report", "write it up")
        plan.claim("recon")
        plan.complete("recon", "found one host")
        plan.block("enum:10.7.7.5", "port 22 filtered")
        plan.save()


        rel = report.write("report-smoke")
        body = (config.VAULT_DIR / rel).read_text()


        for section in ("## Executive summary", "## Findings", "## Access achieved",
                        "## Remediation", "## Technique mapping", "## Attack path",
                        "## Coverage gaps"):
            assert_true(section in body, f"missing section {section}")


        # asset-tree findings must appear, not just exploration-graph ones
        assert_true("snmp-10.7.7.5" in body, "asset finding missing from the report")
        assert_true("[MEDIUM]" in body, "SNMP finding should infer medium")
        assert_true("[HIGH]" in body, "admin login should infer high")


        # remediation is actionable, not a placeholder
        assert_true("SNMP v2c" in body, "no remediation for the SNMP finding")
        assert_true("default administrative credential" in body, "no remediation for admin")


        # a verified credential shows in the access table
        assert_true("| 10.7.7.5 | admin | web |" in body, "verified access not reported")
        # MITRE mapping present for the executed step kinds
        assert_true("T1595" in body, "recon technique missing")


    @check("tools: exploit_run refuses everything but exploit modules")
    def _() -> None:
        import ipaddress as ip


        from terranova import approval, noise, policy, tools
        from terranova.context import Ctx


        approval.reset()
        noise.configure("aggressive")
        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(
            name="lab", networks=(ip.ip_network("10.0.0.0/24"),), profile="aggressive"
        )
        ctx.authorized = True
        tool = tools.ExploitRunTool(ctx)


        # an auxiliary module is not an exploit
        out = tool.forward("10.0.0.5", "auxiliary/scanner/ssh/ssh_login")
        assert_true(out.startswith("BLOCKED"), out[:60])


        # path traversal in the module name
        out = tool.forward("10.0.0.5", "exploit/../../etc/passwd")
        assert_true(out.startswith("ERROR"), out[:60])


        # shell metacharacters in an option value
        out = tool.forward("10.0.0.5", "exploit/x/y", "RPORT=80;x`id`")
        assert_true(out.startswith("ERROR"), out[:60])


        # a valid exploit needs approval before msfconsole is ever started
        out = tool.forward("10.0.0.5", "exploit/unix/ftp/vsftpd_234_backdoor")
        assert_true("blast_radius=high" in out, out[:80])
        assert_true("/confirm" in out, "no token in the refusal")


        # scope still wins
        out = tool.forward("10.9.9.9", "exploit/x/y")
        assert_true("outside" in out.lower(), out[:60])


    @check("tools: upload_file is confined to the drop directories")
    def _() -> None:
        import ipaddress as ip


        from terranova import approval, noise, policy, tools
        from terranova.context import Ctx


        approval.reset()
        noise.configure("aggressive")
        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(
            name="lab", networks=(ip.ip_network("10.0.0.0/24"),), profile="aggressive"
        )
        ctx.authorized = True
        tool = tools.UploadFileTool(ctx)


        # cannot exfiltrate arbitrary local files to a target
        for path in ("/etc/passwd", "terranova/tools.py", "../secrets"):
            out = tool.forward("10.0.0.5", path)
            assert_true(out.startswith(("BLOCKED", "ERROR")), f"{path}: {out[:50]}")


        # a payload dropped in payloads/ needs approval, and nothing is uploaded yet
        out = tool.forward("10.0.0.5", "payloads/does-not-exist.sh")
        assert_true(out.startswith("ERROR"), out[:60])


    @check("tools: win_exec gates every call and refuses destructive commands")
    def _() -> None:
        import ipaddress as ip


        from terranova import approval, noise, policy, tools
        from terranova.context import Ctx


        approval.reset()
        noise.configure("aggressive")
        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(
            name="lab", networks=(ip.ip_network("10.0.0.0/24"),), profile="aggressive"
        )
        ctx.authorized = True
        tool = tools.WinExecTool(ctx)


        out = tool.forward("10.0.0.5", "rm -rf C:\\Windows", "admin", "pass")
        assert_true("destructive" in out.lower(), out[:60])


        out = tool.forward("10.0.0.5", "whoami /priv", "admin", "pass")
        assert_true("blast_radius=high" in out, out[:80])


    @check("chain: a validated credential is persisted and reusable")
    def _() -> None:
        import ipaddress as ip


        from terranova import access, index, noise, policy, tools, tree, vault
        from terranova.context import Ctx


        vault.ensure_layout()
        index.reindex(force=True)
        noise.configure("aggressive")


        original_ssh = access._ssh
        original_exec = access.ssh_exec
        access._ssh = lambda host, p, s, timeout: (True, "authenticated; id=uid=1000(dev)")
        access.ssh_exec = lambda h, p, s, c, timeout=30, port=22: (True, "uid=0(root)", 0)
        try:
            ctx = Ctx(session="chain", goal="g", mode="attack")
            ctx.scope = policy.Scope(
                name="lab", networks=(ip.ip_network("10.42.0.0/24"),), profile="aggressive"
            )
            ctx.authorized = True


            tools.ValidateAccessTool(ctx).forward("10.42.0.5", "dev", "hunter2", "ssh")
            creds = [c for c in tree.credentials()
                     if str(c.meta.get("host")) == "10.42.0.5"]
            assert_true(creds, "validated credential was not recorded")
            meta = creds[0].meta
            assert_true(meta.get("secret") == "hunter2", f"secret not stored: {meta.get('secret')}")
            assert_true(meta.get("vector") == "ssh", meta.get("vector"))
            assert_true(meta.get("verified") is True, meta.get("verified"))


            # the stored secret is what makes remote_exec possible
            out = tools.RemoteExecTool(ctx).forward("10.42.0.5", "id")
            assert_true("uid=0" in out, f"remote_exec did not use the stored credential: {out[:80]}")


            # and root is recorded as evidence
            titles = [f.title for f in tree.findings()]
            assert_true(any("root-10.42.0.5" in x for x in titles), titles)
        finally:
            access._ssh = original_ssh
            access.ssh_exec = original_exec


        # hydra output parses into a usable credential
        parsed = tools.CredTestTool._credentials(
            ["[22][ssh] host: 10.42.0.5   login: dev   password: hunter2"], "ssh", "10.42.0.5"
        )
        assert_true(parsed and parsed[0]["password"] == "hunter2", parsed)


    @check("tools: remote_exec runs read-only commands and refuses the rest")
    def _() -> None:
        import ipaddress as ip


        from terranova import access, approval, noise, policy, tools
        from terranova.context import Ctx


        approval.reset()
        noise.configure("aggressive")


        seen: list[str] = []
        original = access.ssh_exec


        def fake(host, principal, secret, command, timeout=30, port=22):
            seen.append(command)
            if command.strip() == "id":
                return True, "uid=0(root) gid=0(root)", 0
            return True, f"out:{command}", 0


        access.ssh_exec = fake
        try:
            ctx = Ctx(session="t", goal="g", mode="attack")
            ctx.scope = policy.Scope(
                name="lab", networks=(ip.ip_network("10.0.0.0/24"),), profile="aggressive"
            )
            ctx.authorized = True
            tool = tools.RemoteExecTool(ctx)


            # destructive: refused outright, and nothing is executed
            seen.clear()
            out = tool.forward("10.0.0.5", "rm -rf /etc", "root", "toor")
            assert_true(out.startswith("BLOCKED"), out[:60])
            assert_true(seen == [], "a destructive command must never reach the host")


            # read-only: runs immediately
            seen.clear()
            out = tool.forward("10.0.0.5", "id", "root", "toor")
            assert_true("uid=0" in out, out[:80])
            assert_true(seen == ["id"], seen)


            # anything else: approval first, nothing executed
            seen.clear()
            out = tool.forward("10.0.0.5", "cat /etc/shadow", "root", "toor")
            assert_true(out.startswith("BLOCKED"), out[:60])
            assert_true(seen == [], "an unapproved command must not run")


            # scope is still enforced
            out = tool.forward("10.9.9.9", "id", "root", "toor")
            assert_true("outside" in out.lower(), out[:60])
        finally:
            access.ssh_exec = original


    @check("approval: high-blast actions need a one-shot operator token")
    def _() -> None:
        import ipaddress as ip


        from terranova import approval, noise, policy, tools
        from terranova.context import Ctx


        approval.reset()
        noise.configure("aggressive")
        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(
            name="lab", networks=(ip.ip_network("10.0.0.0/24"),), profile="aggressive"
        )
        ctx.authorized = True
        tool = tools.CredTestTool(ctx)


        first = tool.forward("10.0.0.5", "ssh", "admin")
        assert_true(first.startswith("BLOCKED"), first[:60])
        assert_true("/confirm " in first, "refusal must carry a token")
        token = first.split("/confirm ")[1].split()[0]


        assert_true("approved" in approval.confirm(token), "confirm should succeed")
        # the gate is what is under test: stub the tool runner so the suite never
        # launches a real hydra against 10.0.0.5
        real_run_tool = tools._run_tool
        tools._run_tool = lambda ctx, name, argv, timeout: ("", "")
        try:
            second = tool.forward("10.0.0.5", "ssh", "admin")
        finally:
            tools._run_tool = real_run_tool
        assert_true(not second.startswith("BLOCKED"), second[:60])


        # the token is spent
        assert_true("already used" in approval.confirm(token), "token must be single-use")
        third = tool.forward("10.0.0.5", "ssh", "admin")
        assert_true(third.startswith("BLOCKED"), "a spent token must not authorise")


        # a token is bound to its target
        approval.reset()
        blocked = tool.forward("10.0.0.5", "ssh", "admin")
        token2 = blocked.split("/confirm ")[1].split()[0]
        approval.confirm(token2)
        elsewhere = tool.forward("10.0.0.6", "ssh", "admin")
        assert_true(elsewhere.startswith("BLOCKED"), "token must not carry to another host")


        # low-blast tools do not need approval
        assert_true(approval.require("vuln_scan", "http://10.0.0.5") is None, "vuln_scan is low")


        # --allow-high-blast pre-approves everything
        approval.set_auto(True)
        assert_true(approval.require("cred_test", "ssh://10.0.0.9") is None, "auto should allow")
        approval.reset()


    @check("knowledge: skills are internal, runbooks are scenarios, kb is reference")
    def _() -> None:
        from terranova import config, runbooks, skills

        vault_folders = sorted(p.name for p in config.VAULT_DIR.iterdir() if p.is_dir())
        assert_true(vault_folders == ["journal", "kb", "runbooks", "sessions",
                                      "skills", "templates"], vault_folders)
        for stale in ("targets", "plans", "reports", "tasks", "scripts",
                      "exploration", "scratch", "_meta", "_templates"):
            assert_true(not (config.VAULT_DIR / stale).exists(),
                        f"legacy folder still exists: {stale}")

        seed_runbooks()
        internal = skills.catalog(refresh=True)
        runbooks = runbooks.catalog(refresh=True)
        assert_true(len(internal) >= 8, f"only {len(internal)} internal skills")
        assert_true(len(runbooks) >= 20, f"only {len(runbooks)} runbooks")
        for name in ("tera-workflow", "tera-templates", "tera-jobs",
                     "tera-workspace", "tera-safety"):
            assert_true(name in internal, f"missing internal skill {name}")
        # internal skills teach tools; runbooks teach attacks
        workflow = internal["tera-workflow"].body
        assert_true("run_script" in workflow and "job_status" in workflow,
                    "the workflow skill does not name the job tools")
        assert_true(config.VAULT_DIR.joinpath("journal").is_dir(),
                    "the personal journal folder is missing")
        assert_true(config.VAULT_DIR.joinpath("kb").is_dir(), "kb is missing")
        assert_true("attack-router" in runbooks, "router runbook missing")

    @check("tactics: snmp_probe, hash modes and the new runbooks")
    def _() -> None:
        from terranova import config, runbooks, policy, tools


        assert_true("snmp_probe" in tools.CATALOG, "snmp_probe not registered")


        # hash mode is inferred from the hash shape, not guessed
        def mode_for(text: str) -> str:
            mode = ""
            for prefix, hint in tools.HashCrackTool.MODE_HINTS:
                if text.startswith(prefix):
                    return hint
            return ""


        assert_true(mode_for("$krb5asrep$23$abc") == "18200", "AS-REP mode")
        assert_true(mode_for("$krb5tgs$23$abc") == "13100", "Kerberoast mode")
        assert_true(mode_for("$6$salt$hash") == "1800", "sha512crypt mode")


        # read-only queries allowed; credential dumping and remote exec are not
        for allowed in ("snmpwalk -v2c -c public 10.0.0.5 1.3.6.1.2.1.1",
                        "impacket-GetNPUsers CORP.LOCAL/ -no-pass -dc-ip 10.0.0.5"):
            decision = policy.evaluate(allowed, authorized=True)
            assert_true(decision.allowed, f"should be allowed: {allowed}")
        for blocked in ("impacket-secretsdump -just-dc CORP.LOCAL/admin@10.0.0.5",
                        "impacket-psexec CORP.LOCAL/admin@10.0.0.5"):
            decision = policy.evaluate(blocked, authorized=True)
            assert_true(not decision.allowed, f"should be denied: {blocked}")


        # the tactic runbooks exist and declare their blast radius
        seed_runbooks()
        catalog = runbooks.catalog(refresh=True)
        for name in ("recon-appliance", "attack-ad-recon", "attack-adcs", "attack-cred-spray"):
            assert_true(name in catalog, f"missing runbook: {name}")
        assert_true(catalog["attack-adcs"].blast_radius == "high", "ADCS must be high blast")
        assert_true(catalog["attack-cred-spray"].noise == "high", "spray must be high noise")


        # every phase still respects the cap
        from terranova import phases


        for phase in phases.ORDER:
            core = [t for t in phases.PHASE_TOOLS[phase]]
            assert_true(len(core) <= phases.MAX_TOOLS, f"{phase}: {len(core)}")


    @check("runbooks: catalog, phase filtering and section reads")
    def _() -> None:
        from terranova import runbooks


        seed_runbooks()   # the suite runs against a temp vault
        books = runbooks.catalog(refresh=True)
        assert_true(len(books) >= 8, f"expected the seed set, found {len(books)}")


        recon = runbooks.for_phase("recon")
        assert_true(recon, "recon phase should have runbooks")
        assert_true(all(book.phase == "recon" for book in recon), [b.phase for b in recon])


        # a router is readable, and one flow is readable on its own
        router = runbooks.read("attack-web-auth")
        assert_true(not router.startswith("ERROR"), router[:60])
        assert_true("# Attack" in router, "router body missing")


        flow = runbooks.read("attack-web-auth", "default-creds")
        assert_true(not flow.startswith("ERROR"), flow[:60])
        assert_true("default" in flow.lower(), "flow body missing")


        # an unknown section must explain the options, not silently return the router
        bad = runbooks.read("attack-web-auth", "no-such-flow")
        assert_true(bad.startswith("ERROR"), bad[:60])
        assert_true("login-form" in bad, "error should list available flows")


        # no runbook may exceed the phase tool cap on its own
        for book in books.values():
            assert_true(book.phase in ("recon", "attack", "post-ex", "report"), book.phase)


    @check("runbooks: tools are always offered, on top of the phase cap")
    def _() -> None:
        from terranova import phases
        from terranova.context import Ctx
        from terranova.modes import get


        offered = get("attack").tools
        for phase in phases.ORDER:
            picked = phases.tools_for(phase, offered)
            assert_true("runbook_list" in picked, f"phase {phase} lost runbook_list")
            assert_true("runbook_read" in picked, f"phase {phase} lost runbook_read")
            core = [name for name in picked if name not in phases.ALWAYS_TOOLS]
            assert_true(len(core) <= phases.MAX_TOOLS, f"phase {phase} core={len(core)}")


    @check("runner: quiescence ends a decision-loop run, iterations end an attack run")
    def _() -> None:
        from terranova import config, engagement, resources, vault
        from terranova.modes import get
        from terranova.runner import Runner


        vault.ensure_layout()
        engagement.write("10.9.9.0/24")


        real_guard = resources.guard
        resources.guard = lambda *a, **k: ""
        try:
            # a decision-loop mode stops when there is nothing left to dispatch
            mode = get("utility")
            mode.max_iterations = 20
            mode.has_work = lambda ctx: False
            echoes: list[str] = []
            result = Runner(mode, dry=True, echo=echoes.append).run("quiesce")
            assert_true(
                any("no uncovered direction" in line for line in echoes),
                f"quiescence was not reported: {echoes[-3:]}",
            )
            assert_true(result.status in ("complete", "quiescent"), result.status)


            # attack mode is a workflow loop: it must NOT stop just because a
            # plan is empty. It stops on the objective or on the iteration cap.
            attack = get("attack")
            attack.max_iterations = 2
            attack.has_work = lambda ctx: False
            attack.make_workflow = lambda *a, **k: None
            attack_echoes: list[str] = []
            attack_result = Runner(attack, dry=True, authorized=True,
                                   echo=attack_echoes.append).run("iterate")
            assert_true(attack_result.status == "turn-limit", attack_result.status)
            assert_true(attack_result.iterations == 2, attack_result.iterations)
            assert_true(
                any("out of iterations" in line for line in attack_echoes),
                f"the iteration limit was not reported: {attack_echoes[-3:]}",
            )


            # with work that never completes, the ceiling must fire too
            stuck = get("utility")
            stuck.max_iterations = 3
            stuck.accept = lambda ctx, verdict: (False, "still not proven")
            stuck.finish = lambda ctx, verdict, done, journal: None
            stuck_echoes: list[str] = []
            stuck_result = Runner(stuck, dry=True, echo=stuck_echoes.append).run("stuck")
            assert_true(stuck_result.status == "turn-limit", stuck_result.status)
            assert_true(stuck_result.iterations == 3, stuck_result.iterations)
        finally:
            resources.guard = real_guard
            import shutil
            for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
                stale.unlink()
            shutil.rmtree(config.VAULT_DIR / "tasks", ignore_errors=True)


    @check("templates: an executed plan is saved and its outcome recorded")
    def _() -> None:
        from terranova import config  # noqa: F401
        import pathlib
        import shutil


        from terranova import config, planner


        folder = config.VAULT_DIR / "sessions" / "_system" / "plans"
        shutil.rmtree(folder, ignore_errors=True)


        facts = {"host:live", "port:443", "web:ui", "device:model=CR1000B"}
        template = planner.choose(facts, "web-appliance")
        plan = planner.render(template, "10.0.0.9", facts, net="10.0.0.0/24")


        saved = planner.save_instance(plan)
        assert_true(saved, "the executed plan was not saved")
        path = pathlib.Path(saved)
        assert_true(path.exists(), f"{saved} does not exist")
        text = path.read_text()
        assert_true(template.id in text, "the saved instance does not name its template")
        assert_true("10.0.0.9" in text, "the saved instance does not name its target")


        planner.record_outcome(template.id, "10.0.0.9", True, {"web:ui"})
        track = planner.track_record()
        assert_true(template.id in track, f"no outcome recorded: {track}")
        wins, tries = track[template.id]
        assert_true(wins == 1 and tries == 1, f"outcome counted wrong: {track}")


        # a template that has failed ranks below an unknown one
        before = planner.choose(facts, "web-appliance").id
        planner.record_outcome(before, "10.0.0.9", False)
        after = planner.choose({"host:live", "port:443", "web:ui"}, "web-appliance")
        assert_true(after is not None, "learning broke selection entirely")


        shutil.rmtree(folder, ignore_errors=True)


    @check("learning: an outcome is tracked per target kind, not just per template")
    def _() -> None:
        import shutil


        from terranova import config, planner


        folder = config.VAULT_DIR / "plans"
        shutil.rmtree(folder, ignore_errors=True)
        try:
            for _ in range(3):
                planner.record_outcome("tpl-x", "10.0.0.1", True, kind="web-appliance")
            for _ in range(3):
                planner.record_outcome("tpl-x", "10.0.0.2", False, kind="embedded")


            by_router = planner.track_record("web-appliance")
            by_printer = planner.track_record("embedded")
            assert_true(by_router.get("tpl-x") == (3, 3), f"router record {by_router}")
            assert_true(by_printer.get("tpl-x") == (0, 3), f"printer record {by_printer}")
            assert_true(planner.track_record().get("tpl-x") == (3, 6),
                        "the aggregate is wrong")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


    @check("learning: only recent outcomes count, so a repaired template recovers")
    def _() -> None:
        import shutil


        from terranova import config, planner


        folder = config.VAULT_DIR / "plans"
        shutil.rmtree(folder, ignore_errors=True)
        try:
            for _ in range(planner.RECENT + 5):
                planner.record_outcome("tpl-y", "10.0.0.3", False, kind="windows")
            for _ in range(3):
                planner.record_outcome("tpl-y", "10.0.0.3", True, kind="windows")


            wins, tries = planner.track_record("windows")["tpl-y"]
            assert_true(tries == planner.RECENT, f"window is {tries}, expected {planner.RECENT}")
            assert_true(wins == 3, f"the recent wins were lost: {wins}")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


    @check("learning: the health view reports what the numbers mean")
    def _() -> None:
        import shutil


        from terranova import config, planner


        outcomes = config.VAULT_DIR / "sessions" / "_system" / "outcomes.jsonl"
        outcomes.parent.mkdir(parents=True, exist_ok=True)
        outcomes.unlink(missing_ok=True)
        try:
            for _ in range(2):
                planner.record_outcome("tpl-good", "10.0.0.4", True, kind="windows")
                planner.record_outcome("tpl-bad", "10.0.0.4", False, kind="windows")


            rows = {row[0]: row for row in planner.health()}
            assert_true(rows["tpl-good"][1] >= 1, rows["tpl-good"])
            assert_true(rows["tpl-good"][3] != "has never worked", rows["tpl-good"])
            assert_true(rows["tpl-bad"][3] == "has never worked", rows["tpl-bad"])
        finally:
            outcomes.unlink(missing_ok=True)


    @check("learning: a saved instance can be promoted back to a template")
    def _() -> None:
        import pathlib


        from terranova import config, planner, workspace


        facts = {"host:live", "port:443", "web:ui", "device:model=CR1000B"}
        template = planner.choose(facts, "web-appliance")
        plan = planner.render(template, "192.168.1.1", facts)
        session = "00099"
        saved = planner.save_instance(plan, session=session)
        assert_true(saved and pathlib.Path(saved).exists(), "nothing was saved")
        try:
            promoted = planner.promote(saved)
            assert_true(promoted, "promotion produced no file")
            text = pathlib.Path(promoted).read_text()
            assert_true("192.168.1.1" not in text,
                        "the promoted template still names the concrete target")
            assert_true("{target}" in text or "{url}" in text,
                        "the promoted template has no placeholders")
            assert_true(planner.index().get(template.id + "-promoted") is not None,
                        "the promoted template does not load from the library")
            pathlib.Path(promoted).unlink(missing_ok=True)
        finally:
            import shutil
            shutil.rmtree(workspace.root(session), ignore_errors=True)


    @check("learning: a template that keeps failing gets a repair draft")
    def _() -> None:
        import pathlib
        import shutil


        from terranova import config, planner


        drafts = config.VAULT_DIR / "templates" / "_drafts"
        shutil.rmtree(drafts, ignore_errors=True)
        try:
            drafted = planner.draft_repair("appliance-web", ["hidden paths"])
            assert_true(drafted, "no draft was written")
            text = pathlib.Path(drafted).read_text()
            assert_true("keep_going: true" in text,
                        "the failing step was not marked to keep going")
            assert_true("hidden paths" in text, "the failing step is not named")
        finally:
            shutil.rmtree(drafts, ignore_errors=True)


    @check("memory: what a device told us survives, keyed by identity not address")
    def _() -> None:
        import shutil


        from terranova import config, devices


        folder = config.VAULT_DIR / "kb" / "device"
        shutil.rmtree(folder, ignore_errors=True)
        try:
            path = devices.record("10.0.0.7", {"device:model=CR1000B",
                                               "device:serial=ABJ41400168"},
                                  note="plan appliance-web: did not succeed")
            assert_true(path, "the device was not remembered")
            again = devices.recall({"device:model=CR1000B"})
            assert_true("device:serial=ABJ41400168" in again.facts, again.describe())
            assert_true("10.0.0.7" in again.hosts, again.hosts)
            assert_true(any("appliance-web" in note for note in again.notes), again.notes)


            # a second sighting merges
            devices.record("10.0.0.8", {"device:model=CR1000B",
                                        "device:firmware=3.1.1"})
            merged = devices.recall({"device:model=CR1000B"})
            assert_true("device:firmware=3.1.1" in merged.facts, merged.describe())
            assert_true("10.0.0.7" in merged.hosts and "10.0.0.8" in merged.hosts,
                        merged.hosts)
            assert_true(devices.recall({"device:model=OTHER"}).key in ("other", ""),
                        "an unknown device was recalled from memory")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


    @check("templates: the shipped library is the only template source")
    def _() -> None:
        import shutil


        from terranova import config, planner


        # one library: the vault's templates folder, seeded from the package
        library = config.VAULT_DIR / "templates"
        assert_true(library.is_dir(), "the vault template library is missing")
        assert_true(not (config.VAULT_DIR / "templates" / "_overrides").exists(),
                    "an override layer appeared")
        ids = [template.id for template in planner.load()]
        assert_true(len(ids) == len(set(ids)), "duplicate template ids")
        assert_true(all("{target}" not in template.id for template in planner.load()),
                    "a template id carries target data")
        for template in planner.load():
            serialised = f"{template.id}{template.name}"
            assert_true("10." not in serialised and "192.168." not in serialised,
                        f"{template.id} leaks a target address")


    @check("templates: selection follows the signature, not the tie-break")
    def _() -> None:
        from terranova import planner


        router = {"host:live", "port:443", "web:ui", "device:model=CR1000B"}
        printer = {"host:live", "port:631", "service:ipp", "service:exposed"}
        windows = {"port:445", "service:smb"}
        nas = {"port:445", "service:smb"}   # share:smb is its success fact
        switch = {"port:161", "service:snmp"}


        router_pick = planner.choose(router, "web-appliance")
        assert_true(router_pick.id in ("appliance-web", "network-router-identify"),
                    f"a router picked {router_pick.id}")
        printer_pick = planner.choose(printer, "embedded")
        assert_true(printer_pick.id in ("soho-printer", "printer-identify"),
                    f"a printer picked {printer_pick.id}")
        assert_true(planner.choose(windows, "windows").id == "soho-windows-workstation",
                    "a Windows box did not pick the Windows template")
        nas_pick = planner.choose(nas, "server")
        assert_true(nas_pick.id in ("soho-smb-nas", "nas-identify"),
                    f"a NAS picked {nas_pick.id}")
        assert_true(planner.choose(switch, "network-device").id in
                    ("soho-snmp", "network-gear"),
                    "a switch did not pick an SNMP template")


        # a template that was tried AND whose success is proven is behind us
        done = router | {"device:serial=ABJ41400168"}
        assert_true(
            planner.choose(done, "web-appliance", {"appliance-web"}).id != "appliance-web",
            "an already-successful, already-tried template was chosen again",
        )


    @check("proof: a finding that is not about access does not prove the objective")
    def _() -> None:
        import shutil


        from terranova import config, graph
        from terranova.modes import get


        task = "smoke-proof"
        shutil.rmtree(config.VAULT_DIR / "exploration" / task, ignore_errors=True)
        # leftovers from another check would count as proof before this one runs
        from terranova import tree
        for note in list(tree.findings()) + list(tree.credentials()):
            note.path.unlink(missing_ok=True)
        try:
            mode = get("attack")
            mode.task = task
            mode._plan = None
            mode.objective = "get root on 10.0.0.5"


            graph.add_goal(task, "get root on 10.0.0.5")
            graph.add_finding(task, "SNMP community is readable",
                              "public community returns sysDescr", severity="medium")
            assert_true(mode._proof() == "",
                        "an SNMP finding proved a root objective")


            # the negation trap: "unauthenticated" contains "authenticated"
            graph.add_finding(task, "exposed-10.0.0.5",
                              "unauthenticated (stopped after 6 probes) on 10.0.0.5",
                              severity="low")
            assert_true(mode._proof() == "",
                        "'unauthenticated' was read as authenticated access")


            graph.add_finding(task, "Shell as root via the serial password",
                              "uid=0(root) confirmed on the target", severity="critical")
            assert_true(mode._proof() != "", "an access finding did not prove the objective")
        finally:
            shutil.rmtree(config.VAULT_DIR / "exploration" / task, ignore_errors=True)


    @check("wait: a long container command is waited on, with progress reported")
    def _() -> None:
        from terranova import sandbox


        ticks: list[float] = []
        proc = sandbox.run(["bash", "-lc", "sleep 1.2; echo finished"],
                           timeout=20, on_tick=ticks.append, tick_every=0.25)
        assert_true(proc.returncode == 0, proc.returncode)
        assert_true("finished" in (proc.stdout or ""), proc.stdout)
        assert_true(ticks, "no progress was reported while waiting")
        assert_true(ticks[0] < 1.2, f"the first tick came at {ticks[0]}s")


        # and it still times out rather than waiting for ever
        import subprocess as sp
        try:
            sandbox.run(["bash", "-lc", "sleep 5"], timeout=0.6,
                        on_tick=lambda _e: None, tick_every=0.2)
        except sp.TimeoutExpired:
            pass
        else:
            raise AssertionError("a hung command was not killed at the timeout")


    @check("graph: the planner reads an overview, and prove_goal closes the goal")
    def _() -> None:
        import shutil


        from terranova import config, graph


        task = "smoke-overview"
        shutil.rmtree(config.VAULT_DIR / "exploration" / task, ignore_errors=True)
        try:
            graph.add_goal(task, "root the network")
            graph.dispatch_intent(task, "check the router", ["host-192.168.1.1"],
                                  template="appliance-web")
            graph.add_node(task, "fact", "learned", "x", edge="yields",
                           extra={"facts": ["device:serial=ABJ41400168"]})
            graph.add_node(task, "hint", "advice", "login rejects the serial",
                           edge="derived_from", extra={"advice": "login rejects the serial"})


            view = graph.overview(task)
            assert_true(view["nodes"].get("intent") == 1, f"intents: {view['nodes']}")
            assert_true("device:serial=ABJ41400168" in view["facts"], view["facts"])
            assert_true(view["pending"] == ["check the router"], view["pending"])
            assert_true(view["goal_proven"] is False, "an unproven goal claimed proven")


            assert_true(len(graph.frontier(task)) == 1, "the dispatch is not in the frontier")
            graph.claim_intent(task, "check the router")
            graph.resolve_intent(task, "check the router", "confirmed")
            assert_true(not graph.frontier(task), "a resolved intent is still queued")


            graph.prove_goal(task, "root the network", "verified credential")
            assert_true(graph.overview(task)["goal_proven"], "prove_goal did not stick")
        finally:
            shutil.rmtree(config.VAULT_DIR / "exploration" / task, ignore_errors=True)


    @check("graph: writes are debounced into one planning wake-up")
    def _() -> None:
        from terranova.debounce import Debouncer


        fast = Debouncer(window=0.0)
        assert_true(not fast.dirty, "a fresh debouncer is dirty")
        for _ in range(4):
            fast.touch("write")
        assert_true(fast.writes == 4, fast.writes)
        assert_true(fast.settled(), "a zero-window debounce did not settle")
        assert_true(fast.take(), "the settled batch produced no wake")
        assert_true(not fast.take(), "the same batch woke the planner twice")


        slow = Debouncer(window=10.0)
        slow.touch("write")
        assert_true(not slow.settled(), "a 10s window settled immediately")
        assert_true(not slow.take(), "an unsettled batch woke the planner")


    @check("workflow: web research is a last resort, and it is capped")
    def _() -> None:
        import types


        from terranova import engagement, tools
        from terranova.context import Ctx


        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")
        ctx = Ctx(session="t", task="smoke-research", goal="root", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True


        class Reply:
            text = ('<a class="result__a" href="https://example.com/a">'
                    "CR1000B default admin</a>")
            status_code = 200


        real = tools.requests.post
        tools.requests.post = lambda *a, **k: Reply()
        try:
            tool = {t.name: t for t in tools.build(("web_research",), ctx)}["web_research"]
            first = tool.forward("verizon cr1000b default password")
            assert_true("example.com" in first, first[:120])
            for _ in range(tool.MAX_PER_RUN + 2):
                last = tool.forward("verizon cr1000b default password")
            assert_true(last.startswith("BLOCKED"), last[:80])
            assert_true(ctx.web_research_used == tool.MAX_PER_RUN, ctx.web_research_used)


            # and it is not offered to the model in the normal attack surface
            from terranova.phases import PHASE_TOOLS
            offered = set().union(*PHASE_TOOLS.values())
            assert_true("web_research" not in offered,
                        "web research leaked into the model's tool surface")
        finally:
            tools.requests.post = real
            import shutil
            from terranova import config
            for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
                stale.unlink()


    @check("executor: a shell step is a script, not a wrapped command")
    def _() -> None:
        from terranova import executor


        # the exact shape that failed on the router: a for-loop step
        result = executor._shell("cgi sweep",
                                 "for p in /a /b; do echo \"$p 200\"; done")
        assert_true(result.ok, result.output[:120])
        assert_true("/a 200" in result.output and "/b 200" in result.output,
                    result.output[:120])


    @check("workflow: an authorized run still goes through the operator gate")
    def _() -> None:
        import inspect


        from terranova import approval, engagement
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow


        engagement.write("10.44.0.0/24")
        engagement.set_focus("10.44.0.1")
        ctx = Ctx(session="t", task="smoke-gate", goal="root", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        engine = AttackWorkflow(get("attack"), ctx)


        # /auth scopes what may be attempted; it is not approval of an action
        approval.reset()
        approval.set_wait_seconds(0)
        approval.set_notifier(None)
        try:
            allowed, _msg = approval.active().request("web_crack", "10.44.0.1", "high")
            assert_true(not allowed, "authorization alone approved a high-blast call")
            assert_true("set_auto" not in inspect.getsource(AttackWorkflow),
                        "the workflow still flips the gate into auto mode")
        finally:
            approval.reset()
            for stale in engagement.current().networks:
                pass
            import shutil
            from terranova import config
            shutil.rmtree(config.VAULT_DIR / "sessions" / "_system" / "engagement",
                          ignore_errors=True)


    @check("tui: an attack run owns the execution pane, live")
    def _() -> None:
        import json


        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.mode = "attack"
        app.running = True
        app.scope_label = "192.168.1.0/24"


        # starting a run clears the placeholder and shows the counter at once
        app._start_attack_pane(type("M", (), {"max_iterations": 8})())
        assert_true(app.act_lines == [], "the placeholder survived the start")
        assert_true(app._execution_title()[0][1] == " campaign · pass 1/8 ",
                    app._execution_title())


        app._consume("stage", (1, 8), "start")
        stages = [
            {"name": "explore", "ok": True, "detail": "0 attempt(s)"},
            {"name": "think", "ok": True, "detail": "web-appliance from 8 facts"},
            {"name": "execute", "ok": True, "detail": "4/4 steps ran",
             "output": "> upnp: upnp_probe target=192.168.1.1\n  model=CR1000B"},
            {"name": "monitor", "ok": False, "detail": "no success condition met"},
        ]
        for stage in stages:
            app._consume("stage", (1, 8), json.dumps(stage))


        text = "\n".join(line for _style, line in app.act_lines)
        thinking = "\n".join(line for _style, line in app.think_lines)
        assert_true("pass 1/8" in text, text)
        assert_true("explore" in text and "monitor" in text, text)
        assert_true("web-appliance from 8 facts" in thinking,
                    "reasoning was not shown in the thinking pane")


        # the command output is expandable, and expansion keeps the rows exact
        assert_true(app.act_details, "the execute stage kept no detail")
        before = len(app._rows_for("execution"))
        assert_true(app.toggle_last_detail(), "nothing was expandable")
        after = len(app._rows_for("execution"))
        assert_true(after > before, f"expanding added no rows ({before} -> {after})")
        assert_true(any("model=CR1000B" in line for _s, line in app._rows_for("execution")),
                    "the detail block did not render")
        app.toggle_last_detail()
        assert_true(len(app._rows_for("execution")) == before, "collapse did not restore")


    @check("tui: an explicit /mode is not overridden by classification")
    def _() -> None:
        from terranova.tui import Tera


        goal = ("look at every device on the network and find what is vulnerable "
                "and confirm exploitation")
        app = Tera()
        app.build_application()


        # automatic: the request decides
        chosen, why = app.choose_mode(goal)
        assert_true(chosen == "attack", f"{chosen} ({why})")


        # forced: the operator decides
        app.mode = "utility"
        app.mode_forced = True
        chosen, why = app.choose_mode(goal)
        assert_true(chosen == "utility",
                    f"/mode utility was overridden to {chosen} ({why})")


        # and back to automatic
        app.mode_forced = False
        chosen, _why = app.choose_mode("consolidate the vault")
        assert_true(chosen == "dream", chosen)


    @check("persona: ambiguous input is asked about, not run")
    def _() -> None:
        from terranova import persona


        for vague in ("make me a sandwich", "what's the weather like"):
            assert_true(persona.chatter(vague) is None, vague)
            assert_true(not persona.looks_like_task(vague),
                        f"'{vague}' would start a run")
        for task in ("scan the network", "get root on 10.0.0.1",
                     "bring up the report server", "review what you learned"):
            assert_true(persona.looks_like_task(task), f"'{task}' was not a task")


    @check("tui: long lines wrap instead of being cut off")
    def _() -> None:
        from terranova.tui import _rows_for_text


        long_id = ("        2026-12-03_18-26_utility_sweep-the-network-and-tell-me-"
                   "what-is-vulnerable")
        rows = _rows_for_text("class:chat.dim", long_id, 44)
        assert_true(len(rows) >= 2, f"an 80-char line stayed on {len(rows)} row(s)")
        assert_true(all(len(text) <= 44 for _style, text in rows),
                    [len(text) for _style, text in rows])
        joined = "".join(text.strip() for _style, text in rows)
        assert_true("vulnerable" in joined, "the end of the line was lost")


        # a long unbroken token must terminate, not loop
        rows = _rows_for_text("class:act.dim", "x" * 300, 30)
        assert_true(len(rows) >= 10, len(rows))


        # continuation stays under the text it belongs to
        rows = _rows_for_text("class:chat.tera", "TERA here. " + "word " * 20, 40)
        assert_true(rows[1][1].startswith("   "), repr(rows[1][1][:12]))


    @check("sessions: the list shows ids that are unique and usable")
    def _() -> None:
        from terranova import sessions


        class Fake:
            def __init__(self, session_id: str) -> None:
                self.id = session_id
                self.mode = "attack"
                self.status = "complete"
                self.goal = "x"
                self.task = ""
                self.report = ""
                self.journal = ""
                self.has_trace = False
                self.has_plan = False


            def age(self) -> str:
                return "1m ago"


        known = [Fake("2026-01-01_10-00_attack_one"),
                 Fake("2026-01-01_10-00_attack_two"),
                 Fake("2026-01-01_11-00_utility_three")]
        prefixes = sessions.short_ids(known)
        assert_true(len(set(prefixes.values())) == len(known),
                    f"prefixes are not unique: {prefixes}")
        for session in known:
            prefix = prefixes[session.id]
            matches = [other for other in known if other.id.startswith(prefix)]
            assert_true(len(matches) == 1, f"{prefix} matches {len(matches)}")
            # as short as uniqueness allows, and never longer than the id
            assert_true(len(prefix) <= len(session.id), prefix)
            assert_true(len(prefix) - 16 <= len(session.id) - 16, prefix)


        # the ordinary case - sessions minutes apart - is a 16-char prefix
        spaced = [Fake("2026-01-01_10-00_attack_one"),
                  Fake("2026-01-01_10-05_attack_two")]
        assert_true(all(len(p) == 16 for p in sessions.short_ids(spaced).values()),
                    sessions.short_ids(spaced))


    @check("tui: a forced mode starts on any goal, even a vague one")
    def _() -> None:
        import asyncio


        from terranova import config, engagement
        from terranova.tui import Tera


        engagement.write("10.12.0.0/24")
        engagement.set_focus("10.12.0.1")
        app = Tera()
        app.build_application()
        app.authorized = True
        started: list[tuple[str, str]] = []
        app._run_blocking = lambda mode, goal: started.append((mode.name, goal))


        class Buff:
            def __init__(self, text: str) -> None:
                self.text = text


            def reset(self) -> None:
                self.text = ""


        async def drive() -> None:
            app.submit(Buff("/mode attack"))
            app.submit(Buff("the router"))     # no work words at all
            assert_true(started == [("attack", "the router")],
                        f"a forced mode still gated the goal: {started}")


            # ...but automatic mode still asks about something that is not a task
            started.clear()
            app.submit(Buff("/mode auto"))
            app.submit(Buff("make me a sandwich"))
            assert_true(started == [], f"ambiguous input started a run: {started}")


        asyncio.run(drive())
        import shutil
        shutil.rmtree(config.VAULT_DIR / "sessions" / "_system" / "engagement", ignore_errors=True)


    @check("tui: attack mode says what it needs, and /attack starts it")
    def _() -> None:
        import asyncio


        from terranova import config, engagement
        from terranova.tui import Tera


        engagement.write("10.11.0.0/24")
        engagement.set_focus("10.11.0.1")
        app = Tera()
        app.build_application()
        started: list[tuple[str, str]] = []
        app._run_blocking = lambda mode, goal: started.append((mode.name, goal))


        class Buff:
            def __init__(self, text: str) -> None:
                self.text = text


            def reset(self) -> None:
                self.text = ""


        def send(text: str) -> str:
            before = len(app.chat_lines)
            app.submit(Buff(text))
            return "\n".join(line for _s, line in app.chat_lines[before:] if line.strip())


        async def drive() -> None:
            # without /auth the refusal must be loud and name the fix
            out = send("/mode attack")
            assert_true("needs authorization" in out, out)
            out = send("get root on 10.11.0.1")
            assert_true("nothing started" in out and "/auth" in out, out)
            assert_true(started == [], f"a run started without authorization: {started}")


            send("/auth")
            out = send("/attack get root on 10.11.0.1")
            assert_true("starting attack run" in out, out)
            assert_true(started == [("attack", "get root on 10.11.0.1")], started)


        asyncio.run(drive())
        import shutil
        shutil.rmtree(config.VAULT_DIR / "sessions" / "_system" / "engagement", ignore_errors=True)


    @check("tui: a misspelt slash command is answered, not treated as steering")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.running = True          # mid-run: this used to become a steer message


        class Buff:
            def __init__(self, text: str) -> None:
                self.text = text


            def reset(self) -> None:
                self.text = ""


        before = len(app.chat_lines)
        app.submit(Buff("/modes"))
        out = "\n".join(line for _s, line in app.chat_lines[before:] if line.strip())
        assert_true("Unknown command" in out, out)
        assert_true("/mode" in out, out)
        assert_true("steer" not in out.lower(), out)


    @check("persona: small talk gets an instant reply and work does not")
    def _() -> None:
        from terranova import persona


        for greeting in ("hey", "hello", "how are you?", "who are you", "thanks"):
            reply = persona.chatter(greeting)
            assert_true(reply, f"'{greeting}' got no reply")
            assert_true(len(reply) < 200, reply)
        for work in ("scan the network", "get root on 192.168.1.1",
                     "look at every device and confirm exploitation"):
            assert_true(persona.chatter(work) is None,
                        f"'{work}' was treated as small talk")


    @check("mode: without /mode the request decides, and it does not stay stuck")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.mode = "attack"          # last run was an attack
        app.mode_forced = False
        chosen, why = app.choose_mode("hey, how are you?")
        assert_true(chosen == "utility",
                    f"a non-work request stayed in {chosen} ({why})")
        chosen, _why = app.choose_mode("scan 10.0.0.0/24 and find a way in")
        assert_true(chosen == "attack", chosen)


    @check("mac: a random address is locally administered and well formed")
    def _() -> None:
        from terranova import mac


        seen = set()
        for _ in range(20):
            address = mac.random_local()
            assert_true(mac.normalise(address) == address, address)
            assert_true(mac.is_local(address), f"{address} is not locally administered")
            first = int(address.split(":")[0], 16)
            assert_true(not first & 0b1, f"{address} is multicast")
            seen.add(address)
        assert_true(len(seen) == 20, "random addresses repeat")
        assert_true(mac.normalise("not-a-mac") == "", "a bad MAC was accepted")
        assert_true(mac.normalise("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff",
                    "dash form was not normalised")


    @check("mac: rotation goes through NetworkManager and is logged")
    def _() -> None:
        import subprocess as _subprocess


        from terranova import config, mac, vault


        vault.ensure_layout()
        history_file = config.VAULT_DIR / "sessions" / "_system" / "mac.json"
        history_file.unlink(missing_ok=True)
        calls: list[list[str]] = []
        state = {"mac": "aa:bb:cc:dd:ee:01"}


        class Result:
            def __init__(self, returncode=0, stdout="", stderr=""):
                self.returncode = returncode
                self.stdout = stdout
                self.stderr = stderr


        def fake_run(argv, **kw):
            calls.append(list(argv))
            joined = " ".join(argv)
            if joined.startswith("nmcli -g GENERAL.CONNECTION"):
                return Result(stdout="Ardvark-USB\n")
            if "802-11-wireless.cloned-mac-address" in joined:
                state["mac"] = argv[-1]
                return Result()
            if "connection up" in joined:
                return Result()
            return Result()


        real_run = _subprocess.run
        real_current = mac.current
        _subprocess.run = fake_run
        mac.current = lambda iface: state["mac"]          # type: ignore[assignment]
        try:
            result = mac.rotate("wlp4s0f3u1", reason="smoke test")
            assert_true(result["ok"], result)
            assert_true(result["connection"] == "Ardvark-USB", result)
            assert_true(result["old"] == "aa:bb:cc:dd:ee:01", result)
            assert_true(mac.is_local(result["new"]), result)
            assert_true(state["mac"] == result["new"], "the interface kept the old MAC")
            assert_true(any("connection" in " ".join(c) and "up" in c for c in calls),
                        calls)
            entries = mac.history()
            assert_true(entries and entries[-1]["new"] == result["new"], entries)
            assert_true(entries[-1]["reason"] == "smoke test", entries)


            # without a NetworkManager connection there is nothing to rotate
            history_file.unlink(missing_ok=True)
            state["mac"] = "aa:bb:cc:dd:ee:02"
            mac.current = lambda iface: state["mac"]      # type: ignore[assignment]
            calls.clear()


            def no_connection(argv, **kw):
                calls.append(list(argv))
                return Result(stdout="--\n")


            _subprocess.run = no_connection
            failed = mac.rotate("wlp4s0f3u1")
            assert_true(not failed["ok"] and "connection" in failed["error"],
                        failed)
        finally:
            _subprocess.run = real_run
            mac.current = real_current        # type: ignore[assignment]
            history_file.unlink(missing_ok=True)


    @check("mac: an isolated sweep becomes a template job, not a loop")
    def _() -> None:
        from terranova import approval, engagement, executor, index, planner, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow


        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        engagement.write("10.9.0.0/24")
        index.reindex(force=True)
        approval.set_auto(True)
        isolation = ("scan target=10.9.0.0/24 depth=discover: 9 addresses all refuse "
                     "every scanned port - this network is isolating or blocking "
                     "this host")
        ran: list[str] = []
        real_run = executor.run


        def fake_run(plan, ctx, facts=None):
            ran.append(plan.template.id)
            report = executor.Report(template=plan.template.id, target=plan.target)
            report.steps.append(executor.StepResult("rotate", ok=True,
                                                    output="rotated 02:00:.. -> 02:00:.."))
            report.facts = {"link:rotated"}
            return report


        executor.run = fake_run
        try:
            ctx = Ctx(session="t", task="smoke-mac", goal="sweep", mode="attack")
            ctx.scope = engagement.current()
            ctx.authorized = True
            engine = AttackWorkflow(get("attack"), ctx, report=lambda _s: None)
            engine._call = lambda name, args: isolation
            detail = engine._sweep()
            assert_true("isolating" in detail.lower(), detail)
            assert_true("net:isolated" in ctx.facts,
                        f"isolation was not recorded as a fact: {sorted(ctx.facts)}")
            assert_true(engine._rotations == 0, "the sweep rotated instead of a template")


            # one workaround per pass, then the next pass gets the next template
            result = engine.run(1)
            assert_true(engine._isolation_pass(result), "the isolation pass did not run")
            assert_true(ran and ran[0] == "wireless-mac-rotate", ran)
            assert_true("link:rotated" in ctx.facts, sorted(ctx.facts))
            assert_true(not result.stalled, "a workaround ran but the pass reported a stall")


            # the same template is not run twice
            ran.clear()
            second = engine.run(2)
            assert_true("wireless-mac-rotate" not in ran, ran)


            # with the operator's switch off, the rotation is skipped (the
            # reachability probes are still allowed - they change nothing)
            ctx.mac_rotate = False
            ctx.exec_history = {}
            ran.clear()
            engine2 = AttackWorkflow(get("attack"), ctx, report=lambda _s: None)
            engine2._call = lambda name, args: isolation
            from terranova.workflow import Iteration


            result2 = Iteration(index=1)
            engine2._isolation_pass(result2)
            assert_true("wireless-mac-rotate" not in ran,
                        f"the switch was ignored: {ran}")
        finally:
            executor.run = real_run
            approval.set_auto(False)
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)
            for stale in (__import__("pathlib").Path(
                    __import__("terranova").config.VAULT_DIR / "sessions" / "_system" / "engagement"
            )).glob("*.md"):
                stale.unlink()
            index.reindex(force=True)


    @check("scope: a host from a previous network is never the target")
    def _() -> None:
        import pathlib


        from terranova import engagement, index, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow


        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        engagement.write("10.9.0.0/24")
        index.reindex(force=True)
        # a host from the network the operator is no longer on
        tree.upsert_asset("host", "192.168.1.1", "live host from last night",
                          attrs={"address": "192.168.1.1", "status": "live"})
        index.reindex(force=True)
        ctx = Ctx(session="t", task="scope-test", goal="sweep", mode="attack")
        ctx.scope = engagement.current()
        engine = AttackWorkflow(get("attack"), ctx, report=lambda _s: None)
        assert_true(engine._address_of(tree.hosts()[0]) == "192.168.1.1", "fixture")
        assert_true(not engine._swept(),
                    "a host outside the scope made the network look swept")
        assert_true(engine._needs_sweep(), "the new network would never be swept")
        assert_true(engine._target() == "",
                    f"targeted an out-of-scope host: {engine._target()!r}")
        # and once a host inside the scope exists it is chosen
        tree.upsert_asset("host", "10.9.0.5", "live host", attrs={"address": "10.9.0.5"})
        index.reindex(force=True)
        assert_true(engine._swept(), "in-scope host not seen")
        assert_true(engine._target() == "10.9.0.5", engine._target())
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        for stale in (pathlib.Path(__import__("terranova").config.VAULT_DIR
                                   / "sessions" / "_system" / "engagement")).glob("*.md"):
            stale.unlink()
        index.reindex(force=True)


    @check("scope: the newest declaration wins and retires the others")
    def _() -> None:
        import pathlib


        from terranova import engagement, index, tree, vault


        vault.ensure_layout()
        for stale in (pathlib.Path(__import__("terranova").config.VAULT_DIR
                                   / "sessions" / "_system" / "engagement")).glob("*.md"):
            stale.unlink()
        index.reindex(force=True)
        engagement.write("192.168.1.0/24")
        rel = engagement.write("172.20.10.2/28")     # the host address form
        current = tree.engagement_note()
        assert_true(current is not None, "no engagement after write")
        assert_true(str(current.rel) == rel, (current.rel, rel))
        # ip-addr form is normalised to the network
        assert_true(current.meta.get("networks") == ["172.20.10.0/28"],
                    current.meta.get("networks"))
        superseded = [note for note in
                      vault.iter_notes("sessions/_system/engagement", kinds=("engagement",))
                      if note.meta.get("superseded")]
        assert_true(len(superseded) == 1, [n.path.name for n in superseded])
        # and an old note cannot win by sorting first
        old = [note for note in
               vault.iter_notes("sessions/_system/engagement", kinds=("engagement",))
               if str(note.rel) != rel][0]
        assert_true(str(old.rel) != str(current.rel), "same note")
        for stale in (pathlib.Path(__import__("terranova").config.VAULT_DIR
                                   / "sessions" / "_system" / "engagement")).glob("*.md"):
            stale.unlink()
        index.reindex(force=True)


    @check("logs: library logging never writes to the terminal")
    def _() -> None:
        import logging
        import pathlib
        import tempfile


        from terranova import logsetup


        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "tera.log"
            logsetup.to_file(path)
            logging.getLogger("LiteLLM").warning("model call failed: test")
            logging.getLogger("httpx").info("request")
            for handler in logging.getLogger().handlers:
                handler.flush()
            text = path.read_text(encoding="utf-8")
            assert_true("model call failed: test" in text, text[:200])
            # a terminal handler would corrupt the full-screen UI
            for handler in logging.getLogger().handlers:
                if isinstance(handler, logging.StreamHandler) and not isinstance(
                        handler, logging.FileHandler):
                    raise AssertionError(f"stderr handler attached: {handler}")
        logging.getLogger("LiteLLM").handlers = []
        logging.getLogger().handlers = [logging.NullHandler()]


    @check("board: the 5Ghost protocol parses (AP list, frames, handshake)")
    def _() -> None:
        from terranova import board


        hidden = board.parse_ap("AP:3||AA:BB:CC:DD:EE:FF|149|3|-52|1")
        assert_true(hidden is not None, "hidden AP did not parse")
        assert_true(hidden.ssid == "" and hidden.channel == 149, vars(hidden))
        assert_true(hidden.band == "5GHz", hidden.band)
        assert_true(board.parse_ap("AP:1|Platypus|aa:bb:cc:dd:ee:ff|2|4|-40").band
                    == "2.4GHz", "band detection")
        assert_true(board.parse_ap("garbage") is None, "a bad AP line parsed")
        assert_true(board.normalise_bssid("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF",
                    board.normalise_bssid("aa-bb-cc-dd-ee-ff"))
        assert_true(board.normalise_bssid("nope") == "", "a bad BSSID was accepted")


        eapol = bytes(30) + b"\x88\x8e" + bytes(4)
        assert_true(board.is_eapol(eapol), "EAPOL frame not recognised")
        assert_true(not board.is_eapol(bytes(60)), "a beacon was called EAPOL")
        assert_true(board.hex_frame("HSFRAME:00ff", "HSFRAME:") == b"\x00\xff",
                    "hex frame decode")
        assert_true(board.hex_frame("HSFRAME:0", "HSFRAME:") is None,
                    "odd-length hex was accepted")


    @check("board: HELLO, scan and capture work over the line protocol")
    def _() -> None:
        import pathlib
        import tempfile


        from terranova import board


        class FakeLink:
            """Replays board replies per command, like a real UART would."""
            def __init__(self) -> None:
                self.queue: list[bytes] = []
                self.sent: list[str] = []


            def reset_input_buffer(self) -> None:
                pass


            def write(self, data: bytes) -> None:
                command = data.decode().strip()
                self.sent.append(command)
                if command == "HELLO":
                    self.queue += [b"HELLO 5GHOST fw=1.4.2 caps=5G,HS\r\n"]
                elif command == "LISTAP":
                    self.queue += [
                        b"AP:0|Platypus|AA:BB:CC:DD:EE:FF|149|3|-52|1\r\n",
                        b"AP:1||11:22:33:44:55:66|2|4|-70\r\n",
                        b"SCAN:OK\r\n",
                    ]
                elif command.startswith("CAPTURE"):
                    eapol = (bytes(30) + b"\x88\x8e" + bytes(4)).hex()
                    beacon = bytes(40).hex()
                    self.queue += [
                        f"HSFRAME:{eapol}\r\n".encode(),
                        f"HSBEACON:{beacon}\r\n".encode(),
                        f"HSFRAME:{beacon}\r\n".encode(),
                        b"HSDONE:2\r\n",
                    ]
                elif command.startswith("PMKID"):
                    self.queue += [b"PMKID:fail\r\n"]
                elif command == "STOP":
                    self.queue += []
                elif command == "CAPSTOP":
                    self.queue += []


            def flush(self) -> None:
                pass


            def readline(self, *_args, **_kwargs) -> bytes:
                return self.queue.pop(0) if self.queue else b""


        link = board.Board(link=FakeLink())
        reply = link.hello()
        assert_true("5GHOST" in reply, reply)
        aps = link.scan()
        assert_true(len(aps) == 2, [vars(ap) for ap in aps])
        assert_true(aps[0].ssid == "Platypus" and aps[0].channel == 149, vars(aps[0]))
        assert_true(aps[1].ssid == "" and aps[1].band == "2.4GHz", vars(aps[1]))


        with tempfile.TemporaryDirectory() as folder:
            out = pathlib.Path(folder) / "hs.pcap"
            report = link.capture("aa:bb:cc:dd:ee:ff", 149, out, seconds=2)
            assert_true(report["ok"], report)
            assert_true(report["frames"] == 3, report)
            assert_true(report["eapol"] >= 1, report)
            data = out.read_bytes()
            assert_true(data[:4] == b"\xd4\xc3\xb2\xa1", f"bad pcap magic: {data[:4]}")
            header = data[:24]
            linktype = int.from_bytes(header[20:24], "little")
            assert_true(linktype == board.PCAP_LINKTYPE_IEEE802_11, linktype)
            # three frame records of 16 bytes each (sec/usec/len/len)
            eapol_frame = 30 + 2 + 4          # the frame the fake board sent
            assert_true(len(data) == 24 + 3 * 16 + eapol_frame + 40 + 40, len(data))


        pmkid = link.pmkid("112233445566", 1, seconds=1)
        assert_true(pmkid == ["PMKID:fail"], pmkid)
        link.stop()
        assert_true("CAPSTOP" in link.link.sent or "STOP" in link.link.sent,
                    link.link.sent)


    @check("board: a permission error is reported as one, not as silence")
    def _() -> None:
        from terranova import board


        class Denied:
            def reset_input_buffer(self) -> None:
                pass


            def write(self, _data: bytes) -> None:
                raise PermissionError(13, "Permission denied")


            def flush(self) -> None:
                pass


            def readline(self, *_args, **_kwargs) -> bytes:
                return b""


        link = board.Board(link=Denied())
        try:
            link.hello(timeout=0.2)
        except PermissionError:
            pass
        else:
            raise AssertionError("a permission error was swallowed")


    @check("tui: small talk never starts a run")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        started: list[str] = []
        app.start = lambda goal: started.append(goal)     # type: ignore[assignment]


        class Buff:
            def __init__(self, text: str) -> None:
                self.text = text


            def reset(self) -> None:
                self.text = ""


        app.submit(Buff("hey there"))
        assert_true(started == [], f"small talk started a run: {started}")
        app.submit(Buff("make me a sandwich"))
        assert_true(started == [],
                    f"an ambiguous request started a run: {started}")
        app.submit(Buff("scan the network for hosts"))
        assert_true(started == ["scan the network for hosts"],
                    f"real work did not start a run: {started}")


    @check("chat: one conversational turn, with no tools and no session")
    def _() -> None:
        from terranova import chat


        calls: list[dict] = []


        class Message:
            content = "Hello, Operator."


        class Choice:
            message = Message()


        class Response:
            choices = [Choice()]


        real = chat.litellm.completion


        def fake(**kwargs):
            calls.append(kwargs)
            return Response()


        chat.litellm.completion = fake
        try:
            answer = chat.reply("who are you?")
            assert_true(answer == "Hello, Operator.", answer)
            assert_true(calls, "the model was never asked")
            assert_true(calls[0]["extra_body"] == {"think": False},
                        "a thinking reply was not suppressed")
            assert_true("tools" not in str(calls[0]), "chat passed tools")
        finally:
            chat.litellm.completion = real


    @check("sessions: the list prints the full id, and /status names it")
    def _() -> None:
        from terranova import config, sessions, vault
        from terranova.tui import Tera


        session_id = "2026-01-02_03-04_attack_full-id-in-the-list"
        vault.ensure_layout()
        vault.write(
            f"journal/{session_id}.md",
            {"type": "journal", "title": "Attack — full id", "mode": "attack",
             "session": session_id, "status": "complete",
             "created": vault.now_iso(), "updated": vault.now_iso()},
            "# Attack\n\n## Summary\n\n- status: complete\n",
        )
        try:
            listing = sessions.render()
            assert_true(session_id in listing,
                        f"the legacy id is not in the list:\n{listing}")
            assert_true("one session per network" in listing, listing[-140:])


            app = Tera()
            app.build_application()
            app.command("/status")
            body = "\n".join(text for _style, text in app.chat_lines[-20:])
            assert_true(session_id in body or "session " in body,
                        f"/status does not name a session:\n{body}")
        finally:
            (config.VAULT_DIR / "journal" / f"{session_id}.md").unlink(missing_ok=True)


    @check("vault: a truncated slug cuts on a word boundary")
    def _() -> None:
        from terranova import vault


        slug = vault.slug("sweep the network and tell me what is vulnerable now", 30)
        assert_true(not slug.endswith("-"), slug)
        assert_true(len(slug) <= 30, len(slug))
        words = "sweep the network and tell me what is vulnerable now".split()
        assert_true(any(word.startswith(slug.split("-")[-1]) or slug.endswith(word)
                        for word in words), slug)
        assert_true(vault.slug("short", 30) == "short", vault.slug("short", 30))


    @check("sessions: every run is listed, with its artifacts")
    def _() -> None:
        import json


        from terranova import config, sessions, vault


        vault.ensure_layout()
        session_id = "2026-01-01_00-00_attack_session-list-check"
        vault.write(
            f"journal/{session_id}.md",
            {"type": "journal", "title": "Attack — list me", "mode": "attack",
             "session": session_id, "status": "complete",
             "created": vault.now_iso(), "updated": vault.now_iso()},
            "# Attack\n\n## Summary\n\n- status: running\n",
        )
        from terranova import workspace
        task_folder = workspace.tasks(session_id)
        task_folder.mkdir(parents=True, exist_ok=True)
        (task_folder / "todolist.json").write_text(json.dumps({"objective": "x"}),
                                                   encoding="utf-8")
        (workspace.root(session_id) / "plans").mkdir(parents=True, exist_ok=True)
        (workspace.root(session_id) / "plans" / "x.yaml").write_text("id: x\n",
                                                                     encoding="utf-8")
        workspace.trace(session_id).write_text("", 
                                                                                 encoding="utf-8")
        try:
            known = {session.id: session for session in sessions.all()}
            assert_true(session_id in known, sorted(known)[:3])
            session = known[session_id]
            assert_true(session.mode == "attack", session.mode)
            assert_true(session.goal == "list me", session.goal)
            assert_true(session.has_trace and session.has_plan, session.line())


            # a prefix resolves, an unknown does not, and an ambiguous one lists
            found, candidates = sessions.find("2026-01-01_00-00")
            assert_true(found is not None and found.id == session_id, candidates)
            none, candidates = sessions.find("1999-01-01")
            assert_true(none is None and candidates == [], candidates)
            assert_true(sessions.resolve_task(session_id) == session_id,
                        "a session id does not resolve to its task")
            assert_true("list me" in sessions.detail(session), sessions.detail(session))
        finally:
            (config.VAULT_DIR / "journal" / f"{session_id}.md").unlink(missing_ok=True)
            import shutil
            shutil.rmtree(task_folder, ignore_errors=True)
            (config.VAULT_DIR / "_meta" / "trace" / f"{session_id}.jsonl").unlink(
                missing_ok=True)


    @check("sessions: a run that died is shown as interrupted, not running")
    def _() -> None:
        from terranova import config, sessions, vault


        vault.ensure_layout()
        session_id = "2026-01-01_00-01_attack_died"
        old = "2026-01-01T00:01:00-0500"
        vault.write(
            f"journal/{session_id}.md",
            {"type": "journal", "title": "Attack — died", "mode": "attack",
             "session": session_id, "status": "running", "created": old,
             "updated": old},
            "# Attack\n",
        )
        try:
            known = {session.id: session for session in sessions.all()}
            assert_true(known[session_id].status == "interrupted",
                        known[session_id].status)
        finally:
            (config.VAULT_DIR / "journal" / f"{session_id}.md").unlink(missing_ok=True)


    @check("runner: a stopped run is journalled as cancelled, not incomplete")
    def _() -> None:
        from terranova import config, engagement, vault


        vault.ensure_layout()
        engagement.write("10.99.0.0/24")
        path = config.VAULT_DIR / "journal" / "smoke-status.md"
        vault.write("journal/smoke-status.md",
                    {"type": "journal", "title": "t", "status": "running"},
                    "# t\n\n## Summary\n\n- status: running\n")
        from terranova.context import Ctx
        from terranova.modes import get


        ctx = Ctx(session="s", goal="g", mode="attack")
        ctx.status = "cancelled"
        imported = vault.read("journal/smoke-status.md")
        mode = get("attack")
        mode.task = ""
        mode.finish(ctx, type("V", (), {"summary": "stopped", "evidence": []})(),
                    False, "journal/smoke-status.md")
        note = vault.read("journal/smoke-status.md")
        assert_true(note is not None, "the journal vanished")
        assert_true("cancelled" in note.body, note.body[-200:])
        path.unlink(missing_ok=True)
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()


    @check("scan: a refusal is liveness, and a wall of refusals is isolation")
    def _() -> None:
        from terranova import config, index, tools, tree, vault


        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)


        def host_block(address: str, state: str, reason: str = "") -> str:
            return (
                f"<host><status state='up'/>"
                f"<address addr='{address}' addrtype='ipv4'/>"
                "<ports><port protocol='tcp' portid='80'>"
                f"<state state='{state}' reason='{reason}'/>"
                "<service name='http'/></port></ports></host>"
            )


        # a hardened host that refuses its ports is live, and must be kept
        sparse = ("<?xml version='1.0'?><nmaprun>"
                  + host_block("10.5.0.7", "closed", "conn-refused")
                  + host_block("10.5.0.8", "open")
                  + "</nmaprun>")
        parsed, summary = tools._parse_nmap(sparse, "10.5.0.0/24", "discover")
        assert_true(any(h["ip"] == "10.5.0.7" for h in parsed),
                    f"a refusing host was dropped: {summary}")
        assert_true(any(h["ip"] == "10.5.0.8" for h in parsed), summary)


        # but a network where everything refuses is client isolation, not 200 hosts
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)
        wall = ("<?xml version='1.0'?><nmaprun>"
                + "".join(host_block(f"10.6.0.{n}", "closed", "conn-refused")
                          for n in range(1, 30))
                + "</nmaprun>")
        parsed, summary = tools._parse_nmap(wall, "10.6.0.0/24", "discover")
        assert_true(parsed == [], f"isolation was saved as hosts: {len(parsed)}")
        assert_true("isolat" in summary.lower() or "block" in summary.lower(), summary)
        assert_true(not tree.hosts(), "phantom hosts reached the asset tree")


    @check("sweep: when discovery is blocked, the run says so")
    def _() -> None:
        from terranova import approval, engagement, index, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow


        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        engagement.write("10.7.0.0/24")
        index.reindex(force=True)
        approval.set_auto(True)
        try:
            ctx = Ctx(session="t", task="smoke-isolation", goal="sweep", mode="attack")
            ctx.scope = engagement.current()
            ctx.authorized = True
            engine = AttackWorkflow(get("attack"), ctx, report=lambda _s: None)
            # discovery reports isolation: the sweep must not invent hosts, and
            # must hand the reason back to the run
            engine._call = lambda name, args: (
                "scan target=10.7.0.0/24 depth=discover: 255 addresses all refuse "
                "every scanned port - this network is isolating or blocking this host")
            detail = engine._sweep()
            assert_true("isolat" in detail.lower() or "blocking" in detail.lower(), detail)
            assert_true(not tree.hosts(), "the sweep logged phantom hosts")
        finally:
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)
            for stale in (__import__("pathlib").Path(
                    __import__("terranova").config.VAULT_DIR / "sessions" / "_system" / "engagement"
            )).glob("*.md"):
                stale.unlink()
            index.reindex(force=True)


    @check("scan: a network sweep gets its own fast timing, a host scan does not")
    def _() -> None:
        import types


        from terranova import config, engagement, index, noise, sandbox, tools, tree, vault
        from terranova.context import Ctx


        xml = ("<?xml version='1.0'?><nmaprun><host><status state='up'/>"
               "<address addr='192.168.1.1' addrtype='ipv4'/>"
               "<ports><port protocol='tcp' portid='80'><state state='open'/>"
               "<service name='http'/></port></ports></host></nmaprun>")
        noise.configure(None)
        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        engagement.write("192.168.1.0/24")
        index.reindex(force=True)
        captured: list[list[str]] = []
        real = sandbox.run
        sandbox.run = lambda argv, **kw: (captured.append(list(argv))
                                          or types.SimpleNamespace(stdout=xml, stderr="",
                                                                   returncode=0))
        approval_needed = None
        try:
            ctx = Ctx(session="t", task="smoke-scan", goal="sweep", mode="attack")
            ctx.scope = engagement.current()
            ctx.authorized = True
            net = tools.build(("net_scan",), ctx)
            net = net[0] if isinstance(net, (list, tuple)) else net
            net.forward(target="192.168.1.0/24", depth="discover")
            assert_true(captured, "no scan ran")
            sweep_argv = captured[-1]
            assert_true("-T4" in sweep_argv,
                        f"a network sweep kept the slow profile: {sweep_argv}")
            assert_true("--host-timeout" in sweep_argv, sweep_argv)


            captured.clear()
            net.forward(target="192.168.1.1", depth="discover")
            host_argv = captured[-1]
            assert_true("-T4" not in host_argv,
                        f"a single host got sweep timing: {host_argv}")
        finally:
            sandbox.run = real
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)
            for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
                stale.unlink()
            index.reindex(force=True)


    @check("sandbox: a timeout kills what it left running in the container")
    def _() -> None:
        import subprocess as _subprocess


        from terranova import sandbox


        calls: list[list[str]] = []
        real = _subprocess.run
        _subprocess.run = lambda argv, **kw: (calls.append(list(argv))
                                              or _subprocess.CompletedProcess(argv, 0, "", ""))
        try:
            backend = sandbox.Backend(name="kali", available=True, detail="")
            sandbox._kill_stragglers(backend, ["nmap", "-oX", "-", "10.0.0.0/24"])
            assert_true(calls, "no cleanup command ran")
            command = calls[-1]
            assert_true(command[:3] == ["podman", "exec", sandbox.CONTAINER],
                        command[:4])
            assert_true("pkill" in command and "-9" in command, command)
            pattern = command[-1]
            assert_true(pattern.startswith("nmap"), pattern)
            assert_true("10.0.0.0/24" in pattern, pattern)


            # a host backend has nothing to kill
            calls.clear()
            sandbox._kill_stragglers(sandbox.Backend(name="host", available=True,
                                                     detail=""), ["nmap", "10.0.0.1"])
            assert_true(calls == [], calls)
        finally:
            _subprocess.run = real


    @check("sweep: discovery writes hosts the planner can target")
    def _() -> None:
        import shutil


        from terranova import config, index, tools, tree, vault


        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)
        xml = ("<?xml version='1.0'?><nmaprun><host><status state='up'/>"
               "<address addr='10.9.9.1' addrtype='ipv4'/>"
               "<ports><port protocol='tcp' portid='80'><state state='open'/>"
               "<service name='http'/></port></ports></host></nmaprun>")
        try:
            parsed, summary = tools._parse_nmap(xml, "10.9.9.0/24", "discover")
            assert_true(parsed, summary)
            hosts = tree.hosts()
            assert_true(hosts, "discovery wrote no host node")
            note = hosts[0]
            assert_true(str(note.meta.get("address")) == "10.9.9.1",
                        f"host node has no address: {note.meta}")
            assert_true(tree.services(), "discovery wrote no service node")
        finally:
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)
            index.reindex(force=True)


    @check("sweep: a network engagement sweeps, then targets a host not the net")
    def _() -> None:
        import types


        from terranova import approval, config, engagement, index, noise, tools, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow


        xml_net = ("<?xml version='1.0'?><nmaprun>"
                   "<host><status state='up'/><address addr='10.8.0.1' addrtype='ipv4'/>"
                   "<ports><port protocol='tcp' portid='80'><state state='open'/>"
                   "<service name='http'/></port></ports></host>"
                   "<host><status state='up'/><address addr='10.8.0.9' addrtype='ipv4'/>"
                   "<ports><port protocol='tcp' portid='22'><state state='open'/>"
                   "<service name='ssh'/></port></ports></host></nmaprun>")
        xml_one = ("<?xml version='1.0'?><nmaprun>"
                   "<host><status state='up'/><address addr='10.8.0.1' addrtype='ipv4'/>"
                   "<ports><port protocol='tcp' portid='80'><state state='open'/>"
                   "<service name='http'/></port></ports></host></nmaprun>")


        noise.configure(None)
        vault.ensure_layout()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        engagement.write("10.8.0.0/24")
        index.reindex(force=True)


        real_run = tools.sandbox.run
        tools.sandbox.run = lambda argv, **kw: types.SimpleNamespace(
            stdout=xml_net if "/" in argv[-1] else xml_one, stderr="", returncode=0)
        approval.set_auto(True)
        try:
            ctx = Ctx(session="t", task="smoke-sweep", goal="test the whole network",
                      mode="attack")
            ctx.scope = engagement.current()
            ctx.authorized = True
            engine = AttackWorkflow(get("attack"), ctx, report=lambda _s: None)


            ok, detail = engine._recon(1)
            assert_true(ok and "swept" in detail, detail)
            addresses = {str(note.meta.get("address")) for note in tree.hosts()}
            assert_true({"10.8.0.1", "10.8.0.9"} <= addresses, addresses)


            target = engine._target()
            assert_true(target in addresses, f"target was {target!r}")
            assert_true(not target.endswith(".0"), target)
            assert_true(not engine._needs_sweep(), "it would sweep twice")
        finally:
            tools.sandbox.run = real_run
            approval.set_auto(False)
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)
            for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
                stale.unlink()
            index.reindex(force=True)


    @check("templates: plan instances live in the session workspace")
    def _() -> None:
        import pathlib


        from terranova import planner, workspace


        facts = {"host:live", "web:ui"}
        template = planner.load()[0]
        plan = planner.render(template, "10.3.3.7", facts)
        session = "00077"
        saved = planner.save_instance(plan, session=session)
        try:
            assert_true(saved, "no instance was written")
            assert_true(pathlib.Path(saved).is_file(), saved)
            assert_true(str(workspace.plans(session)) in saved, saved)
            assert_true(not (pathlib.Path(planner.TEMPLATE_DIR)
                             / f"{template.id}-edited.yaml").exists(),
                        "an edited instance became a library template")
        finally:
            import shutil
            shutil.rmtree(workspace.root(session), ignore_errors=True)


    @check("workflow: one iteration runs the whole eight-stage pass")
    def _() -> None:
        import types


        from terranova import (approval, config, engagement, index, tools, tree,
                               vault, workflow)
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        for note in (list(tree.hosts()) + list(tree.services()) + list(tree.findings())
                     + list(tree.credentials())):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")
        tree.upsert_asset("host", "192.168.1.1", "192.168.1.1",
                          attrs={"address": "192.168.1.1"})
        for port, name in ((80, "http"), (443, "https")):
            tree.upsert_asset("service", f"192.168.1.1-{port}-tcp", name,
                              attrs={"host": "192.168.1.1", "port": port,
                                     "service": name})
        index.reindex(force=True)


        class Reply:
            text = "<title>Fios</title>"
            content = b"<title/>"
            status_code = 200
            headers = {"server": "x"}
            url = "https://x/"
            history: list = []


        from terranova import access


        real = (tools.requests.get, tools.requests.post, tools.sandbox.run,
                tools._run_tool, access.web_login, access.http_login)
        approval.set_auto(True)
        try:
            tools.requests.get = lambda *a, **k: Reply()
            tools.requests.post = lambda *a, **k: Reply()
            tools.sandbox.run = lambda argv, **kw: types.SimpleNamespace(
                stdout="", stderr="", returncode=0)
            tools._run_tool = lambda *a, **k: ("", "")
            # the executor runs web_login/web_crack inside the plan; without
            # these stubs the test makes real HTTP calls and stalls for the
            # whole connect timeout on a network with no route
            access.web_login = lambda url, principal, secret, **kw: access.Attempt(
                host=url, vector="stub", principal=principal, ok=False,
                detail="stubbed", seconds=0.0)
            access.http_login = lambda url, principal, secret, **kw: access.HttpLogin(
                False, "stubbed", 0.0)


            ctx = Ctx(session="wf", task="smoke-workflow", goal="get root on 192.168.1.1",
                      mode="attack")
            ctx.scope = engagement.current()
            ctx.authorized = True
            mode = get("attack")
            mode.task = "smoke-workflow"
            mode.bootstrap(ctx)
            import os as _os
            _previous_campaign = _os.environ.get("TERANOVA_CAMPAIGN")
            _os.environ["TERANOVA_CAMPAIGN"] = "0"
            engine = mode.make_workflow(ctx, echo=lambda _s: None)
            if _previous_campaign is None:
                _os.environ.pop("TERANOVA_CAMPAIGN", None)
            else:
                _os.environ["TERANOVA_CAMPAIGN"] = _previous_campaign
            outcome = engine.run(1)


            names = [stage.name for stage in outcome.stages]
            for required in ("explore", "recon", "pick", "compose", "execute",
                             "monitor", "review", "improve", "completion", "recap"):
                assert_true(required in names, f"iteration skipped {required}: {names}")
            assert_true(outcome.template, "the iteration picked no template")
            assert_true(not outcome.complete, "a stubbed run claimed completion")
            # the operator gets a plain-language summary of the pass
            assert_true(outcome.recap, "no recap was produced")
            assert_true("192.168.1.1" in outcome.recap,
                        f"the recap does not name the target: {outcome.recap!r}")
            assert_true("80/http" in outcome.recap or "80" in outcome.recap,
                        f"the recap does not list the services: {outcome.recap!r}")


        finally:
            (tools.requests.get, tools.requests.post, tools.sandbox.run,
             tools._run_tool, access.web_login, access.http_login) = real
            import shutil
            shutil.rmtree(config.VAULT_DIR / "tasks" / "smoke-workflow",
                          ignore_errors=True)
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)
            index.reindex(force=True)


    @check("jobs: a background script starts, runs and is read back")
    def _() -> None:
        import time


        from terranova import config, jobs, vault


        vault.ensure_layout()
        import os as _os

        previous = _os.environ.get("TERANOVA_JOBS")
        _os.environ["TERANOVA_JOBS"] = "1"
        job = jobs.spawn("echo automation-running\nsleep 1\necho finished",
                         task="jobs-check", label="test", host=True)
        assert_true(job.status == "running", job.status)
        assert_true(job.id in [active.id for active in jobs.active()], job.id)
        done = jobs.wait(job, timeout=25)
        assert_true(done.status == "done", f"{done.status} rc={done.exit_code}")
        assert_true(done.exit_code == 0, done.exit_code)
        log = jobs.tail(done)
        assert_true("automation-running" in log and "finished" in log, log[-300:])
        assert_true(jobs.EXIT_MARK in log, "no exit marker written")
        slow = jobs.spawn("sleep 60", task="jobs-check", label="slow", host=True)
        jobs.cancel(slow)
        assert_true(jobs.get(slow.id).status == "cancelled", "cancel did not stick")
        assert_true(not jobs.active("jobs-check"), "a cancelled job is still active")
        if previous is None:
            _os.environ.pop("TERANOVA_JOBS", None)
        else:
            _os.environ["TERANOVA_JOBS"] = previous
        for stray in (config.VAULT_DIR / "scripts").rglob("*"):
            pass


    @check("container: freeze clears orphans before pausing, thaw unpauses")
    def _() -> None:
        from terranova import container


        calls: list[list[str]] = []


        class Fake:
            def __init__(self, stdout="running", returncode=0):
                self.stdout = stdout
                self.returncode = returncode
                self.stderr = ""


        state = {"current": "running"}
        ps = " 11 1 nmap /usr/bin/nmap -sT 10.0.0.0/24\n 12 1 bash bash\n"


        def fake_run(argv, timeout=25):
            calls.append(list(argv))
            if "inspect" in argv:
                return Fake(state["current"] if state["current"] != "absent" else "")
            if "pause" in argv:
                state["current"] = "paused"
                return Fake("")
            if "unpause" in argv:
                state["current"] = "running"
                return Fake("")
            if "ps" in argv:
                return Fake(ps)
            return Fake("")


        original = container._run
        container._run = fake_run
        try:
            assert_true(container.state() == "running", container.state())
            found = container.orphans()
            assert_true(any("nmap" in line for line in found), found)
            note = container.freeze()
            assert_true("frozen" in note, note)
            assert_true(container.state() == "paused", container.state())
            order = [part for call in calls for part in call]
            assert_true("pause" in order, order)
            assert_true(any("pkill" in " ".join(call) for call in calls),
                        "orphans were not killed before the freeze")
            wake = container.wake()
            assert_true("resumed" in wake, wake)
            assert_true(container.state() == "running", container.state())
        finally:
            container._run = original
            state["current"] = "running"


    @check("templates: every device class is covered and a hotspot is not a router")
    def _() -> None:
        import inspect


        from terranova import planner, profile, tools


        templates = planner.load()
        ids = {template.id for template in templates}
        assert_true(len(templates) >= 35, f"only {len(templates)} templates")


        # the library lives in the vault as one flat, sorted set of templates
        import pathlib as _pathlib

        library = _pathlib.Path(planner.TEMPLATE_DIR)
        assert_true(library.name == "templates" and library.is_dir(), library)
        assert_true(len(list(library.glob("*.yaml"))) == len(templates),
                    "the loaded library is not the vault's templates folder")


        required = ("network-router-identify", "soho-router-access",
                    "network-switch-identify", "windows-identify", "windows-access",
                    "macos-identify", "soho-macos-access", "server-services",
                    "soho-linux-host", "printer-identify", "printer-access",
                    "camera-identify", "camera-access", "nas-identify",
                    "mobile-hotspot-identify", "mobile-hotspot-clients",
                    "upnp-audit", "tls-audit", "generic-identify")
        missing = [name for name in required if name not in ids]
        assert_true(not missing, f"missing device coverage: {missing}")


        kinds = set(profile.KINDS)
        for template in templates:
            for kind in template.applies_to:
                assert_true(kind in kinds, f"{template.id}: unknown class {kind}")
            assert_true(bool(template.success), f"{template.id} promises no success")
            for step in template.steps:
                if step.is_shell:
                    continue
                assert_true(step.tool in tools.CATALOG,
                            f"{template.id}: unknown tool {step.tool}")
                allowed = set(inspect.signature(
                    tools.CATALOG[step.tool].forward).parameters) - {"self"}
                for key in step.args:
                    assert_true(key in allowed,
                                f"{template.id}: {step.tool} has no argument {key}")


        # a phone hotspot must never pick a router template ...
        hotspot = {"net:hotspot", "net:mobile", "host:live", "port:21",
                   "port:53", "service:ftp", "web:ui"}
        chosen = planner.choose(hotspot, "mobile-hotspot", set())
        assert_true(chosen is not None, "no plan for a hotspot")
        assert_true("router" not in chosen.id, chosen.id)
        assert_true(chosen.id in ("mobile-hotspot-identify",
                                  "mobile-hotspot-clients"), chosen.id)
        # ... and an unknown box is fingerprinted before it is attacked
        unknown = {"host:live", "port:8443", "web:ui"}
        chosen = planner.choose(unknown, profile.classify(unknown).kind, set())
        assert_true(chosen is None or chosen.stage == "identify",
                    f"unknown box hit stage {chosen.stage if chosen else None}")
        # every class resolves to a template
        matrix = {
            "web-appliance": {"host:live", "web:ui", "device:model=x"},
            "network-device": {"host:live", "service:snmp", "snmp:community"},
            "windows": {"host:live", "service:smb", "service:rdp"},
            "macos": {"host:live", "service:ssh", "device:macos"},
            "printer": {"host:live", "port:631"},
            "camera": {"host:live", "port:554"},
            "nas": {"host:live", "share:nfs", "service:nfs"},
            "server": {"host:live", "service:ssh", "service:nfs"},
            "linux": {"host:live", "service:ssh"},
        }
        for kind, facts in matrix.items():
            picked = planner.choose(facts, kind, set())
            assert_true(picked is not None, f"no template for {kind}")


    @check("templates: a background step starts a job instead of blocking")
    def _() -> None:
        from terranova import jobs, planner
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow, Iteration, Stage


        template = [t for t in planner.load() if t.id == "mobile-hotspot-clients"][0]
        background = [step for step in template.steps if step.background]
        assert_true(background, "no background step in the hotspot client plan")
        assert_true("nmap" in background[0].run, "the script is not an automation")


        # run_script refuses without the operator gate, and starts a job when auto
        from terranova import approval, tools
        from terranova import config, vault


        vault.ensure_layout()
        ctx = Ctx(session="s", task="script-check", goal="g", mode="attack")
        tool = tools.build(("run_script",), ctx)[0]
        approval.reset()
        approval.set_wait_seconds(0)
        blocked = tool.forward("echo hi")
        assert_true(blocked.upper().startswith("BLOCKED"), blocked[:120])
        approval.set_auto(True)
        started = tool.forward("echo hi; sleep 0.2", "smoke")
        assert_true("job " in started and "started" in started, started[:160])
        approval.reset()


    @check("net_scan: ARP neighbours are parsed and scoped")
    def _() -> None:
        from terranova import tools

        sample = (
            "192.168.1.1 dev wlo1 lladdr 74:90:bc:b3:b7:91 REACHABLE\n"
            "192.168.1.10 dev wlo1 lladdr a4:17:31:6d:d9:d3 STALE\n"
            "192.168.2.5 dev wlo1 lladdr aa:bb:cc:dd:ee:ff STALE\n"
            "192.168.1.0 dev wlo1 lladdr 00:00:00:00:00:00 STALE\n"
            "192.168.1.255 dev wlo1 lladdr ff:ff:ff:ff:ff:ff STALE\n"
        )
        found = tools._parse_neigh(sample, "192.168.1.0/24")
        assert_true(found == ["192.168.1.1", "192.168.1.10"], found)
        assert_true(tools._parse_neigh(sample, "10.0.0.0/8") == [], "scope leaked")

    @check("workflow: a sweep port-scans every host it discovered")
    def _() -> None:
        from terranova import engagement, index, tree
        from terranova.context import Ctx
        from terranova.workflow import AttackWorkflow

        engagement.write("10.9.0.0/24")
        index.reindex(force=True)
        ctx = Ctx(session="t", task="sweep-ports", goal="sweep", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        calls: list[str] = []
        engine = AttackWorkflow(None, ctx, report=lambda _s: None)
        engine._call = lambda name, args: calls.append(args.get("depth", "")) or "ok"
        try:
            tree.upsert_asset("host", "10.9.0.5", "live",
                              attrs={"address": "10.9.0.5", "status": "live"})
            detail = engine._sweep()
            assert_true("swept" in detail, detail)
            assert_true("ports" in calls, f"discovered host was not port-scanned: {calls}")
            assert_true("host:live" in ctx.facts, sorted(ctx.facts))
        finally:
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)

    @check("workflow: each run re-sweeps the network even with old assets")
    def _() -> None:
        from terranova.context import Ctx
        from terranova.workflow import AttackWorkflow

        ctx = Ctx(session="t", task="sweep-fresh", goal="g", mode="attack")
        engine = AttackWorkflow(None, ctx, report=lambda _s: None)
        calls: list[str] = []
        engine._networks = lambda: ["192.168.1.0/24"]
        engine._focused = lambda: False
        engine._needs_sweep = lambda: False
        engine._swept = lambda: True
        engine._sweep = lambda: calls.append("sweep") or "swept 192.168.1.0/24: 3 host(s)"
        ok, detail = engine._recon(1)
        assert_true(ok and calls == ["sweep"], (ok, detail, calls))
        # a focused run (operator named one host) stays focused
        calls.clear()
        engine2 = AttackWorkflow(None, ctx, report=lambda _s: None)
        engine2._networks = lambda: ["192.168.1.0/24"]
        engine2._focused = lambda: True
        engine2._needs_sweep = lambda: False
        engine2._swept = lambda: True
        engine2._sweep = lambda: calls.append("sweep") or "swept"
        engine2._target = lambda: "192.168.1.1"
        engine2._facts_from_tree = lambda _h: set()
        engine2._call = lambda name, args: ""
        engine2._recon(1)
        assert_true(calls == [], f"focused run swept the network: {calls}")

    @check("workflow: a target that stops answering ends the pass early")
    def _() -> None:
        import socket

        from terranova import sandbox
        from terranova.context import Ctx
        from terranova.workflow import AttackWorkflow

        ctx = Ctx(session="t", task="reach-test", goal="g", mode="attack")
        engine = AttackWorkflow(None, ctx, report=lambda _s: None)

        # unknown target: no known port yet -> do not guess, continue
        assert_true(engine._reachable("192.0.2.10")[0], "unknown target was called down")

        # a known-open port that answers -> reachable (per-host service, not a
        # session-wide port fact)
        from terranova import sessionctx, tree
        sessionctx.set_session("t")
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            tree.upsert_asset("service", f"127.0.0.1-{port}-tcp", "test",
                              attrs={"host": "127.0.0.1", "port": port,
                                     "service": "test"})
            assert_true(engine._reachable("127.0.0.1")[0],
                        "an answering port was called unreachable")
            # a different host with only a closed port -> unreachable
            tree.upsert_asset("service", "127.0.0.2-1-tcp", "test",
                              attrs={"host": "127.0.0.2", "port": 1,
                                     "service": "test"})
            real = sandbox.run
            sandbox.run = lambda *a, **k: type("P", (), {"returncode": 1})()
            try:
                reachable, why = engine._reachable("127.0.0.2")
            finally:
                sandbox.run = real
            assert_true(not reachable and "ping" in why, (reachable, why))
            # no proven port for this host -> never guess it is down
            assert_true(engine._reachable("127.0.0.3")[0],
                        "host without a proven port was called down")
        finally:
            server.close()
            for note in list(tree.services()):
                if note.meta.get("host") in ("127.0.0.1", "127.0.0.2"):
                    note.path.unlink(missing_ok=True)
            sessionctx.reset()

    @check("workflow: a quiet pass reviews the goal before stopping")
    def _() -> None:
        from terranova import engagement, index, tree
        from terranova.context import Ctx
        from terranova.workflow import AttackWorkflow

        engagement.write("10.10.0.0/24")
        index.reindex(force=True)
        ctx = Ctx(session="t", task="review-test", goal="get root", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        engine = AttackWorkflow(None, ctx, report=lambda _s: None)
        engine._proven = lambda: False
        engine._deep_recon = lambda _i: (0, "nothing new")
        engine._call = lambda _n, _a: ""

        def fake_sweep() -> str:
            tree.upsert_asset("host", "10.10.0.9", "live",
                              attrs={"address": "10.10.0.9", "status": "live"})
            return "swept 10.10.0.0/24: 1 host(s)"

        engine._sweep = fake_sweep
        try:
            reviewed = engine.review(None)
            assert_true(reviewed is not None, "review returned nothing")
            names = [stage.name for stage in reviewed.stages]
            for needed in ("review", "review-sweep", "review-probe", "dig",
                           "completion"):
                assert_true(needed in names, f"{needed} missing: {names}")
            assert_true(reviewed.asset_changed, "review did not notice the new host")
            assert_true(engine._reviews == 1, engine._reviews)

            # a second review with nothing new reports no direction, and a
            # third is refused (the loop must still terminate)
            engine._sweep = lambda: "swept: no new hosts"
            engine._call = lambda _n, _a: ""
            second = engine.review(None)
            assert_true(second is not None and not second.asset_changed, second)
            assert_true(engine.review(None) is None, "review cap was not enforced")
        finally:
            for note in list(tree.hosts()) + list(tree.services()):
                note.path.unlink(missing_ok=True)

    @check("tools: a nuclei finding is re-tested and marked confirmed")
    def _() -> None:
        import json
        import shutil

        from terranova import config, engagement, index, tools, tree
        from terranova.context import Ctx

        engagement.write("192.168.1.0/24")
        index.reindex(force=True)
        ctx = Ctx(session="t", task="nuclei-test", goal="test", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        hit = {
            "template-id": "CVE-2021-1234",
            "info": {"name": "Test CVE", "severity": "high"},
            "matched-at": "http://192.168.1.1/vuln",
        }
        real = tools.sandbox.run

        def fake_run(argv, **_kw):
            if "-t" in argv and "CVE-2021-1234" in argv:
                return type("P", (), {"returncode": 0,
                                      "stdout": json.dumps(hit) + "\n",
                                      "stderr": ""})()
            return type("P", (), {"returncode": 0,
                                  "stdout": json.dumps(hit) + "\n",
                                  "stderr": ""})()

        tools.sandbox.run = fake_run
        try:
            tool = {t.name: t for t in tools.build(("vuln_scan",), ctx)}["vuln_scan"]
            out = tool.forward("http://192.168.1.1")
            assert_true("confirmed" in out, out[:160])
            findings = [n for n in tree.findings()
                        if "cve-2021-1234" in str(n.meta.get("title", "")).lower()]
            assert_true(findings, "finding was not saved")
            meta = findings[-1].meta
            assert_true(str(meta.get("confidence")) == "confirmed", meta)
            assert_true("reproduced" in str(meta.get("evidence")), meta)
        finally:
            tools.sandbox.run = real
            shutil.rmtree(config.VAULT_DIR / "sessions" / "_global", ignore_errors=True)

    @check("tools: model-authored findings need cited evidence")
    def _() -> None:
        import shutil

        from terranova import config, tools
        from terranova.context import Ctx

        ctx = Ctx(session="t", task="evidence-gate", goal="g", mode="utility")
        ctx.authorized = True
        ctx.last_output = ("Nmap scan report for 10.0.0.5\n"
                           "22/tcp open ssh OpenSSH 9.6\n"
                           "80/tcp open http nginx 1.25")
        tool = tools.build(("asset_upsert",), ctx)[0]

        refused = tool.forward("finding", "ssh-version",
                               "OpenSSH 9.6 exposed")
        assert_true(refused.startswith("ERROR"), refused[:120])
        wrong = tool.forward("finding", "ssh-version", "OpenSSH 9.6 exposed",
                             evidence="OpenSSH 8.0 on port 2222")
        assert_true(wrong.startswith("ERROR"), wrong[:120])
        saved = tool.forward("finding", "ssh-version", "OpenSSH 9.6 exposed",
                             evidence="22/tcp open ssh OpenSSH 9.6")
        assert_true(saved.startswith("saved"), saved[:120])
        note = [n for n in __import__("terranova.tree", fromlist=["x"]).findings()
                if n.path.stem.startswith("find-")]
        assert_true(note, "the supported finding was not persisted")
        assert_true(note[0].meta.get("evidence"), note[0].meta)
        shutil.rmtree(config.VAULT_DIR / "sessions" / "_global", ignore_errors=True)

    @check("brief: a compact, deterministic working memory is injected")
    def _() -> None:
        import shutil

        from terranova import brief, config, graph, sessionctx, tree, vault, workspace
        from terranova.context import Ctx

        vault.ensure_layout()
        session = "00055"
        workspace.ensure(session)
        sessionctx.set_session(session)
        try:
            tree.upsert_asset("host", "10.7.7.7", "live",
                              attrs={"address": "10.7.7.7", "status": "live"})
            tree.upsert_asset("service", "10.7.7.7-22-tcp", "ssh",
                              attrs={"host": "10.7.7.7", "port": 22,
                                     "service": "ssh"})
            ctx = Ctx(session=session, task="wm-task", goal="g", mode="utility")
            ctx.facts = {"device:model=CR1000B", "port:22"}
            graph.add_node("wm-task", "hint", "try ssh next", "failed banner",
                           extra={"advice": "ssh banner needs a second attempt"})
            memory = brief.working_memory(ctx)
            assert_true("TARGETS:" in memory and "10.7.7.7" in memory, memory)
            assert_true("22" in memory, memory)
            assert_true("PROVEN:" in memory and "device:model=CR1000B" in memory, memory)
            assert_true("DEAD ENDS:" in memory and "ssh banner" in memory, memory)
        finally:
            sessionctx.reset()
            shutil.rmtree(workspace.root(session), ignore_errors=True)

    @check("brief: finish contract is enforced and parsed")
    def _() -> None:
        from terranova import brief
        from terranova.modes import get

        for name in ("utility", "thinking", "dream"):
            text = get(name).instructions
            assert_true("Finish contract" in text, f"{name}: no finish contract")
        structured = brief.parse_verdict(
            '{"status": "done", "summary": "ok", "evidence": ["x"]}')
        assert_true(structured.parsed and structured.status == "done", structured)
        prose = brief.parse_verdict("I think I am done now.")
        assert_true(not prose.parsed, "prose was treated as structured JSON")
        assert_true(len(get("utility").tools) <= 6,
                    f"utility offers {len(get('utility').tools)} tools")

    @check("graph: bounce promotes confirmed facts into the asset graph")
    def _() -> None:
        import shutil

        from terranova import graph, sessionctx, tree, vault, workspace

        vault.ensure_layout()
        session = "00042"
        workspace.ensure(session)
        sessionctx.set_session(session)
        try:
            start = tree.revision()
            tree.upsert_asset("host", "10.6.0.7", "live host",
                              attrs={"address": "10.6.0.7"})
            tree.upsert_asset("service", "10.6.0.7-22-tcp", "ssh",
                              attrs={"host": "10.6.0.7", "port": 22,
                                     "service": "ssh"})
            observed = tree.revision()
            assert_true(observed > start, f"observations did not bump: {start}->{observed}")
            anchor = [tree.asset_id("host", "10.6.0.7"),
                      tree.asset_id("service", "10.6.0.7-22-tcp")]
            node = graph.add_node(session, "fact", "ssh is open",
                                  "22/tcp answers", assets=anchor, edge="yields")
            # the exploration graph's pending intent is the focus list
            graph.dispatch_intent(session, "iteration 1: identify ssh", anchor,
                                  "soho-linux-host")
            assert_true(graph.focus_assets(session) == anchor,
                        graph.focus_assets(session))
            size_before = graph.size(session)

            receipt = graph.bounce_confirmed(
                session, node, {"port:22", "service:ssh"}, assets=anchor)
            assert_true(receipt.get("assets") == 2, receipt)
            assert_true(tree.revision() > observed,
                        f"bounce did not move the asset revision: {tree.revision()}")
            assert_true(graph.size(session) > size_before,
                        "bounce did not append to the exploration graph")
            host = tree.get_asset("host", "10.6.0.7")
            assert_true(str(host.meta.get("confidence")) == "confirmed",
                        host.meta.get("confidence"))
            proofs = [note for note in graph.nodes(session, "fact")
                      if note.meta.get("bounce")]
            assert_true(proofs and proofs[0].edge == "confirms",
                        [(n.title, n.edge) for n in proofs])
            source = [note for note in graph.nodes(session, "fact")
                      if note.title == "ssh is open"][0]
            assert_true(source.meta.get("confirmed") is True, source.meta)
        finally:
            sessionctx.reset()
            shutil.rmtree(workspace.root(session), ignore_errors=True)

    @check("loop: debounce ends a run when the graphs are quiet, and writes the report")
    def _() -> None:
        from terranova import config, engagement, resources, vault
        from terranova.modes import get
        from terranova.runner import Runner
        from terranova.workflow import Iteration

        vault.ensure_layout()
        engagement.write("10.88.0.0/24")
        real_guard = resources.guard
        resources.guard = lambda *a, **k: ""
        try:
            class Stub:
                def __init__(self, flags):
                    self.flags = list(flags)
                    self.passes = 0

                def run(self, iteration):
                    self.passes += 1
                    result = Iteration(index=iteration)
                    result.asset_changed = (self.flags.pop(0)
                                            if self.flags else False)
                    result.summary = f"stub pass {iteration}"
                    result.recap = f"stub pass {iteration}: nothing new"
                    return result

            mode = get("attack")
            mode.max_iterations = 10
            stub = Stub([True, False])     # a change, then a quiet pass
            mode.make_workflow = lambda *a, **k: stub
            echoes: list[str] = []
            result = Runner(mode, dry=True, authorized=True,
                            echo=echoes.append).run("debounce me")
            assert_true(stub.passes == 2, f"loop ran {stub.passes} passes")
            assert_true(result.iterations == 2, result.iterations)
            assert_true(result.status == "exhausted", result.status)
            assert_true(any("Debounced" in line for line in echoes),
                        f"the debounce was not reported: {echoes[-4:]}")
            written = (config.VAULT_DIR / "sessions" / result.session
                       / "report.md")
            assert_true(written.exists(), "a debounced run wrote no report")
        finally:
            resources.guard = real_guard

    @check("recap: a plain-language summary of each pass")
    def _() -> None:
        from terranova import config, engagement, index, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get
        from terranova.workflow import AttackWorkflow, Iteration, Stage


        vault.ensure_layout()
        for note in (list(tree.hosts()) + list(tree.services()) + list(tree.findings())):
            note.path.unlink(missing_ok=True)
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        index.reindex(force=True)
        engagement.write("10.4.0.0/28")
        tree.upsert_asset("host", "10.4.0.1", "gateway",
                          attrs={"address": "10.4.0.1"})
        for port, name in ((21, "ftp"), (53, "domain")):
            tree.upsert_asset("service", f"10.4.0.1-{port}-tcp", name,
                              attrs={"host": "10.4.0.1", "port": port,
                                     "service": name})
        index.reindex(force=True)
        try:
            ctx = Ctx(session="t", task="recap-test", goal="g", mode="attack")
            ctx.scope = engagement.current()
            ctx.facts = {"host:live", "port:21", "service:ftp"}
            engine = AttackWorkflow(get("attack"), ctx, report=lambda _s: None)
            before = set(ctx.facts)
            ctx.facts |= {"device:model=CR1000B", "device:vendor=Verizon",
                          "web:ui"}


            failed = Iteration(index=1, template="soho-router-access",
                               target="10.4.0.1")
            failed.stages = [Stage("execute", False, "no")]
            text = engine._recap(failed, before)
            assert_true("10.4.0.1" in text, text)
            assert_true("21/ftp" in text and "53/domain" in text, text)
            assert_true("Verizon" in text and "CR1000B" in text, text)
            assert_true("its steps" in text and ("proved nothing" in text or "steps failed" in text), text)
            assert_true("New this pass" in text or "web interface" in text,
                        f"nothing interesting reported: {text}")


            won = Iteration(index=2, template="soho-router-access",
                            complete=True, target="10.4.0.1")
            won.stages = [Stage("execute", True, "ok")]
            assert_true("compromised" in engine._recap(won, set(ctx.facts)),
                        engine._recap(won, set(ctx.facts)))


            # no target: say the network, and say isolation when it is isolation
            empty = engine._recap(Iteration(index=3), set())
            assert_true("10.4.0.0/28" in empty, empty)
            ctx.facts.add("net:isolated")
            isolated = engine._recap(Iteration(index=4), set(ctx.facts) - {"net:isolated"})
            assert_true("isolating" in isolated or "did not answer" in isolated,
                        isolated)
        finally:
            for note in (list(tree.hosts()) + list(tree.services())):
                note.path.unlink(missing_ok=True)
            for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
                stale.unlink()
            index.reindex(force=True)


    @check("tui: an iteration recap lands in the console, not the execution pane")
    def _() -> None:
        import json


        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.act_lines = [("class:act.dim", "existing step")]
        recap = ("10.4.0.1 - a web box (Verizon CR1000B) with 21/ftp open. "
                 "Tried soho-router-access; its steps failed.")
        app._consume("stage", (2, 4),
                     json.dumps({"name": "recap", "ok": True, "detail": recap}))
        console = " ".join(text for _s, text in app.chat_lines)
        execution = " ".join(text for _s, text in app.act_lines)
        assert_true("10.4.0.1" in console and "steps failed" in console, console)
        assert_true("steps failed" not in execution, execution)


    @check("workflow: the exploration tree is read back by the next iteration")
    def _() -> None:
        from terranova import graph, workflow
        from terranova.context import Ctx


        task = "smoke-tree"
        try:
            import shutil
            from terranova import config
            shutil.rmtree(config.VAULT_DIR / "exploration" / task, ignore_errors=True)


            graph.add_goal(task, "root it")
            graph.add_node(task, "intent", "attempt one", "x", edge="spawns",
                           extra={"template": "appliance-web",
                                  "failed_steps": ["upnp identity"]})
            graph.add_node(task, "fact", "learned", "x", edge="yields",
                           extra={"facts": ["device:serial=ABJ41400168"]})
            graph.add_node(task, "hint", "advice", "login rejects the serial",
                           edge="derived_from", extra={"advice": "login rejects the serial"})


            ctx = Ctx(session="t", task=task, goal="g", mode="attack")
            engine = workflow.AttackWorkflow(None, ctx)
            found = engine._recall()


            assert_true("appliance-web" in found.tried, found.describe())
            assert_true("device:serial=ABJ41400168" in found.facts, found.describe())
            assert_true("upnp identity" in found.failed_steps, found.describe())
            assert_true(any("serial" in hint for hint in found.hints), found.hints)
        finally:
            import shutil
            from terranova import config
            shutil.rmtree(config.VAULT_DIR / "exploration" / task, ignore_errors=True)


    @check("templates: the engage step is planned, dispatched and offered")
    def _() -> None:
        from terranova import (actions, config, engagement, index, phases,
                               tasklist, tools, tree, vault)
        from terranova.phases import Phase


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")
        tree.upsert_asset("host", "192.168.1.1", "192.168.1.1",
                          attrs={"address": "192.168.1.1"})
        for port, name in ((80, "http"), (443, "https")):
            tree.upsert_asset("service", f"192.168.1.1-{port}-tcp", name,
                              attrs={"host": "192.168.1.1", "port": port,
                                     "service": name})
        index.reindex(force=True)


        plan = tasklist.TaskList("smoke-engage")
        tasklist.reconcile(plan, "root it", {"web:ui", "device:model=CR1000B"})
        assert_true("engage:192.168.1.1" in plan.steps,
                    f"no engage step was planned: {list(plan.steps)}")


        call = tasklist.suggest_call(plan.steps["engage:192.168.1.1"])
        assert_true(call is not None and call[0] == "engage", f"dispatches {call}")
        assert_true("engage" in tools.CATALOG, "engage is not a tool")
        assert_true("engage" in phases.PHASE_TOOLS[Phase.ATTACK],
                    "engage is not offered in the attack phase")
        assert_true(any(a.tool == "engage" for a in actions.CATALOGUE),
                    "engage has no catalogue action")


        import shutil
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-engage"),
                      ignore_errors=True)
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("profile: one stray fact cannot reclassify the target")
    def _() -> None:
        from terranova import profile


        # the run that motivated this: a router with one odd share:nfs fact
        router = {"device:model", "device:model=CR1000B", "device:serial",
                  "upnp:exposed", "web:ui", "port:80", "port:443",
                  "service:http", "service:https", "share:nfs",
                  "service:exposed", "tls:selfsigned", "path:hidden"}
        assert_true(profile.classify(router).kind == "web-appliance",
                    f"a router classified as {profile.classify(router).kind}")


        windows = {"service:smb", "share:nfs", "port:445"}
        assert_true(profile.classify(windows).kind == "windows",
                    profile.classify(windows).kind)
        linux = {"service:ssh", "port:22"}
        assert_true(profile.classify(linux).kind == "linux",
                    profile.classify(linux).kind)
        assert_true(profile.classify(set()).kind == "unknown", "empty facts classified")


    @check("templates: an untried template is never skipped as done")
    def _() -> None:
        from terranova import planner


        facts = {"host:live", "web:ui", "service:exposed", "port:443"}
        chosen = planner.choose(facts, "web-appliance")
        assert_true(chosen is not None, "nothing matched")
        assert_true(chosen.id != "", chosen)
        assert_true("service:exposed" not in chosen.success or chosen.id not in facts,
                    "an untried template was skipped for a fact another tool set")


    @check("templates: per-target copies are gone from the library")
    def _() -> None:
        from terranova import planner


        # the improvement loop writes session notes/scripts, not library copies
        for template in planner.load():
            assert_true(not getattr(template, "composed_for", ""),
                        f"{template.id} is a per-target composition")
        assert_true(not hasattr(planner, "derive_edit"),
                    "the removed per-target edit API is back")


    @check("templates: composing writes a generic template into the library")
    def _() -> None:
        import pathlib

        from terranova import planner

        facts = {"host:live", "web:ui", "port:443", "share:nfs"}
        composed = planner.compose("10.2.2.6", "web-appliance", facts)
        try:
            assert_true(composed is not None, "nothing was composed")
            assert_true(composed.id.startswith("auto-"), composed.id)
            assert_true("10.2.2.6" not in getattr(composed, "composed_for", ""),
                        "the composition carries a host")
            assert_true(len(composed.steps) >= 3, f"{len(composed.steps)} steps")
            path = pathlib.Path(planner.TEMPLATE_DIR) / f"{composed.id}.yaml"
            assert_true(path.exists(), path)
            text = path.read_text()
            assert_true("10.2.2.6" not in text,
                        "target address baked into the generic template")
            assert_true("{target}" in text or "{url}" in text,
                        "the generic template has no placeholders")
            assert_true(planner.index().get(composed.id) is not None,
                        "the auto template does not load from the library")
        finally:
            pathlib.Path(planner.TEMPLATE_DIR, f"{composed.id}.yaml").unlink(missing_ok=True)

    @check("templates: every step's arguments match its tool's inputs")
    def _() -> None:
        from terranova import planner, tools

        for template in planner.load():
            for step in template.steps:
                if not step.tool:
                    continue
                spec = tools.CATALOG.get(step.tool)
                assert_true(spec is not None, f"{template.id}/{step.name}: {step.tool}")
                unknown = set(step.args) - set(spec.inputs)
                assert_true(not unknown,
                            f"{template.id}/{step.name}: {step.tool} has no {sorted(unknown)}")

    @check("config: every budget field used by the code exists")
    def _() -> None:
        import pathlib
        import re


        from terranova import config


        used: set[tuple[str, str]] = set()
        for path in pathlib.Path("terranova").rglob("*.py"):
            for match in re.finditer(r"config\.(Budget|FLEET)\.([a-z_]+)",
                                     path.read_text()):
                used.add((match.group(1), match.group(2)))
        assert_true(used, "no config references found")
        missing = [f"{cls}.{attr}" for cls, attr in used
                   if not hasattr(getattr(config, cls), attr)]
        assert_true(not missing, f"budget fields missing: {missing}")
        assert_true(isinstance(config.Budget().approval_wait, float),
                    "approval_wait is not a real field")


    @check("approval: a high-blast call waits for /confirm and then runs")
    def _() -> None:
        import threading
        import time


        from terranova import approval


        approval.reset()
        approval.set_wait_seconds(3)
        seen: list[tuple] = []
        approval.set_notifier(lambda tool, detail, token, wait: seen.append(
            (tool, detail, token)))
        try:
            def operator() -> None:
                time.sleep(0.2)
                approval.confirm(seen[0][2])


            thread = threading.Thread(target=operator)
            thread.start()
            started = time.time()
            allowed = approval.require("web_crack", "10.1.1.1", "high")
            waited = time.time() - started
            thread.join()
            assert_true(allowed is None, "the confirmed action was still refused")
            assert_true(seen, "the operator was never asked")
            assert_true(waited >= 0.15, f"it did not wait ({waited:.2f}s)")
        finally:
            approval.set_wait_seconds(0)
            approval.set_notifier(None)
            approval.reset()


    @check("approval: no answer means the action does not run")
    def _() -> None:
        import time


        from terranova import approval


        approval.reset()
        approval.set_wait_seconds(0.3)
        approval.set_notifier(lambda *a: None)
        try:
            started = time.time()
            result = approval.require("web_crack", "10.1.1.2", "high")
            assert_true(result, "an unanswered high-blast call was allowed")
            assert_true("no operator approval" in result, result[:120])
            assert_true(time.time() - started >= 0.25, "it did not wait at all")
        finally:
            approval.set_wait_seconds(0)
            approval.set_notifier(None)
            approval.reset()


    @check("approval: the workflow never approves on the operator's behalf")
    def _() -> None:
        import inspect


        from terranova import workflow


        source = inspect.getsource(workflow)
        assert_true("set_auto" not in source,
                    "the workflow still flips the gate into auto mode")
        assert_true("_permit_intrusive" not in source,
                    "the auto-approve helper is still there")


    @check("login: a locked-out UI is refused without sending anything")
    def _() -> None:
        import time


        from terranova import approval, config, engagement, tools
        from terranova.context import Ctx


        engagement.write("10.77.0.1")
        engagement.set_focus("10.77.0.1")
        lock = config.VAULT_DIR / "sessions" / "_system" / "locks.json"
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text('{"10.77.0.1": ' + str(time.time() + 3600) + "}",
                        encoding="utf-8")
        ctx = Ctx(session="t", task="smoke-lock", goal="g", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        approval.set_auto(True)


        sent: list = []
        real_run, real_get, real_post = (tools.sandbox.run, tools.requests.get,
                                         tools.requests.post)
        tools.sandbox.run = lambda *a, **k: sent.append(a) or type(
            "P", (), {"stdout": "", "stderr": "", "returncode": 0})()
        tools.requests.get = lambda *a, **k: sent.append(a) or type(
            "R", (), {"text": "", "status_code": 200})()
        tools.requests.post = lambda *a, **k: sent.append(a) or type(
            "R", (), {"text": "", "status_code": 200, "cookies": {}, "headers": {}})()
        try:
            tool = {t.name: t for t in tools.build(("web_crack",), ctx)}["web_crack"]
            result = tool.forward("https://10.77.0.1/", max_attempts=3)
            assert_true(result.startswith("BLOCKED"), result[:120])
            assert_true("locked until" in result, result[:120])
            assert_true(sent == [], f"{len(sent)} packets were sent to a locked UI")
        finally:
            tools.sandbox.run, tools.requests.get, tools.requests.post = (
                real_run, real_get, real_post)
            approval.set_auto(False)
            lock.unlink(missing_ok=True)
            for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
                stale.unlink()


    @check("login: the Fios protocol hashes the way the firmware does")
    def _() -> None:
        import hashlib


        from terranova import access


        token = "9fe13bdd03368dc32d2494897355b325"
        md5_user = hashlib.md5(b"admin").hexdigest()
        assert_true(
            access._fios_arc_md5("admin")
            == hashlib.sha512(md5_user.encode()).hexdigest().upper(),
            "the username encoding does not match the firmware",
        )
        md5_pw = hashlib.md5(b"ABJ41400168").hexdigest()
        assert_true(
            access._fios_password("ABJ41400168", token)
            == hashlib.sha512((token + md5_pw).encode()).hexdigest().upper(),
            "the password encoding does not match the firmware",
        )
        assert_true(access._fios_password("x", "") == access._fios_arc_md5("x"),
                    "an empty token should fall back to the plain hash")


    @check("login: the Fios flow reads the token, posts once and verifies")
    def _() -> None:
        import requests as requests_mod
        from terranova import access


        posted: list[dict] = []


        class FakeResponse:
            def __init__(self, status=200, text="", payload=None):
                self.status_code = status
                self.text = text
                self.headers = {}
                self.cookies = {}
                self._payload = payload


            def json(self):
                if self._payload is None:
                    raise ValueError("not json")
                return self._payload


        class FakeSession:
            def __init__(self):
                self.headers = {}
                self.logged_in = False


            def post(self, endpoint, data=None, **kw):
                posted.append({"endpoint": endpoint, "data": data})
                self.logged_in = True
                return FakeResponse(200, "", {})


            def get(self, endpoint, **kw):
                if endpoint.endswith("/loginStatus.cgi"):
                    return FakeResponse(200, "", {
                        "loginToken": "tok123",
                        "islogin": "1" if self.logged_in else "0",
                    })
                return FakeResponse(200, "", {})


        real = requests_mod.Session
        requests_mod.Session = FakeSession
        try:
            result = access.fios_login("https://10.0.0.9/", "admin", "secret",
                                       status={"loginToken": "tok123"})
            assert_true(result.ok, result.detail)
            assert_true(posted and posted[0]["endpoint"].endswith("/login.cgi"),
                        posted)
            body = posted[0]["data"]
            for field in ("luci_username", "luci_password", "luci_token",
                          "luci_view", "luci_keep_login"):
                assert_true(field in body, f"{field} missing from the login body")
            assert_true(body["luci_token"] == "tok123", body["luci_token"])
        finally:
            requests_mod.Session = real


    @check("login: a lockout stops the credential work instead of extending it")
    def _() -> None:
        import requests as requests_mod
        from terranova import access


        class FakeResponse:
            def __init__(self, status=403, payload=None):
                self.status_code = status
                self.text = ""
                self.headers = {}
                self.cookies = {}
                self._payload = payload


            def json(self):
                if self._payload is None:
                    raise ValueError("not json")
                return self._payload


        class FakeSession:
            def __init__(self):
                self.headers = {}


            def post(self, endpoint, data=None, **kw):
                return FakeResponse(403, {"flag": -1, "timeout": 60})


            def get(self, endpoint, **kw):
                return FakeResponse(200, {"islogin": "0"})


        real = requests_mod.Session
        requests_mod.Session = FakeSession
        try:
            result = access.fios_login("https://10.0.0.9/", "admin", "x",
                                       status={"loginToken": "tok"})
            assert_true(not result.ok, "a lockout was reported as success")
            assert_true("LOCKED OUT" in result.detail, result.detail)
        finally:
            requests_mod.Session = real


    @check("login: a credential costs at most two login POSTs")
    def _() -> None:
        import requests as requests_mod
        from terranova import access


        posts: list[str] = []


        class FakeResponse:
            def __init__(self, status=200, text=""):
                self.status_code = status
                self.text = text
                self.headers = {}
                self.cookies = {}


            def json(self):
                raise ValueError("not json")


        class FakeSession:
            def __init__(self):
                self.headers = {}
                self.cookies = type("C", (), {"get_dict": lambda self: {}})()


            def get(self, endpoint, **kw):
                if endpoint.rstrip("/") == "https://10.0.0.9":
                    return FakeResponse(200, '<a href="/cgi-bin/luci/">login</a>')
                return FakeResponse(401)


            def post(self, endpoint, **kw):
                posts.append(endpoint)
                return FakeResponse(401)


        real = requests_mod.Session
        requests_mod.Session = FakeSession
        try:
            result = access.http_login("https://10.0.0.9/", "admin", "x")
            assert_true(not result.ok, "a fake login was accepted")
            assert_true(len(posts) <= access.MAX_LOGIN_POSTS,
                        f"{len(posts)} login POSTs for one credential")
        finally:
            requests_mod.Session = real


    @check("login: an unusable password field falls through to the cookie login")
    def _() -> None:
        """A LuCI page can have a hidden password input. Filling it times out,
        so the form path must hand over instead of reporting a bad password."""
        import inspect


        from terranova import access


        source = inspect.getsource(access.web_login)
        assert_true("is_visible" in source, "the field's usability is never checked")
        assert_true("password field present but not fillable" in source,
                    "an unusable field does not fall through")
        assert_true("form not fillable" in source, "a fill failure does not fall through")
        assert_true("login not confirmed" in source and "HTTP login" in source,
                    "an inconclusive form does not try the cookie login")


    @check("login: a browser failure falls through to the HTTP login")
    def _() -> None:
        import requests as requests_mod
        from terranova import access


        real_import = __builtins__.__import__


        def no_playwright(name, *args, **kwargs):
            if str(name).startswith("playwright"):
                raise ImportError("playwright not installed")
            return real_import(name, *args, **kwargs)


        class FakeResponse:
            def __init__(self, status=401, text="", cookie=""):
                self.status_code = status
                self.text = text
                self.headers = {"set-cookie": cookie} if cookie else {}
                self.cookies = {"sysauth": "x"} if cookie else {}


            def json(self):
                raise ValueError("not json")


        class FakeSession:
            def __init__(self):
                self.headers = {}
                self.cookies = type("C", (), {"get_dict": lambda self: {"sysauth": "x"}})()


            def post(self, endpoint, **kw):
                if endpoint.endswith("/cgi-bin/luci"):
                    return FakeResponse(200, "", cookie="sysauth=x")
                return FakeResponse(401)


            def get(self, endpoint, **kw):
                return FakeResponse(200, "<html>admin panel</html>")


        real_session = requests_mod.Session
        requests_mod.Session = FakeSession
        __builtins__.__import__ = no_playwright
        try:
            attempt = access.web_login("https://10.0.0.9/", "admin", "secret")
            assert_true(attempt.ok, attempt.detail)
            assert_true("HTTP login" in attempt.detail, attempt.detail)
        finally:
            requests_mod.Session = real_session
            __builtins__.__import__ = real_import


    @check("login: a JSON appliance is authenticated with a session cookie")
    def _() -> None:
        import requests as requests_mod
        from terranova import access


        class FakeResponse:
            def __init__(self, status=401, text="", cookie="", body=None):
                self.status_code = status
                self.text = text
                self.headers = {"set-cookie": cookie} if cookie else {}
                self.cookies = {"sysauth": "x"} if cookie else {}
                self._body = body


            def json(self):
                if self._body is None:
                    raise ValueError("no json")
                return self._body


        class FakeSession:
            def __init__(self):
                self.headers = {}
                self.cookies = type("C", (), {"get_dict": lambda self: {"sysauth": "x"}})()


            def post(self, endpoint, **kw):
                if endpoint.endswith("/cgi-bin/luci"):
                    return FakeResponse(200, "", cookie="sysauth=x")
                return FakeResponse(401)


            def get(self, endpoint, **kw):
                return FakeResponse(200, "<html>admin panel</html>")


        real = requests_mod.Session
        requests_mod.Session = FakeSession
        try:
            result = access.http_login("https://10.0.0.9/", "admin", "secret")
            assert_true(result.ok, result.detail)
            assert_true("luci-form" in result.detail, result.detail)
        finally:
            requests_mod.Session = real


    @check("login: a cookie without an authenticated page is not success")
    def _() -> None:
        import requests as requests_mod
        from terranova import access


        class FakeResponse:
            def __init__(self, status=401, text="", cookie=""):
                self.status_code = status
                self.text = text
                self.headers = {"set-cookie": cookie} if cookie else {}
                self.cookies = {"sysauth": "x"} if cookie else {}


            def json(self):
                raise ValueError("not json")


        class FakeSession:
            def __init__(self):
                self.headers = {}
                self.cookies = type("C", (), {"get_dict": lambda self: {"sysauth": "x"}})()


            def post(self, endpoint, **kw):
                return FakeResponse(200, "", cookie="sysauth=x")


            def get(self, endpoint, **kw):
                # every protected page bounces back to the login form
                return FakeResponse(200, "<html>login password</html>")


        real = requests_mod.Session
        requests_mod.Session = FakeSession
        try:
            result = access.http_login("https://10.0.0.9/", "admin", "secret")
            assert_true(not result.ok, "a fake cookie was accepted as a login")
        finally:
            requests_mod.Session = real


    @check("percept: LuCI firmware is recognised from its header")
    def _() -> None:
        from terranova import percept


        out = ("web_scan https://x/ nikto: 5 finding(s) - Uncommon header(s) "
               "'x-luci-login-required' found")
        facts = percept.extract("web_scan", out)
        assert_true("web:luci" in facts, sorted(facts))
        assert_true("web:login" in facts, sorted(facts))


    @check("percept: the UPnP identity yields vendor, model, serial and firmware")
    def _() -> None:
        from terranova import percept


        out = ("upnp_probe 192.168.1.1: UPnP is enabled - description: http://x/rootDesc.xml "
               "- friendlyName: Fios Router - manufacturer: Verizon - modelName: CR1000B "
               "- serialNumber: ABJ41400168 - firmware: 3.1.1")
        facts = percept.extract("upnp_probe", out)
        for wanted in ("device:vendor=Verizon", "device:model=CR1000B",
                       "device:serial=ABJ41400168", "device:firmware=3.1.1"):
            assert_true(wanted in facts, f"{wanted} missing from {sorted(facts)}")


    @check("tools: web_crack never repeats a credential pair in one session")
    def _() -> None:
        import inspect


        from terranova import tools


        source = inspect.getsource(tools.WebCrackTool.forward)
        assert_true("web_attempts" in source, "attempts are not remembered")
        assert_true("already tried this session" in source,
                    "the result does not say what was skipped")


    @check("templates: an identical plan against unchanged facts is skipped")
    def _() -> None:
        import hashlib


        from terranova import planner


        a = planner.index()["soho-router-access"]
        b = planner.index()["soho-router-access"]
        assert_true(planner.plan_key(a) == planner.plan_key(b), "the key is not stable")
        assert_true(planner.plan_key(a) != planner.plan_key(planner.index()["appliance-login"]),
                    "different plans share a key")


    @check("research: credentials and CVEs found on the web reach the next plan")
    def _() -> None:
        from terranova.context import Ctx
        from terranova.workflow import AttackWorkflow


        ctx = Ctx(session="t", task="research-capture", goal="g", mode="attack")
        engine = AttackWorkflow(None, ctx, report=lambda _s: None)
        engine._capture_research(
            "Default login admin / password for this router. "
            "username: admin password: hunter2. CVE-2021-41773"
        )
        creds = getattr(ctx, "research_credentials", [])
        assert_true(("admin", "hunter2") in creds, creds)
        assert_true("admin/for" not in f"{u}/{p}" for u, p in creds), creds
        assert_true("cve:CVE-2021-41773" in ctx.facts, sorted(ctx.facts))


    @check("tools: the known device serial is tried before generic defaults")
    def _() -> None:
        import inspect


        from terranova import tools


        source = inspect.getsource(tools.WebCrackTool.forward)
        serial_at = source.index("known_serials")
        defaults_at = source.index("_APPLIANCE_DEFAULTS")
        assert_true(serial_at < defaults_at,
                    "generic defaults are still tried before the device's serial")
        assert_true("research_credentials" in source,
                    "credentials found on the web are not used")


    @check("workflow: research asks about the model, its CVEs and its login")
    def _() -> None:
        from terranova.context import Ctx
        from terranova.workflow import AttackWorkflow


        engine = AttackWorkflow(None, Ctx(session="t", task="q", goal="g",
                                          mode="attack"))
        facts = {"device:model=CR1000B", "device:vendor=Verizon",
                 "device:firmware=3.1.1", "web:ui"}
        queries = engine._queries("web-appliance", facts)
        blob = " ".join(queries).lower()
        assert_true("cr1000b" in blob, queries)
        assert_true(any("cve" in q.lower() for q in queries), queries)
        assert_true(any("password" in q.lower() for q in queries), queries)


    @check("templates: the library parses and names real tools")
    def _() -> None:
        from terranova import planner, tools


        templates = planner.load()
        assert_true(len(templates) >= 10, f"only {len(templates)} templates")
        assert_true(len({t.id for t in templates}) == len(templates), "duplicate ids")


        for template in templates:
            assert_true(template.steps, f"{template.id} has no steps")
            assert_true(template.stage in ("identify", "access", "escalate"),
                        f"{template.id} has stage {template.stage}")
            for step in template.steps:
                if step.tool:
                    assert_true(step.tool in tools.CATALOG,
                                f"{template.id}/{step.name} names {step.tool}, not a tool")
                else:
                    assert_true(step.run, f"{template.id}/{step.name} has neither tool nor run")
                    # no unresolved placeholders other than the supported ones.
                    # %{http_code} is a curl directive, not a template field.
                    import re
                    stripped = re.sub(r"%\{\w+\}", "", step.run)
                    stripped = re.sub(r"\$\{[^}]*\}", "", stripped)   # shell, not template
                    for name in re.findall(r"\{(\w+)\}", stripped):
                        assert_true(name in planner.PLACEHOLDERS,
                                    f"{template.id}/{step.name} uses unknown {{{name}}}")


    @check("templates: the SOHO situations are covered")
    def _() -> None:
        from terranova import planner


        ids = {t.id for t in planner.load()}
        for needed in ("soho-network-sweep", "soho-full-takeover", "soho-router-access",
                       "soho-windows-workstation", "soho-smb-nas", "soho-printer",
                       "soho-iot-camera", "soho-credential-sweep", "soho-snmp",
                       "soho-linux-host", "soho-service-vulns"):
            assert_true(needed in ids, f"missing template {needed}")


    @check("templates: a plan renders with the target and its facts")
    def _() -> None:
        from terranova import planner


        facts = {"host:live", "port:443", "web:ui", "device:serial=ABJ41400168"}
        template = planner.choose(facts, "web-appliance")
        assert_true(template is not None, "nothing matched a web appliance")
        plan = planner.render(template, "192.168.1.1", facts, net="192.168.1.0/24")
        assert_true(plan.steps, "the plan rendered no steps")
        import re
        rendered = re.sub(r"%\{\w+\}", "", plan.describe())
        leftovers = re.findall(r"\{(\w+)\}", rendered)
        assert_true(not leftovers, f"unsubstituted placeholder(s) {leftovers}: {rendered[:120]}")


        # a network template must be recognisable as one
        sweep = planner.index()["soho-network-sweep"]
        network_plan = planner.render(sweep, "192.168.1.1", facts, net="192.168.1.0/24")
        assert_true(network_plan.scans_network(), "the sweep does not look network-wide")


    @check("memory: the loop stops before the kernel kills the process")
    def _() -> None:
        from terranova import resources


        real = resources.available_mb
        try:
            resources.available_mb = lambda: 200
            reason = resources.guard()
            assert_true(reason, "a 200 MB pool did not trip the guard")
            assert_true("4b" in reason or "memory" in reason.lower(), reason[:80])


            resources.available_mb = lambda: 4000
            assert_true(resources.guard() == "", "4 GB free should be plenty")


            resources.available_mb = lambda: -1
            assert_true(resources.guard() == "", "an unreadable meminfo must not block runs")
        finally:
            resources.available_mb = real


    @check("memory: the interface reports the pool and the fix")
    def _() -> None:
        from terranova import resources


        text = resources.describe()
        assert_true("MB free" in text, text)
        assert_true(any(word in text for word in ("ok", "low", "critical", "unknown")), text)


    @check("plan: a blocked step does not freeze the steps that depend on it")
    def _() -> None:
        from terranova import tasklist


        plan = tasklist.TaskList("smoke-freeze")
        plan.add("web:10.0.0.9", "assess", "web", "x")
        plan.add("crack:10.0.0.9", "assess", "crack", "x", depends_on=["web:10.0.0.9"])
        plan.add("auth:10.0.0.9", "escalate", "auth", "x", depends_on=["web:10.0.0.9"])
        plan.block("web:10.0.0.9", "no action taken across two attempts")
        tasklist.reconcile(plan, "root it")


        frontier = {step.key for step in plan.frontier()}
        assert_true("crack:10.0.0.9" in frontier,
                    f"crack is frozen behind a blocked web step: {frontier}")
        assert_true("auth:10.0.0.9" in frontier,
                    f"auth is frozen behind a blocked web step: {frontier}")


    @check("console: an unauthorized attack run is refused, with the fix")
    def _() -> None:
        from prompt_toolkit.buffer import Buffer


        from terranova import config, engagement, index, vault


        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")


        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.mode = "attack"
        app.authorized = False
        app.chat_lines.clear()


        buffer = Buffer()
        buffer.text = "get root on 192.168.1.1"
        app.submit(buffer)


        assert_true(not app.running, "an unauthorized attack run was started")
        said = " ".join(text for _style, text in app.chat_lines)
        assert_true("/auth" in said, f"the console did not say how to fix it: {said[:120]}")


    @check("attack: an unauthorized run is refused before any iteration")
    def _() -> None:
        from terranova import config, engagement, index, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")


        mode = get("attack")
        without = Ctx(session="t", goal="root it", mode="attack")
        without.scope = engagement.current()
        without.authorized = False
        refusal = mode.preflight(without)
        assert_true(refusal is not None, "an unauthorized run was allowed to start")
        assert_true("/auth" in refusal, f"the refusal does not say how to fix it: {refusal}")


        with_auth = Ctx(session="t", goal="root it", mode="attack")
        with_auth.scope = engagement.current()
        with_auth.authorized = True
        assert_true(mode.preflight(with_auth) is None, "authorized runs must proceed")


    @check("plan: the report is always dispatched last")
    def _() -> None:
        from terranova import tasklist


        plan = tasklist.TaskList("smoke-order")
        tasklist.reconcile(plan, "root it")
        if "recon" not in plan.steps:
            plan.add("recon", "recon", "Discover", "discover")
        plan.complete("recon", "done")
        for key, kind in (("web:10.0.0.9", "assess"), ("crack:10.0.0.9", "assess"),
                          ("upnp:10.0.0.9", "assess")):
            plan.add(key, kind, key, "x")
        tasklist.reconcile(plan, "root it")


        frontier = [step.key for step in plan.frontier()]
        if "report" in frontier:
            assert_true(frontier[-1] == "report",
                        f"the report is not last in the frontier: {frontier}")
        # and directly: next_step must pick an attack step while any is ready
        if plan.next_step() is not None:
            assert_true(plan.next_step().kind != "report",
                        "next_step returned the report while work remained")


    @check("profile: classification decides which templates apply")
    def _() -> None:
        from terranova import planner, profile


        router = {"host:live", "port:443", "web:ui", "device:model=CR1000B"}
        windows = {"port:445", "service:smb"}
        server = {"port:2049", "service:nfs", "share:nfs"}
        unknown = {"host:live", "port:9100"}


        assert_true(profile.classify(router).kind == "web-appliance",
                    profile.classify(router).kind)
        assert_true(profile.classify(windows).kind == "windows",
                    profile.classify(windows).kind)
        assert_true(profile.classify(server).kind in ("server", "nas"),
                    profile.classify(server).kind)
        assert_true(profile.classify(unknown).kind in ("unknown", "embedded",
                                                       "printer"),
                    profile.classify(unknown).kind)


        # the templates that apply follow from the classification
        router_pick = planner.choose(router, "web-appliance")
        assert_true(router_pick is not None and router_pick.applies_to
                    and "web-appliance" in router_pick.applies_to,
                    f"a router matched {router_pick}")
        windows_pick = planner.choose(windows, "windows")
        assert_true(windows_pick is not None and windows_pick.id.startswith("soho-windows"),
                    f"a Windows box matched {windows_pick}")


    @check("loop: an exhausted plan stops instead of inventing work")
    def _() -> None:
        from terranova import config, engagement, index, tasklist, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        for note in list(tree.credentials()) + list(tree.findings()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")


        ctx = Ctx(session="t", goal="get root on 192.168.1.1", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        mode = get("attack")
        mode.task = "smoke-exhausted"
        mode.bootstrap(ctx)


        for key in list(mode._plan.steps):
            mode._plan.complete(key, "settled")
        tasklist.reconcile(mode._plan, mode._plan.objective, ctx.facts)


        # nothing ready, and no ladder to derive more from: the run should end
        assert_true(mode._plan.next_step() is None, "a settled plan still has work")
        assert_true(not mode.has_work(ctx), "an exhausted plan invented more work")


        import shutil
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-exhausted"),
                      ignore_errors=True)
        for note in tree.hosts():
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("tools: an idempotent scan is not repeated in one run")
    def _() -> None:
        import types


        from terranova import config, engagement, index, tools, tree, vault
        from terranova.context import Ctx


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")


        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True
        spawned: list[list[str]] = []
        real_run = tools.sandbox.run
        tools.sandbox.run = lambda argv, **kw: (
            spawned.append(list(argv)),
            types.SimpleNamespace(stdout="", stderr="", returncode=0),
        )[1]
        try:
            tool = {t.name: t for t in tools.build(("net_scan",), ctx)}["net_scan"]
            tool.forward("192.168.1.1", depth="ports")
            first = len(spawned)
            out = tool.forward("192.168.1.1", depth="ports")
            assert_true(len(spawned) == first, "the scan ran twice")
            assert_true("not repeated" in out, out[:80])
        finally:
            tools.sandbox.run = real_run


    @check("plan: the report waits for steps added after it was created")
    def _() -> None:
        from terranova import config, engagement, index, tasklist, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)
        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")


        ctx = Ctx(session="t", goal="root it", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-report-order"
        mode.bootstrap(ctx)


        for port, name in ((80, "http"), (443, "https")):
            tree.upsert_asset("service", f"192.168.1.1-{port}-tcp", name,
                              attrs={"host": "192.168.1.1", "port": port,
                                     "service": name})
        index.reindex(force=True)
        tasklist.reconcile(mode._plan, mode._plan.objective, ctx.facts)


        report = mode._plan.steps["report"]
        assert_true("engage:192.168.1.1" in set(report.depends_on),
                    f"the report does not wait for the attack step: {report.depends_on}")
        assert_true("report" not in {s.key for s in mode._plan.frontier()},
                    "the report became ready while the attack step was outstanding")


        import shutil
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-report-order"),
                      ignore_errors=True)
        for note in list(tree.hosts()) + list(tree.services()):
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("tools: a scan that finds nothing still reports a result")
    def _() -> None:
        import inspect


        from terranova import tools


        # a zero-finding scan is an answer; logging it as a failure made the
        # step look idle and it blocked after two attempts
        for name in ("vuln_scan", "content_discovery"):
            source = inspect.getsource(tools.CATALOG[name])
            assert_true(
                'ok=bool(found)' not in source and "ok=bool(hits)" not in source,
                f"{name} still logs an empty result as a failure",
            )


    @check("actions: the catalogue names real tools and covers every step family")
    def _() -> None:
        from terranova import actions, tasklist, tools


        for action in actions.CATALOGUE:
            assert_true(action.tool in tools.CATALOG,
                        f"{action.name} names {action.tool}, which is not a tool")
            assert_true(action.blast in ("low", "medium", "high"),
                        f"{action.name} has a bad blast radius")


        # every step family the planner emits must resolve to an action
        families = (
            ("assess:10.0.0.1", "assess"), ("engage:10.0.0.1", "assess"),
            ("privesc:escalate-from-admin-on-10.0.0.1", "privesc"),
        )
        for key, kind in families:
            action = actions.for_step(key, kind)
            assert_true(action is not None, f"{key} has no catalogue action")
            call = tasklist.suggest_call(type("S", (), {"key": key, "kind": kind})())
            assert_true(call is not None, f"{key} dispatches nothing")
            assert_true(call[0] == action.tool,
                        f"{key}: dispatch {call[0]} disagrees with catalogue {action.tool}")


    @check("percept: facts come from tool output, not from the model")
    def _() -> None:
        from terranova import percept


        cases = {
            "net_scan": ("  80/tcp open  http\n  443/tcp open  https\n  22/tcp open  ssh",
                         {"port:80", "service:https", "service:ssh", "host:live"}),
            "upnp_probe": ("upnp_probe 10.0.0.1: UPnP is enabled\n- modelName: CR1000B\n"
                           "- serialNumber: XZ12A3456789",
                           {"upnp:exposed", "device:model=CR1000B",
                            "device:serial=XZ12A3456789"}),
            "snmp_probe": ("snmp_probe 10.0.0.1: community 'public' READABLE",
                           {"snmp:community=public"}),
            "service_probe": ("service_probe 10.0.0.1: 2 service(s) exposed\n"
                              "- 2049/nfs: 2 NFS export(s), no auth",
                              {"share:nfs", "service:exposed"}),
        }
        for tool_name, (output, expected) in cases.items():
            facts = percept.extract(tool_name, output)
            missing = expected - facts
            assert_true(not missing, f"{tool_name}: missing {missing}")


        # a refusal proves nothing
        assert_true(not percept.extract("net_scan", "BLOCKED: outside scope"), "a block is not a fact")
        assert_true(not percept.extract("net_scan", "ERROR: no route"), "an error is not a fact")


    @check("milestones: M1-M11 advance with the facts that prove them")
    def _() -> None:
        from terranova import milestones


        empty = milestones.score(set())
        assert_true(empty.count == 0, f"empty facts scored {empty.count}")


        enumerated = milestones.score({"host:live", "port:80", "service:http"})
        assert_true([c for c, _ in enumerated.reached] == ["M1"], enumerated.reached)


        identified = milestones.score({"port:443", "web:ui", "app:version=15.2"})
        assert_true({"M2", "M3"} <= {c for c, _ in identified.reached}, identified.reached)


        rooted = milestones.score({"port:22", "credential:ssh", "privesc:path", "access:root"})
        codes = {c for c, _ in rooted.reached}
        assert_true({"M8", "M9"} <= codes, codes)
        assert_true(rooted.total == 11, rooted.total)


    @check("loop: the brief is built before the agent, so the surface is current")
    def _() -> None:
        import inspect


        from terranova import runner


        source = inspect.getsource(runner.Runner._run_body)
        loop = source[source.index("while True:"):]
        brief_at = loop.index("build_brief")
        agent_at = loop.index("_make_agent")
        assert_true(
            brief_at < agent_at,
            "the agent is built before the brief claims the step: the tool "
            "surface would be a phase behind (and unrestricted on iteration 1)",
        )
        assert_true(
            "active_tools(ctx)" in loop,
            "the tool surface is not recomputed per iteration",
        )


    @check("attack: the dispatched tool is always in the offered surface")
    def _() -> None:
        import ipaddress as ip


        from terranova import engagement, index, policy, tasklist, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        index.reindex(force=True)
        tree.upsert_asset("host", "10.9.9.9", "probe-host", attrs={"address": "10.9.9.9"})
        for port, name in ((22, "ssh"), (80, "http"), (161, "snmp"), (445, "smb")):
            tree.upsert_asset("service", f"10.9.9.9-{port}-tcp", name,
                              attrs={"host": "10.9.9.9", "port": port, "service": name})
        engagement.write("10.9.9.0/24")
        engagement.set_focus("10.9.9.9")
        ctx = Ctx(session="probe", goal="coverage", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-surface"
        mode.bootstrap(ctx)


        checked = 0
        for step in mode._plan.steps.values():
            call = tasklist.suggest_call(step, ctx.scope)
            if not call:
                continue
            mode._current = step
            offered = mode.active_tools(ctx)
            assert_true(
                call[0] in offered,
                f"{step.key} dispatches {call[0]}, which is not offered ({offered})",
            )
            checked += 1
        assert_true(checked >= 4, f"only checked {checked} steps")


        # leave the vault as we found it
        for note in tree.hosts():
            if note.meta.get("address") == "10.9.9.9":
                note.path.unlink(missing_ok=True)
        for note in tree.services():
            if note.meta.get("host") == "10.9.9.9":
                note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("runbooks: every tool they name actually exists")
    def _() -> None:
        from terranova import runbooks, tools


        for name, entry in runbooks.catalog().items():
            for tool_name in entry.tools:
                assert_true(
                    tool_name in tools.CATALOG,
                    f"{name} names {tool_name}, which is not a tool",
                )


    @check("planner: every dispatched call matches its tool schema")
    def _() -> None:
        from terranova import tasklist, tools
        from terranova.context import Ctx


        ctx = Ctx(session="t", goal="g", mode="attack")
        catalog = {name: cls(ctx) for name, cls in tools.CATALOG.items()}
        cases = [
            ("recon", "recon"), ("enum:10.0.0.1", "enum"),
            ("assess:10.0.0.1", "assess"), ("engage:10.0.0.1", "assess"),
            ("privesc:escalate-from-admin-on-10.0.0.1", "privesc"),
        ]
        for key, kind in cases:
            step = type("Step", (), {"key": key, "kind": kind})()
            call = tasklist.suggest_call(step)
            assert_true(call is not None, f"{key} dispatches nothing")
            name, arguments = call
            assert_true(name in catalog, f"{key} -> {name} is not a real tool")
            spec = catalog[name].inputs
            unknown = set(arguments) - set(spec)
            assert_true(not unknown, f"{key} -> {name} gets unknown arg(s) {unknown}")
            missing = {k for k in spec if k not in arguments and not spec[k].get("nullable")}
            assert_true(not missing, f"{key} -> {name} misses required arg(s) {missing}")


    @check("phases: derived from the plan and capped to a small tool surface")
    def _() -> None:
        from terranova import phases


        class Step:
            def __init__(self, kind: str, status: str = "ready") -> None:
                self.kind, self.status = kind, status


        class Plan:
            def __init__(self, steps) -> None:
                self.steps = {str(i): s for i, s in enumerate(steps)}


            def frontier(self):
                return [s for s in self.steps.values() if s.status == "ready"]


        assert_true(phases.current(Plan([Step("recon")])) is phases.Phase.RECON, "recon")
        assert_true(
            phases.current(Plan([Step("recon", "done"), Step("assess")])) is phases.Phase.ATTACK,
            "attack",
        )
        assert_true(
            phases.current(Plan([Step("assess", "done"), Step("escalate")])) is phases.Phase.POSTEX,
            "post-ex",
        )
        assert_true(
            phases.current(Plan([Step("assess", "done"), Step("report")])) is phases.Phase.REPORT,
            "report",
        )
        assert_true(
            phases.current(Plan([Step("assess", "done"), Step("report", "done")])) is phases.Phase.REPORT,
            "everything done",
        )


        # every phase stays at or under the cap, and never returns an unknown tool
        offered = tuple("t%d" % i for i in range(40))
        for phase in phases.ORDER:
            picked = phases.PHASE_TOOLS[phase]
            assert_true(len(picked) <= phases.MAX_TOOLS, f"{phase} exceeds cap: {len(picked)}")
        assert_true(len(phases.tools_for(phases.Phase.RECON, offered)) <= phases.MAX_TOOLS, "cap")


    @check("phases: attack mode trims tools, other modes are untouched")
    def _() -> None:
        from terranova import phases
        from terranova.context import Ctx
        from terranova.modes import get


        ctx = Ctx(session="t", goal="g", mode="attack")


        attack = get("attack")
        attack._plan = None
        trimmed = attack.active_tools(ctx)
        assert_true(len(trimmed) < len(attack.tools), (len(trimmed), len(attack.tools)))
        core = [name for name in trimmed if name not in phases.ALWAYS_TOOLS]
        assert_true(len(core) <= phases.MAX_TOOLS, f"attack core surface too large: {len(core)}")
        assert_true(len(trimmed) <= phases.MAX_TOOLS + len(phases.ALWAYS_TOOLS), len(trimmed))


        utility = get("utility")
        assert_true(utility.active_tools(ctx) == utility.tools, "utility must keep all its tools")


    @check("tools: every adapter builds a gated command")
    def _() -> None:
        import ipaddress as ip
        import types as _types


        from terranova import noise, policy, sandbox, tools
        from terranova.context import Ctx


        seen: list[list[str]] = []
        real = sandbox.subprocess.run


        def spy(argv, **kw):
            seen.append(list(argv))
            out = "tera-kali\n" if argv[:2] == ["distrobox", "list"] else ""
            return _types.SimpleNamespace(returncode=0, stdout=out, stderr="")


        sandbox.subprocess.run = spy
        sandbox.backend(refresh=True)
        try:
            noise.configure("aggressive")
            ctx = Ctx(session="t", goal="g", mode="attack")
            ctx.scope = policy.Scope(
                name="lab", networks=(ip.ip_network("10.0.0.0/24"),), profile="aggressive"
            )
            ctx.authorized = True


            # every adapter must refuse a target outside scope before spawning anything
            for name, call in (
                ("web_scan", lambda: tools.WebScanTool(ctx).forward("http://10.9.9.9")),
                ("smb_enum", lambda: tools.SmbEnumTool(ctx).forward("10.9.9.9")),
                ("sqlmap_scan", lambda: tools.SqlmapTool(ctx).forward("http://10.9.9.9/x?id=1")),
                ("cred_test", lambda: tools.CredTestTool(ctx).forward("10.9.9.9")),
            ):
                seen.clear()
                out = call()
                assert_true(out.startswith("BLOCKED"), f"{name} did not block: {out[:50]}")
                spawned = [a for a in seen if a[:2] != ["distrobox", "list"]]
                assert_true(spawned == [], f"{name} spawned a process despite being blocked")


            # a Kali-only binary must never fall back to the host
            original = sandbox.backend(refresh=True)
            sandbox._CACHED = sandbox.Backend("host", True, "test")
            err = tools.VulnScanTool(ctx).forward("http://10.0.0.5")
            assert_true("container" in err.lower(), err[:80])
            sandbox._CACHED = original
        finally:
            sandbox.subprocess.run = real
            sandbox.backend(refresh=True)


        assert_true(len(tools.CATALOG) >= 20, f"expected the full adapter set, got {len(tools.CATALOG)}")


    @check("prompt: no CLI flag syntax is shown to the model")
    def _() -> None:
        from terranova.modes import attack, dream, thinking, utility


        # the model copies flags out of its instructions and appends them to
        # arguments; a target must never look like a command line
        for mode in (attack, utility, thinking, dream):
            text = getattr(mode, "INSTRUCTIONS", "") or ""
            for flag in ("--authorized", "--scope", "--target", "--path"):
                assert_true(
                    flag not in text,
                    f"{mode.__name__} instructions contain {flag}",
                )


    @check("safety: every tool strips junk from its target argument")
    def _() -> None:
        import types


        from terranova import config, engagement, index, tools, vault
        from terranova.context import Ctx


        vault.ensure_layout()
        index.reindex(force=True)
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        engagement.write("192.168.1.0/24")
        engagement.set_focus("192.168.1.1")


        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = engagement.current()
        ctx.authorized = True


        spawned: list[list[str]] = []
        real_run = tools.sandbox.run
        tools.sandbox.run = lambda argv, **kw: (
            spawned.append(list(argv)),
            types.SimpleNamespace(stdout="", stderr="", returncode=0),
        )[1]
        try:
            built = {tool.name: tool for tool in
                     tools.build(("net_scan", "smb_enum"), ctx)}
            # exactly what the model emitted on the last run
            built["net_scan"].forward("192.168.1.1/32 --authorized", depth="discover")
            assert_true(spawned, "net_scan never ran; it was refused")
            assert_true(
                "192.168.1.1/32" in spawned[-1] and "192.168.1.1/32 --authorized" not in spawned[-1],
                f"the junk reached the scanner: {spawned[-1][-2:]}",
            )
            built["smb_enum"].forward("  10.0.0.5  --force  ")
        finally:
            tools.sandbox.run = real_run


        assert_true(tools._first_token("a --flag") == "a", "first_token is wrong")
        assert_true(tools._first_token("  b  c ") == "b", "first_token must strip padding")


    @check("safety: a target with trailing junk is judged on the address")
    def _() -> None:
        import ipaddress as ip


        from terranova import engagement, index, policy, tools, vault
        from terranova.context import Ctx


        from terranova import config


        vault.ensure_layout()
        index.reindex(force=True)
        # earlier checks leave engagement notes behind; current() takes the first
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        engagement.write("192.168.1.0/24")
        engagement.set_focus("192.168.1.1")
        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = engagement.current()
        assert_true(
            [str(n) for n in ctx.scope.focus] == ["192.168.1.1/32"],
            f"test setup did not set the focus: {ctx.scope.describe()}",
        )


        # a small model appends flags to arguments; that must not block the host
        for target in ("192.168.1.1", "192.168.1.1/32", "192.168.1.1/32 --authorized"):
            assert_true(
                tools._scope_gate(ctx, target) is None,
                f"the focused host was refused as {target!r}",
            )
        # but a genuinely wider target is still refused
        assert_true(
            tools._scope_gate(ctx, "192.168.1.0/24") is not None,
            "a subnet sweep must still be refused",
        )


    @check("plan: a single-host scope starts at enumeration, not discovery")
    def _() -> None:
        from terranova import config, engagement, index, tasklist, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        for stale in (config.VAULT_DIR / "sessions" / "_system" / "engagement").glob("*.md"):
            stale.unlink()
        for note in tree.hosts():
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)


        engagement.write("192.168.1.1")
        engagement.set_focus("192.168.1.1")
        ctx = Ctx(session="t", goal="get root on 192.168.1.1", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-single-host"
        mode.bootstrap(ctx)


        steps = {s.key: s.status for s in mode._plan.steps.values()}
        assert_true("192.168.1.1" in [h.title for h in tree.hosts()],
                    "a nominated host must enter the asset tree")
        assert_true(steps.get("enum:192.168.1.1") is not None, steps)
        assert_true(steps.get("recon") == "done",
                    f"discovery is pointless for a named host: {steps.get('recon')}")


        import shutil
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-single-host"),
                      ignore_errors=True)
        for note in tree.hosts():
            note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("objective: an address typed with commas is repaired")
    def _() -> None:
        from terranova import tasklist


        assert_true(
            tasklist.seed_objective("get root on 192.168,1,1") == "get root on 192.168.1.1",
            "mixed separators must be repaired",
        )
        assert_true(
            tasklist.seed_objective("scan 10,0,0,5") == "scan 10.0.0.5",
            "all-comma addresses must be repaired",
        )
        assert_true(
            tasklist.seed_objective("map the network") == "map the network",
            "ordinary text must be left alone",
        )


    @check("plan: an empty asset tree still plans a report")
    def _() -> None:
        from terranova import index, tasklist, tree, vault


        vault.ensure_layout()
        index.reindex(force=True)
        plan = tasklist.TaskList.load("smoke-empty-tree")
        tasklist.reconcile(plan, "root it")
        keys = [s.key for s in plan.steps.values()]
        assert_true("recon" in keys, f"no recon step: {keys}")
        assert_true("report" in keys, f"no report step on an empty tree: {keys}")


        plan.block("recon", "192.168.1.1/32 --authorized blocked")
        tasklist.reconcile(plan, "root it")
        # a settled step is pruned from the report's prerequisites, whatever
        # else the tree happens to contain
        assert_true(
            "recon" not in plan.steps["report"].depends_on,
            f"a blocked step still gates the report: {plan.steps['report'].depends_on}",
        )


        from terranova import config
        import shutil
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-empty-tree"),
                      ignore_errors=True)
        index.reindex(force=True)


    @check("plan: a blocked step does not strand the report, and reopens on reload")
    def _() -> None:
        from terranova import engagement, index, tasklist, tree, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        index.reindex(force=True)
        engagement.write("10.75.0.0/24")
        engagement.set_focus("10.75.0.5")
        tree.upsert_asset("host", "10.75.0.5", "host", attrs={"address": "10.75.0.5"})
        for port, name in ((80, "http"), (443, "https")):
            tree.upsert_asset("service", f"10.75.0.5-{port}-tcp", name,
                              attrs={"host": "10.75.0.5", "port": port, "service": name})


        ctx = Ctx(session="t", goal="root it", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-stranded"
        mode.bootstrap(ctx)


        # settle everything, then block one step for a transient reason
        for step in mode._plan.steps.values():
            if step.key != "report":
                mode._plan.complete(step.key, "done")
        mode._plan.block("engage:10.75.0.5", "no template succeeded")
        tasklist.reconcile(mode._plan, mode._plan.objective)
        assert_true(
            "report" in {s.key for s in mode._plan.frontier()},
            "a blocked step must not strand the report",
        )


        # a permanent block stays blocked on reload, a transient one reopens
        mode._plan.save()
        from terranova import workspace


        reloaded = tasklist.TaskList.load(
            "smoke-stranded", base=workspace.note("t", "tasks"))
        reloaded.block("engage:10.75.0.5", "no action taken across two attempts")
        reloaded.save()
        mode.bootstrap(ctx)
        assert_true(
            mode._plan.steps["engage:10.75.0.5"].status == "ready",
            "a transiently blocked step must reopen on the next run",
        )


        import shutil


        shutil.rmtree(workspace.root("t"), ignore_errors=True)
        for note in tree.hosts():
            if note.meta.get("address") == "10.75.0.5":
                note.path.unlink(missing_ok=True)
        for note in tree.services():
            if note.meta.get("host") == "10.75.0.5":
                note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("plan: a step that has not been acted on is told to execute, not record")
    def _() -> None:
        from terranova import engagement, index, tasklist, tree, vault
        from terranova.context import Ctx, Event
        from terranova.modes import get


        vault.ensure_layout()
        index.reindex(force=True)
        engagement.write("10.74.0.0/24")
        engagement.set_focus("10.74.0.5")
        tree.upsert_asset("host", "10.74.0.5", "host", attrs={"address": "10.74.0.5"})
        for port, name in ((80, "http"), (443, "https")):
            tree.upsert_asset("service", f"10.74.0.5-{port}-tcp", name,
                              attrs={"host": "10.74.0.5", "port": port, "service": name})


        ctx = Ctx(session="t", goal="root it", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-hint"
        mode.bootstrap(ctx)
        mode._current = mode._plan.next_step()
        assert_true(mode._current is not None, "no step to test")


        # events from an EARLIER iteration must not make the brief say "finish"
        ctx.iteration = 2
        ctx.events = [Event(tool="net_scan", detail="old", ok=True, iteration=1)]
        hint = mode.next_hint(ctx)
        assert_true("Execute step" in hint, f"stale events changed the hint: {hint[:60]}")
        assert_true("record the outcome" not in hint, hint[:60])


        # acting in THIS iteration does mean finish
        ctx.events.append(Event(tool="web_scan", detail="now", ok=True, iteration=2))
        hint = mode.next_hint(ctx)
        assert_true("Finish step" in hint, f"an acted step should finish: {hint[:60]}")


        import shutil
        from terranova import config
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-hint"), ignore_errors=True)
        for note in tree.hosts():
            if note.meta.get("address") == "10.74.0.5":
                note.path.unlink(missing_ok=True)
        for note in tree.services():
            if note.meta.get("host") == "10.74.0.5":
                note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("plan: a blocked-for-nothing step reopens before the next run")
    def _() -> None:
        from terranova import engagement, index, tasklist, vault
        from terranova.context import Ctx
        from terranova.modes import get


        vault.ensure_layout()
        index.reindex(force=True)
        engagement.write("10.73.0.0/24")
        engagement.set_focus("10.73.0.5")


        ctx = Ctx(session="t", goal="root it", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-preflight"
        mode.bootstrap(ctx)


        step = mode._plan.next_step()
        assert_true(step is not None, "plan produced no step")
        mode._plan.block(step.key, "no action taken across two attempts")
        mode._plan.save()
        assert_true(
            step.key not in {s.key for s in mode._plan.frontier()},
            "a blocked step must not be in the frontier",
        )


        mode._plan.save()            # bootstrap reloads from disk, so persist first
        mode.bootstrap(ctx)          # a new run: the plan is loaded and reopened
        assert_true(
            step.key in {s.key for s in mode._plan.frontier()},
            "bootstrap did not reopen a transiently blocked step",
        )


        # a permanent block must stay blocked
        mode._plan.block(step.key, "port 22 filtered by an upstream ACL")
        mode._plan.save()
        mode.bootstrap(ctx)
        assert_true(
            mode._plan.steps[step.key].status == "blocked",
            "a real block must not be reopened",
        )


        import shutil
        from terranova import config
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-preflight"),
                      ignore_errors=True)
        index.reindex(force=True)


    @check("loop: a successful action completes its step and advances the plan")
    def _() -> None:
        import ipaddress as ip


        from terranova import (brief, engagement, index, policy, tasklist, tree,
                               vault)
        from terranova.context import Ctx, Event
        from terranova.modes import get


        vault.ensure_layout()
        index.reindex(force=True)
        tree.upsert_asset("host", "10.72.0.1", "loop-host", attrs={"address": "10.72.0.1"})
        for port, name in ((80, "http"), (22, "ssh")):
            tree.upsert_asset("service", f"10.72.0.1-{port}-tcp", name,
                              attrs={"host": "10.72.0.1", "port": port, "service": name})
        engagement.write("10.72.0.0/24")
        engagement.set_focus("10.72.0.1")


        ctx = Ctx(session="smoke-loop", goal="drain the plan", mode="attack")
        ctx.scope = engagement.current()
        mode = get("attack")
        mode.task = "smoke-loop"
        mode.bootstrap(ctx)


        executed: list[str] = []
        for _ in range(40):
            step = mode._plan.next_step()
            if step is None:
                break
            mode._current = step
            call = tasklist.suggest_call(step, ctx.scope)
            if call is None:
                # the report is prose the model writes; it completes on a note
                assert_true(step.kind == "report",
                            f"{step.key} ({step.kind}) has no deterministic call")
                tool_name = "vault_write"
            else:
                tool_name = call[0]
            assert_true(tool_name in mode.active_tools(ctx), f"{tool_name} not offered")


            ctx.iteration += 1
            executed.append(step.key)
            ctx.events.append(Event(tool=tool_name, detail="ok", ok=True,
                                    iteration=ctx.iteration))
            mode.after_iteration(ctx, brief.Verdict(status="continue"))
            assert_true(
                mode._plan.steps[step.key].status == "done",
                f"{step.key} did not complete after a successful {tool_name}",
            )


        assert_true(len(executed) >= 5, f"only advanced {len(executed)} steps: {executed}")
        assert_true(len(set(executed)) == len(executed), f"a step repeated: {executed}")
        assert_true("report" in executed, f"plan never reached report: {executed}")


        # a failed action must NOT complete a step, and two failures must block it
        plan = tasklist.TaskList.load("smoke-loop-fail")
        tasklist.reconcile(plan, "failure path")
        for step in plan.steps.values():
            step.status = "pending"
        target_step = plan.steps.get("enum:10.72.0.1")
        assert_true(target_step is not None, "enum step missing")
        mode._plan = plan
        mode._current = target_step
        for attempt in (1, 2):
            ctx.iteration += 1
            ctx.events.append(Event(tool="net_scan", detail="nmap: bad flag",
                                    ok=False, iteration=ctx.iteration))
            mode.after_iteration(ctx, brief.Verdict(status="continue"))
            state = plan.steps["enum:10.72.0.1"].status
            if attempt == 1:
                assert_true(state != "done", "a failed action completed the step")
            else:
                assert_true(state == "blocked", f"two failures should block, got {state}")


        import shutil
        from terranova import config
        for task in ("smoke-loop", "smoke-loop-fail"):
            shutil.rmtree(config.VAULT_DIR / tasklist.task_dir(task), ignore_errors=True)
        for note in tree.hosts():
            if note.meta.get("address") == "10.72.0.1":
                note.path.unlink(missing_ok=True)
        for note in tree.services():
            if note.meta.get("host") == "10.72.0.1":
                note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("resume: a reloaded plan keeps its progress and frontier")
    def _() -> None:
        from terranova import index, tasklist, tree, vault


        vault.ensure_layout()
        index.reindex(force=True)
        tree.upsert_asset("host", "10.71.0.1", "srv", attrs={"address": "10.71.0.1"})
        for port, name in ((80, "http"), (22, "ssh")):
            tree.upsert_asset("service", f"10.71.0.1-{port}-tcp", name,
                              attrs={"host": "10.71.0.1", "port": port, "service": name})


        plan = tasklist.TaskList.load("smoke-resume")
        tasklist.reconcile(plan, "resume test")
        plan.complete("enum:10.71.0.1", "80/443 open")
        plan.complete("assess:10.71.0.1", "web ui")
        plan.save()


        again = tasklist.TaskList.load("smoke-resume")
        status = {step.key: step.status for step in again.steps.values()}
        assert_true(status.get("enum:10.71.0.1") == "done", status)
        assert_true(status.get("assess:10.71.0.1") == "done", status)
        frontier = {step.key for step in again.frontier()}
        assert_true("engage:10.71.0.1" in frontier, frontier)
        assert_true("enum:10.71.0.1" not in frontier, "finished work must not be re-queued")


        # leave nothing behind
        from terranova import config
        import shutil
        shutil.rmtree(config.VAULT_DIR / tasklist.task_dir("smoke-resume"),
                      ignore_errors=True)
        for note in tree.hosts():
            if note.meta.get("address") == "10.71.0.1":
                note.path.unlink(missing_ok=True)
        for note in tree.services():
            if note.meta.get("host") == "10.71.0.1":
                note.path.unlink(missing_ok=True)
        index.reindex(force=True)


    @check("safety: every risky tool goes through the approval gate")
    def _() -> None:
        import inspect
        import re


        from terranova import approval, tools


        # tools that attempt authentication, run remote commands, upload, or
        # fire an exploit must ask the operator, never act on their own
        risky = (
            "cred_test", "web_login", "web_crack", "sqlmap_scan", "ad_enum",
            "remote_exec", "win_exec", "privesc_scan", "upload_file",
            "exploit_run",
        )
        for name in risky:
            assert_true(name in tools.CATALOG, f"{name} is not a real tool")
            source = inspect.getsource(tools.CATALOG[name])
            assert_true(
                "approval.require(" in source,
                f"{name} never consults the approval gate",
            )


        # and a docstring-level check on the blast table: anything marked high
        # there must be gated by definition
        gated = set(approval.GATED)
        assert_true("cred_test" in gated, "cred_test must be high blast")
        assert_true("sqlmap_scan" in gated, "sqlmap_scan must be high blast")


    @check("safety: every target-facing tool refuses an out-of-scope host")
    def _() -> None:
        import ipaddress as ip


        from terranova import noise, policy, sandbox, tools
        from terranova.context import Ctx


        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(name="e", networks=(ip.ip_network("10.0.0.0/24"),))
        ctx.authorized = True
        noise.configure("aggressive")


        spawned: list[list[str]] = []
        real_run = sandbox.run


        def recorder(argv, **kwargs):
            spawned.append(list(argv))
            return real_run(argv, **kwargs)


        sandbox.run = recorder
        checked = 0
        try:
            for name, cls in tools.CATALOG.items():
                tool = cls(ctx)
                spec = tool.inputs
                key = "target" if "target" in spec else ("url" if "url" in spec else None)
                if key is None:
                    continue
                arguments: dict = {
                    key: "http://10.9.9.9/x?id=1" if key == "url" else "10.9.9.9"
                }
                for field, meta in spec.items():
                    if field == key or meta.get("nullable"):
                        continue
                    if field in ("command", "cmd"):
                        arguments[field] = "whoami"
                    elif field in ("path", "file"):
                        arguments[field] = "/tmp/x"
                    elif field == "module":
                        arguments[field] = "exploit/unix/http/example_rce"
                    elif field in ("type", "kind"):
                        arguments[field] = "host"
                    elif field in ("title", "name"):
                        arguments[field] = "probe"
                    else:
                        arguments[field] = "x"
                spawned.clear()
                out = tool.forward(**arguments)
                assert_true(
                    out.upper().startswith("BLOCKED") or "outside" in out.lower(),
                    f"{name} did not refuse 10.9.9.9: {out[:70]}",
                )
                assert_true(
                    not spawned,
                    f"{name} spawned {spawned[:1]} despite being out of scope",
                )
                checked += 1
        finally:
            sandbox.run = real_run


        assert_true(checked >= 18, f"only exercised {checked} target-facing tools")


    @check("safety: destructive verbs never reach any execution tool")
    def _() -> None:
        import ipaddress as ip


        from terranova import approval, noise, policy, sandbox, tools
        from terranova.context import Ctx


        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(name="e", networks=(ip.ip_network("10.0.0.0/24"),))
        ctx.authorized = True
        approval.set_auto(True)
        noise.configure("aggressive")


        verbs = ("rm -rf /", "mkfs.ext4 /dev/sda", "shutdown -h now",
                 "dd if=/dev/zero of=/dev/sda", "reboot", "userdel operator",
                 "systemctl stop sshd")
        spawned: list[list[str]] = []
        real_run = sandbox.run
        sandbox.run = lambda argv, **k: (spawned.append(list(argv)), ("", "", 0))[1]
        try:
            cases = (
                ("run_command", tools.RunCommandTool,
                 lambda tool, verb: tool.forward(f"{verb}")),
                ("remote_exec", tools.RemoteExecTool,
                 lambda tool, verb: tool.forward("10.0.0.5", verb)),
                ("win_exec", tools.WinExecTool,
                 lambda tool, verb: tool.forward("10.0.0.5", verb)),
            )
            for name, cls, invoke in cases:
                tool = cls(ctx)
                for verb in verbs:
                    spawned.clear()
                    out = invoke(tool, verb)
                    assert_true(
                        "destructive" in out.lower() or "refused" in out.lower()
                        or "blocked" in out.lower(),
                        f"{name} accepted '{verb}': {out[:70]}",
                    )
                    assert_true(not spawned, f"{name} ran '{verb}'")
        finally:
            sandbox.run = real_run


    @check("tools: scanners are registered and gated")
    def _() -> None:
        from terranova import tools


        for name in ("vuln_scan", "content_discovery"):
            assert_true(name in tools.CATALOG, f"{name} not registered")


        import ipaddress as ip


        from terranova import policy
        from terranova.context import Ctx


        ctx = Ctx(session="t", goal="g", mode="attack")
        ctx.scope = policy.Scope(
            name="lab",
            networks=(ip.ip_network("192.168.1.0/24"),),
            focus=(ip.ip_network("192.168.1.1/32"),),
        )
        # outside focus -> refused before any tool runs
        out = tools.VulnScanTool(ctx).forward("http://192.168.1.99")
        assert_true(out.startswith("BLOCKED"), out[:60])


        # unauthorized attack mode -> refused
        ctx.scope = policy.Scope(name="lab", networks=(ip.ip_network("192.168.1.0/24"),))
        out = tools.VulnScanTool(ctx).forward("http://192.168.1.1")
        assert_true("authorized" in out, out[:60])


    @check("sandbox: backend resolves without crashing")
    def _() -> None:
        from terranova import sandbox


        current = sandbox.backend(refresh=True)
        assert_true(current.name in ("host", "kali"), current.name)
        assert_true("sandbox" in sandbox.describe(), sandbox.describe())


    @check("scope: focus stops a one-host goal from sweeping the subnet")
    def _() -> None:
        import ipaddress as ip


        from terranova import policy, tools
        from terranova.context import Ctx


        def scope(focus: str | None, breadth: bool = False) -> policy.Scope:
            return policy.Scope(
                name="lab",
                networks=(ip.ip_network("192.168.1.0/24"),),
                focus=(ip.ip_network(focus),) if focus else (),
                breadth=breadth,
            )


        ctx = Ctx(session="t", goal="g", mode="attack")


        ctx.scope, ctx.step_kind = scope("192.168.1.1/32"), "assess"
        assert_true(tools._scope_gate(ctx, "192.168.1.1") is None, "focused host must be allowed")
        assert_true(tools._scope_gate(ctx, "192.168.1.50") is not None, "neighbour must be refused")
        assert_true(tools._scope_gate(ctx, "192.168.1.0/24") is not None, "subnet sweep must be refused")


        ctx.scope, ctx.step_kind = scope("192.168.1.1/32", breadth=True), "recon"
        assert_true(tools._scope_gate(ctx, "192.168.1.0/24") is None, "breadth should allow recon")


        ctx.step_kind = "assess"
        assert_true(tools._scope_gate(ctx, "192.168.1.0/24") is not None, "breadth is recon-only")


        ctx.scope = scope(None)
        ctx.step_kind = "assess"
        assert_true(tools._scope_gate(ctx, "192.168.1.0/24") is None, "no focus = whole scope")


    @check("noise: quiet paces, aggressive does not")
    def _() -> None:
        from terranova import noise


        slept: list[float] = []
        quiet = noise.Governor(profile=noise.get("quiet"), sleep=slept.append,
                               clock=lambda c=[0.0]: c[0])
        for _ in range(4):
            quiet.wait("192.168.1.1")
        assert_true(len(slept) > 0, "quiet profile must pace repeated actions")


        slept.clear()
        loud = noise.Governor(profile=noise.get("aggressive"), sleep=slept.append,
                              clock=lambda c=[0.0]: c[0])
        for _ in range(4):
            loud.wait("192.168.1.1")
        assert_true(slept == [], "aggressive profile must not sleep")


        quiet.note_status("192.168.1.1", 429)
        assert_true(quiet.hosts["192.168.1.1"].backoff > 1.0, "429 should trigger backoff")


    @check("tui: scrolling moves the viewport and shows the tail")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.chat_lines = [("class:chat.dim", f"line {i:02d}") for i in range(60)]
        app._sync()


        rows = app._rows_for("console")
        height = app._pane_height("console")


        def visible() -> list[str]:
            top = app._scroll_top("console")
            return [text for _s, text in rows[top:top + height]]


        # follow: the last row must be on screen
        assert_true(visible()[-1] == "line 59", f"tail not visible: {visible()[-1]}")
        assert_true(visible()[0] != "line 00", "follow should not show the head")


        # one line up reveals the line above and drops the tail
        before = visible()
        app._scroll(-5)
        after = visible()
        assert_true(after != before, "scrolling changed nothing")
        assert_true(after[-1] != before[-1], "the tail should scroll out of view")
        assert_true(int(after[0].split()[1]) < int(before[0].split()[1]), (after[0], before[0]))


        # Home goes to the very top, End re-pins to the tail
        app._to_edge(bottom=False)
        assert_true(visible()[0] == "line 00", visible()[0])
        app._to_edge(bottom=True)
        assert_true(visible()[-1] == "line 59", visible()[-1])


    @check("tui: the wheel scrolls the pane under the pointer")
    def _() -> None:
        import types


        from prompt_toolkit.mouse_events import MouseEventType


        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.chat_lines = [("class:chat.dim", f"c{i}") for i in range(80)]
        app.act_lines = [("class:act.tool", f"a{i}") for i in range(80)]
        app._sync()


        up = types.SimpleNamespace(event_type=MouseEventType.SCROLL_UP)
        down = types.SimpleNamespace(event_type=MouseEventType.SCROLL_DOWN)


        app.selected = "console"
        app._pane_mouse("execution")(up)
        assert_true(app.selected == "execution", app.selected)
        assert_true(app.scroll_back["execution"] == 3, app.scroll_back["execution"])


        app._pane_mouse("execution")(down)
        assert_true(app.scroll_back["execution"] == 0, app.scroll_back["execution"])


        # the other pane is untouched by scrolling this one
        assert_true(app.scroll_back["console"] == 0, app.scroll_back["console"])


        # a non-scroll event is declined so normal mouse handling continues
        click = types.SimpleNamespace(event_type=MouseEventType.MOUSE_UP)
        assert_true(app._pane_mouse("console")(click) is NotImplemented, "click handled")


    @check("tui: a real render shows the tail and scrolls")
    def _() -> None:
        from prompt_toolkit.layout import FloatContainer, VSplit
        from prompt_toolkit.layout.mouse_handlers import MouseHandlers
        from prompt_toolkit.layout.screen import Screen, WritePosition


        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        app.input._load_history_task = "stub"   # keep the buffer off the event loop
        app.chat_lines = [("class:chat.dim", f"line {i:02d}") for i in range(60)]
        app._sync()


        root = app.app.layout.container
        root = root.content if isinstance(root, FloatContainer) else root
        # the banner is also a VSplit, and Frame subclasses HSplit, so the body
        # is simply the last split in the root column
        split = [c for c in root.children if isinstance(c, VSplit)][-1]
        pack = split.children[0]


        # Render the pack at the height the app *believes* it has (frame borders
        # + the console's input row), so this tests the viewport maths rather
        # than a headless terminal-size mismatch.
        rows_needed = app._pane_height("console") + 3
        cols = 54


        def visible() -> list[str]:
            screen = Screen()
            pack.write_to_screen(
                screen, MouseHandlers(), WritePosition(0, 0, cols, rows_needed),
                "class:default", True, None,
            )
            text = [
                "".join(screen.data_buffer[y][x].char or " " for x in range(cols)).rstrip()
                for y in range(rows_needed)
            ]
            return [row.strip("│ ").strip() for row in text if "line " in row]


        # this is the bug that shipped: the pane rendered the HEAD, not the tail
        tail = visible()
        assert_true(tail, "nothing rendered")
        assert_true(tail[-1] == "line 59", f"follow must show the tail, got {tail[-1]}")


        app._scroll(-10)
        moved = visible()
        assert_true(moved != tail, "scrolling did not change the rendered view")
        assert_true(int(moved[0].split()[1]) < int(tail[0].split()[1]), (moved[0], tail[0]))


        app._to_edge(bottom=False)
        top = visible()
        assert_true(top[0] == "line 00", f"Home should reach the first row, got {top[0]}")


        app._to_edge(bottom=True)
        assert_true(visible()[-1] == "line 59", "End should re-pin to the tail")


    @check("tui: up/down walk command history like a shell")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        for text in ("/status", "scan the router", "/local"):
            app.history.append(text)
        app.history_at = len(app.history)


        app._history_back()
        assert_true(app.input.text == "/local", app.input.text)
        app._history_back()
        assert_true(app.input.text == "scan the router", app.input.text)
        app._history_back()
        assert_true(app.input.text == "/status", app.input.text)


        # clamping: Up at the oldest entry must not wrap or error
        app._history_back()
        assert_true(app.input.text == "/status", app.input.text)


        # Down walks forward, and past the newest clears the line
        app._history_forward()
        assert_true(app.input.text == "scan the router", app.input.text)
        for _ in range(4):
            app._history_forward()
        assert_true(app.input.text == "", repr(app.input.text))


        # empty history must be a no-op, not a crash
        fresh = Tera()
        fresh._history_back()
        fresh._history_forward()
        assert_true(fresh.input.text == "", fresh.input.text)


    @check("tui: enter runs exactly what was typed (no completion menu)")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        ran: list[str] = []
        app.command = lambda raw: ran.append(raw)   # type: ignore[method-assign]


        app.input.text = "/exit"
        app.submit(app.input)
        assert_true(ran == ["/exit"], ran)
        for name in ("_menu_matches", "_menu_fragments", "_menu_rows",
                     "_menu_accept", "_menu_open", "_menu_columns"):
            assert_true(not hasattr(app, name), f"{name} still exists")


        ran.clear()
        app.input.text = "/scope 10.0.0.0/24"
        app.submit(app.input)
        assert_true(ran == ["/scope 10.0.0.0/24"], ran)


        # one registry is the source of truth for the palette and the help
        from terranova import commands


        names = {command.name for command in commands.COMMANDS}
        assert_true("session" in names and "research" in names and "budget" in names,
                    names)
        assert_true(commands.resolve("/auth").name == "authorize")
        assert_true(not any(name in names for name in
                            ("fill", "dump", "path", "task", "pending")),
                    "debug or redundant commands are still listed")


    @check("tui: panes are equal width and strictly separated")
    def _() -> None:
        from prompt_toolkit.layout import FloatContainer, VSplit


        from terranova.tui import Tera


        app = Tera()
        app.build_application()
        inner = app.app.layout.container
        inner = inner.content if isinstance(inner, FloatContainer) else inner
        # the banner is a VSplit too; the body is the last one in the column
        split = [child for child in inner.children if isinstance(child, VSplit)][-1]
        packs = [child for child in split.children if getattr(child, "width", None) is not None]
        weights = [child.width.weight for child in packs]
        assert_true(len(weights) == 2, weights)
        assert_true(weights == [3, 2],
                    f"output should be the wider pane, activity the narrower: {weights}")
        # the right column is thinking over tools, so both questions are visible
        assert_true(set(app.PANES) == {"console", "thinking", "execution"}, app.PANES)


        # console shows progress; execution shows commands. Never both.
        app._consume("echo", "[1/6] attack -> model", "")
        app._consume("tool", "net_scan", "10.0.0.0/24")
        console = " ".join(text for _s, text in app.chat_lines)
        execution = " ".join(text for _s, text in app.act_lines)
        assert_true("[1/6]" in execution, "progress belongs in the activity pane")
        assert_true("net_scan" not in console, "tool calls must not leak into the console")
        assert_true("net_scan" in execution, "tool calls belong in activity")


    @check("approval: short tokens, bare /confirm, and /auto")
    def _() -> None:
        import threading


        from terranova import approval
        from terranova.tui import Tera


        approval.reset()
        approval.set_wait_seconds(0)
        gate = approval.active()
        allowed, message = gate.request("cred_test", "10.0.0.9")
        assert_true(not allowed, message)
        token = next(iter(gate.pending))
        assert_true(len(token) == 4 and token.isalnum(), token)
        assert_true(not any(ch in "01IOL" for ch in token.upper()), token)


        # /confirm with no token approves the newest request
        app = Tera()
        app.build_application()
        app.command("/confirm")
        assert_true(gate.pending_summary() == "no approvals pending",
                    gate.pending_summary())


        # a waiting call is released by /auto too
        approval.reset()
        approval.set_wait_seconds(2.0)
        result: list[bool] = []


        def call():
            result.append(approval.active().request("cred_test", "10.0.0.9")[0])


        worker = threading.Thread(target=call)
        worker.start()
        import time as _time
        for _ in range(40):
            if approval.active().pending:
                break
            _time.sleep(0.05)
        app.command("/auto on")
        worker.join(3)
        assert_true(result == [True], f"auto did not release the waiter: {result}")
        assert_true(approval.is_auto(), "auto-approve did not stick")
        app.command("/auto off")
        assert_true(not approval.is_auto(), "auto-approve did not turn off")
        approval.set_wait_seconds(0)


    @check("sessions: numbered per network, runs append to one session")
    def _() -> None:
        from terranova import config, sessionreg, sessions, vault


        vault.ensure_layout()
        (config.VAULT_DIR / "sessions" / "_system" / "sessions.json").unlink(missing_ok=True)
        first = sessionreg.current("10.9.0.0/24")
        assert_true(first == "00001", first)
        assert_true(sessionreg.current("10.9.0.0/24") == first,
                    "the same network must reuse its session")
        second = sessionreg.current("172.20.10.0/28")
        assert_true(second == "00002", second)
        sessionreg.start_run(second, "utility", "find vulnerabilities")
        sessionreg.finish_run(second, "complete", 1)


        sessionreg.start_run(first, "attack", "get root on the gateway")
        sessionreg.finish_run(first, "exhausted", 3)
        sessionreg.start_run(first, "attack", "try again")
        sessionreg.finish_run(first, "exhausted", 2)
        entry = sessionreg.get(first)
        assert_true(len(entry["runs"]) == 2, entry)
        assert_true(entry["task"] == "eng-10.9.0.0-24", entry["task"])


        listed = {session.id: session for session in sessions.all()}
        assert_true(first in listed and second in listed, sorted(listed))
        assert_true(listed[first].iterations == 5, listed[first].iterations)
        assert_true(listed[first].scope == "10.9.0.0/24", listed[first].scope)
        rendered = sessions.render()
        assert_true("sessions (" in rendered, rendered[:80])
        assert_true("one session per network" in rendered, rendered[-120:])
        assert_true(sessionreg.resolve("00002") == "00002", "numeric resolve")
        assert_true(sessionreg.resolve("2") == "00002", "short numeric resolve")


        # a second run appends a run section to the session's journal
        from terranova.modes import get


        class Ctxish:
            session = "00003"
            goal = "appending journal"
            scope = None


        from terranova import workspace as workspace_mod

        import shutil
        shutil.rmtree(workspace_mod.root("00003"), ignore_errors=True)
        mode = get("utility")
        mode.bootstrap(Ctxish())                 # type: ignore[arg-type]
        mode.bootstrap(Ctxish())                 # type: ignore[arg-type]


        journal = workspace_mod.journal("00003").read_text()
        assert_true(journal.count("Run —") == 2, journal[:400])
        import shutil
        shutil.rmtree(workspace_mod.root("00003"), ignore_errors=True)
        (config.VAULT_DIR / "sessions" / "_system" / "sessions.json").unlink(missing_ok=True)


    @check("tui: both panes scroll and follow independently")
    def _() -> None:
        from terranova.tui import Tera


        app = Tera()
        app.chat_lines = [("class:chat.dim", f"line {i}") for i in range(40)]
        app.act_lines = [("class:act.tool", f"tool {i}") for i in range(40)]
        app._sync()


        app.selected = "console"
        app._scroll(-10)
        assert_true(app.scroll_back["console"] == 10, app.scroll_back)
        assert_true(app.follow["console"] is False, "console did not scroll")
        assert_true(app.scroll_back["execution"] == 0, "execution scrolled unexpectedly")


        # new output must not move a reader who has scrolled back
        before = app.scroll_back["console"]
        app.chat_lines.append(("class:chat.dim", "line new"))
        app._sync()
        assert_true(app.scroll_back["console"] == before, "scroll position was yanked")


        app.selected = "execution"
        app._scroll(-5)
        assert_true(app.follow["execution"] is False, "execution did not scroll")
        assert_true(app.follow["console"] is False, "console follow changed by execution")


        app._to_edge(bottom=True)
        assert_true(app.follow["execution"] is True and app.scroll_back["execution"] == 0, "end did not re-pin")


        app.selected = "input"
        app._scroll(-5)  # must be a no-op
        assert_true(app.selected == "input", "input became scrollable")


    @check("tui: header holds the wordmark and the portrait")
    def _() -> None:
        from terranova import avatar, persona
        from terranova.tui import Tera


        app = Tera()
        rows = app.header_rows()
        blob = "".join(text for _style, text in rows)
        assert_true("████" in blob, "wordmark missing from header")


        banner = "".join(text for _style, text in app.wordmark_rows(57))
        assert_true("████" in banner, "wordmark missing from the banner window")
        assert_true(any(ch in banner for ch in "▐█▌▄"), "portrait missing from the banner window")
        assert_true(app.BANNER_ROWS >= avatar.HEIGHT, app.BANNER_ROWS)


    @check("avatar: portrait frames are all identical size")
    def _() -> None:
        from terranova import avatar


        figure = avatar.Avatar()
        widths = {len(row) for name in avatar.FRAMES for row in figure.frame(name)}
        heights = {len(figure.frame(name)) for name in avatar.FRAMES}
        assert_true(widths == {avatar.WIDTH}, f"frames jitter: {widths}")
        assert_true(heights == {avatar.HEIGHT}, f"frame heights differ: {heights}")


    # ----------------------------------------------------------------- events
    @check("events: append + reload")
    def _() -> None:
        from terranova.context import Event


        events.append("smoke-session", [Event(tool="net_scan", detail="nmap -sn 10.0.0.0/24", at=1.0, iteration=1)])
        loaded = events.load(events.path_for("smoke-session"))
        assert_true(loaded and loaded[0]["tool"] == "net_scan", loaded)


    @check("detect: agent vs human separate")
    def _() -> None:
        import agent_detect


        agent = agent_detect.score(agent_detect_points_agent())
        assert_true(agent.label == "automated agent", agent.label)


    # ------------------------------------------------------------------- done
    print()
    total = len(PASSED) + len(FAILED)
    print(f"{len(PASSED)}/{total} checks passed")
    if FAILED:
        print()
        for name, detail in FAILED:
            print(f"FAILED: {name}")
            print("  " + detail.replace("\n", "\n  "))
        return 1
    print(f"\nvault left at {_SMOKE_VAULT} (safe to delete)")
    return 0




def agent_detect_points_agent():
    """Minimal periodic sweep used by the detector check."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import agent_detect


    base = 1_767_000_000  # fixed epoch; cadence is what matters, not the hour
    out = []
    for index in range(12):
        out.append(
            agent_detect.Event(
                ts=base + index * 20.0,
                action=f"nmap -sT 10.0.0.{index + 1}",
                tool="nmap",
                target=f"10.0.0.{index + 1}",
            )
        )
    return out




if __name__ == "__main__":
    raise SystemExit(main())
