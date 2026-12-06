#!/usr/bin/env python3
"""0.2 regression checks that are not part of the 0.1 smoke suite.

Everything here runs in a temporary vault and never touches the network or the
real engagement. It covers the four things 0.2 changed:

    commands    one registry, aliases, parsing, help
    sessions    create / activate / label / switch metadata
    campaign    survey -> profile -> research -> hypothesis -> proof, and the
                stall guard, using canned tool output
    context     host-scoped facts, perceptor success signals, knowledge scope

    ./venv/bin/python scripts/qa_0_2.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASSED: list[str] = []
FAILED: list[tuple[str, str]] = []


def check(name: str):
    def decorator(fn):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            import traceback

            FAILED.append((name, f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"))
            print(f"  FAIL  {name}")
        else:
            PASSED.append(name)
            print(f"  ok    {name}")

    return decorator


def main() -> int:
    root = tempfile.mkdtemp(prefix="tera-qa-")
    os.environ["TERANOVA_VAULT"] = root
    os.environ["TERANOVA_NO_RESEARCH"] = "1"
    os.environ["TERANOVA_STRATEGIST"] = "0"
    os.environ["TERANOVA_CAMPAIGN"] = "1"
    from terranova import commands, config, sessionreg, vault

    vault.ensure_layout()
    print(f"qa 0.2 — vault={root}")

    @check("commands: names are unique and every alias resolves")
    def _() -> None:
        names = [command.name for command in commands.COMMANDS]
        assert len(names) == len(set(names)), "duplicate canonical name"
        for command in commands.COMMANDS:
            for alias in command.aliases:
                resolved = commands.resolve(alias)
                assert resolved is not None and resolved.name == command.name, alias
        assert commands.resolve("/auth").name == "authorize"
        assert commands.resolve("/sessions").name == "session"
        assert commands.resolve("/iterations").name == "budget"

    @check("commands: parsing is consistent and free text is not a command")
    def _() -> None:
        parsed = commands.parse("/scope 192.168.1.0/24")
        assert parsed is not None
        assert parsed[0].name == "scope" and parsed[1] == ["192.168.1.0/24"]
        parsed = commands.parse("/iterations 5")
        assert parsed is not None and parsed[1] == ["iterations", "5"]
        assert commands.parse("scan the gateway") is None
        assert commands.parse("/nonsense") is None
        assert commands.suggest("sesion"), "no suggestion for a typo"

    @check("commands: help has usage and examples, and hidden tools are grouped")
    def _() -> None:
        text = "\n".join(commands.help_lines())
        assert "/session" in text and "/scope" in text and "/start" in text
        detail = "\n".join(commands.help_lines(commands.resolve("session")))
        assert "usage" in detail and "example" in detail
        hidden = {row.name for row in commands.COMMANDS if row.hidden}
        assert hidden and not any(("/" + row.name) in text
                                 for row in commands.COMMANDS if row.hidden)

    @check("sessions: create, activate, label, resolve by number")
    def _() -> None:
        scope = "Engagement 10.9.0.0/24 scope=[10.9.0.0/24]"
        first = sessionreg.create_for_scope(scope, "first campaign")
        second = sessionreg.create_for_scope(scope, "second campaign")
        assert first != second
        assert sessionreg.active() == second
        assert sessionreg.resolve(second) == second
        assert sessionreg.resolve(str(int(second))) == second
        assert sessionreg.set_label(first, "old campaign") == "old campaign"
        entry = sessionreg.get(first) or {}
        assert entry.get("networks") == ["10.9.0.0/24"], entry
        assert sessionreg.networks_of(scope) == ["10.9.0.0/24"]

    @check("context: facts are host-scoped")
    def _() -> None:
        from terranova.context import Ctx

        ctx = Ctx(session="00001", mode="attack", goal="x")
        ctx.facts_by_host["10.0.0.5"] = {"device:model=CR1000B"}
        ctx.facts = {"device:model=CR1000B", "net:hotspot", "port:80"}
        assert "device:model=CR1000B" in ctx.facts_for("10.0.0.5")
        assert "device:model=CR1000B" not in ctx.facts_for("10.0.0.6")
        assert "net:hotspot" in ctx.facts_for("10.0.0.6")

    @check("perceptor: net_scan ports and success strings become facts")
    def _() -> None:
        from terranova import percept

        facts = percept.extract("net_scan", "- 10.0.0.5 ports=22/ssh,80/http,445/smb")
        assert {"port:22", "port:80", "port:445", "service:ssh", "service:http",
                "service:smb"} <= facts, facts
        facts = percept.extract("web_login", "VALID: web admin@10.0.0.5 authenticated")
        assert "credential:verified" in facts and "access:admin" in facts, facts
        facts = percept.extract("remote_exec", "$ id\n[root@10.0.0.5 rc=0]\nuid=0(root)")
        assert "access:root" in facts and "exec:command" in facts, facts

    @check("campaign: profiles, researches, tests and proves access")
    def _() -> None:
        import ipaddress

        from terranova import campaign as campaign_mod, tree
        from terranova.context import Ctx
        from terranova.modes.attack import AttackMode

        session = sessionreg.create_for_scope("qa campaign")
        from terranova import sessionctx, workspace

        workspace.ensure(session)
        sessionctx.set_session(session)
        scope = __import__("terranova.policy", fromlist=["Scope"]).Scope(
            name="qa", networks=(ipaddress.ip_network("10.0.0.0/24"),))
        ctx = Ctx(session=session, mode="attack", goal="get admin access",
                  task="qa-task", scope=scope, authorized=True)
        mode = AttackMode(objective="get admin access")
        mode.task = "qa-task"
        from terranova import approval
        approval.set_auto(True)
        engine = campaign_mod.Campaign(mode, ctx)
        calls: list[str] = []

        def fake_tool(self, name, args, host=""):
            target = str(args.get("target") or args.get("url") or "")
            calls.append(name)
            if name == "net_scan" and "10.0.0.0/24" in target:
                for address, ports in (("10.0.0.5", [(80, "http")]),):
                    tree.upsert_asset("host", address, address, attrs={"address": address})
                    for port, service in ports:
                        tree.upsert_asset("service", f"{address}-{port}", service,
                                          attrs={"host": address, "port": port,
                                                 "service": service})
                return "- 10.0.0.5 ports=80/http"
            if name == "http_probe":
                return "url=%s\nstatus=200\ntitle=Fios Router" % target
            if name == "upnp_probe":
                return "upnp_probe: UPnP enabled\n- modelName: CR1000B\n- manufacturer: Verizon"
            if name == "web_surface":
                return "web_surface: login form, framework vue"
            if name in ("web_crack", "web_login"):
                return "VALID: web admin@10.0.0.5 authenticated"
            return f"{name}: no findings"

        from terranova import percept

        base = fake_tool

        def recorded(self, name, args, host=""):
            out = base(self, name, args, host)
            percept.record(self.ctx, name, out,
                           host=host or str(args.get("target") or ""))
            return out

        engine._tool = recorded.__get__(engine, campaign_mod.Campaign)
        from terranova import executor

        real_run = executor.run
        executor.run = lambda plan, ctx, facts=None: type(
            "Report", (), {"succeeded": False, "steps": [], "facts": set(),
                           "summary": lambda self: "template skipped"})()
        try:
            result = None
            for index in range(1, 8):
                result = engine.run(index)
                if result.complete or result.stop:
                    break
            assert result is not None and result.complete, \
                f"campaign did not prove access: {result and result.summary}"
            assert engine.state.hosts["10.0.0.5"].access == "admin"
            assert any(name in calls for name in ("web_crack", "web_login")), calls
        finally:
            executor.run = real_run

    @check("proof: an inconclusive exploit is never access")
    def _() -> None:
        from terranova import percept

        for output in (
            "exploit_run exploit/linux/http -> 172.20.10.1: inconclusive",
            "exploit_run exploit/x -> 10.0.0.1: not vulnerable; no session opened",
            "exploit_run exploit/x -> 10.0.0.1: no shell returned",
        ):
            facts = percept.extract("exploit_run", output)
            assert "access:user" not in facts, (output, facts)
            assert "credential:verified" not in facts, (output, facts)
        facts = percept.extract(
            "exploit_run", "exploit/x -> 10.0.0.1: VULNERABLE\nsession 1 opened")
        assert "access:user" in facts and "credential:verified" in facts, facts

    @check("campaign: a repeated failure is not retried (stable fingerprint)")
    def _() -> None:
        from terranova.campaign import Campaign, HostState, Hypothesis, State

        engine = Campaign.__new__(Campaign)
        one = engine._fingerprint("10.0.0.5", "web_login", {"url": "http://10.0.0.5/"},
                                  {"port:80"})
        two = engine._fingerprint("10.0.0.5", "web_login", {"url": "http://10.0.0.5/"},
                                  {"port:80", "web:title"})
        assert one == two, "a new banner re-opened a failed attempt"

    @check("fresh: archives the vault and rebuilds a clean install")
    def _() -> None:
        from terranova import fresh, index, planner, runbooks, sessionreg, vault

        vault.write("sessions/fresh-marker.md",
                    {"type": "note", "title": "marker"}, "# marker\n")
        summary = fresh.fresh_install()
        assert summary.get("backup"), summary
        from pathlib import Path as _Path

        assert _Path(summary["backup"]).is_dir(), summary
        assert not (config.VAULT_DIR / "sessions" / "fresh-marker.md").exists()
        assert len(planner.load()) >= 37, len(planner.load())
        assert len(runbooks.catalog(refresh=True)) >= 35, len(runbooks.catalog())
        assert index.stats()["notes"] > 0
        assert sessionreg.active() == ""

    print()
    total = len(PASSED) + len(FAILED)
    print(f"{len(PASSED)}/{total} checks passed")
    if FAILED:
        for name, detail in FAILED:
            print(f"FAILED: {name}\n  {detail}")
        return 1
    shutil.rmtree(root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
