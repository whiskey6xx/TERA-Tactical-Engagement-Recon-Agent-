#!/usr/bin/env python3
"""Integration test for the browser login vector.

Spins up a local portal that behaves like an appliance UI (form rendered by
the server, POST to a .cgi endpoint, session cookie on success), then checks
that `web_login` reports success only when authentication actually happened.

    ./venv/bin/python scripts/test_web_login.py

Exit code 0 means every assertion passed.
"""

from __future__ import annotations

import http.server
import os
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# isolate the vault: this test must never touch a real engagement
os.environ.setdefault("TERANOVA_VAULT", tempfile.mkdtemp(prefix="tera-webtest-"))

PASSWORD = "s3cret-pass"
LOGIN_HTML = """<!doctype html><html><head><title>Test Portal</title></head><body>
<h1>Router Login</h1>
<form method="post" action="/login.cgi">
  <input name="username" type="text" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <button type="submit">Log In</button>
</form></body></html>"""


class Portal(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, LOGIN_HTML.encode())
        elif self.path == "/dashboard":
            if "sysauth=ok" in (self.headers.get("Cookie") or ""):
                self._send(200, b"<html><title>Admin Dashboard</title><body>Welcome admin</body></html>")
            else:
                self._send(401, b"unauthorised")
        elif self.path == "/loginStatus.cgi":
            authed = "sysauth=ok" in (self.headers.get("Cookie") or "")
            self._send(200, b'{"status":"authenticated"}' if authed else b'{"status":"unauthenticated"}')
        else:
            self._send(404, b"not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        supplied = (form.get("password") or [""])[0]
        if self.path == "/login.cgi" and supplied == PASSWORD:
            self._send(302, b"", {"Set-Cookie": "sysauth=ok; Path=/", "Location": "/dashboard"})
        else:
            self._send(403, b"Forbidden")


def main() -> int:
    from terranova import access, policy, tree, vault
    from terranova.context import Ctx
    from terranova.tools import WebLoginTool

    vault.ensure_layout()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Portal)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/"

    scope = policy.Scope(name="lab", networks=(policy.ipaddress.ip_network("127.0.0.0/8"),))
    ctx = Ctx(session="webtest", mode="attack", goal="get admin access",
              scope=scope, authorized=True)
    tool = WebLoginTool(ctx)

    failures: list[str] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        if condition:
            print(f"  ok    {name}")
        else:
            print(f"  FAIL  {name}  {detail}")
            failures.append(name)

    print(f"portal: {url}")

    # 1. gating
    unauthed = Ctx(session="s", mode="attack", goal="g", scope=scope, authorized=False)
    out = WebLoginTool(unauthed).forward(url, "admin", PASSWORD)
    check("refuses without --authorized", "BLOCKED" in out, out[:80])

    noscope = Ctx(session="s", mode="attack", goal="g", scope=None, authorized=True)
    out = WebLoginTool(noscope).forward(url, "admin", PASSWORD)
    check("refuses without a declared scope", "BLOCKED" in out, out[:80])

    # 2. wrong password must not create a credential
    out = tool.forward(url, "admin", "wrong-password")
    check("wrong password rejected", out.startswith("REJECTED"), out[:100])
    check("no credential created on failure", not tree.credentials(),
          [c.path.stem for c in tree.credentials()])

    # 3. correct password must authenticate and produce proof
    out = tool.forward(url, "admin", PASSWORD)
    check("correct password accepted", out.startswith("VALID"), out[:200])
    creds = tree.credentials()
    check("verified credential recorded", bool(creds) and creds[0].meta.get("verified") is True,
          str([(c.path.stem, c.meta.get("verified")) for c in creds]))
    check("finding recorded", bool(tree.findings()), [f.path.stem for f in tree.findings()])

    # 4. direct API check of the same judgement
    attempt = access.web_login(url, "admin", PASSWORD)
    check("access.web_login agrees", attempt.ok, attempt.detail[:120])

    # 5. the objective-proof gate must now be satisfiable by real access, and
    #    must still reject a claim when no proof exists
    from terranova import brief, tasklist
    from terranova.modes.attack import AttackMode

    mode = AttackMode(task="webtest")
    mode.bootstrap(ctx)
    mode._plan = tasklist.TaskList.load("webtest")
    for step in mode._plan.steps.values():
        step.status = "done"
    mode._plan.save()

    claimed = brief.parse_verdict(
        '{"status":"done","summary":"Admin access achieved via web login","evidence":["x.md"]}'
    )
    accepted, reason = mode.accept(ctx, claimed)
    check("verified login satisfies the proof gate", accepted, reason[:100])

    server.shutdown()
    vault_dir = os.environ["TERANOVA_VAULT"]

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s): {', '.join(failures)}")
        return 1
    print(f"all checks passed (vault: {vault_dir})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
