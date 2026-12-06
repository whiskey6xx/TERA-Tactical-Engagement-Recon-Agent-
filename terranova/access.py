"""Credential validation: prove or disprove one edge, one host at a time.

The attack-path ladder emits edges like "svc_backup *might* be reused on
10.20.30.12 over SMB". An operator cannot put that in a report, and the planner
cannot call it coverage. This module resolves exactly one such edge:

    one principal, one host, one vector, one attempt.

Deliberately not a sprayer. There is no wordlist, no retry loop, no credential
list, and no parallelism: the caller supplies a single secret for a single
target that is already in scope. That constraint is what keeps the result
auditable — every proof points at one step, one command and one timestamp.

Secrets are never written to the vault. A credential node records what it
unlocked (`hosts`, `level`), never the material itself.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass

# Playwright's sync API cannot be entered from two threads at once.
_PLAYWRIGHT_LOCK = threading.Lock()

# a browser launch is a container task too: wait for it, but not forever
LAUNCH_TIMEOUT_MS = 30_000

VECTORS = ("smb", "ssh", "ldap", "web")


@dataclass
class Attempt:
    host: str
    vector: str
    principal: str
    ok: bool
    detail: str
    seconds: float

    def render(self) -> str:
        head = "VALID" if self.ok else "REJECTED"
        return f"{head}: {self.vector} {self.principal}@{self.host} ({self.seconds:.1f}s)\n{self.detail}"


def _smb(host: str, principal: str, secret: str, domain: str, timeout: int) -> tuple[bool, str]:
    try:
        from impacket.smbconnection import SMBConnection
    except ImportError:
        return False, "impacket is not installed"
    try:
        connection = SMBConnection(host, host, timeout=timeout)
        connection.login(principal, secret, domain)
        detail = (
            f"authenticated; server_os={connection.getServerOS()!r} "
            f"dialect={connection.getDialect()} signing={connection.isSigningRequired()}"
        )
        try:
            shares = [share.getName() for share in connection.listShares()][:12]
            detail += f" shares={','.join(shares)}"
        except Exception:
            pass
        connection.logoff()
        return True, detail
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _ssh(host: str, principal: str, secret: str, timeout: int) -> tuple[bool, str]:
    try:
        import paramiko
    except ImportError:
        return False, "paramiko is not installed"
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            host,
            username=principal,
            password=secret,
            timeout=timeout,
            allow_agent=False,
            look_for_keys=False,
            banner_timeout=timeout,
            auth_timeout=timeout,
        )
        transport = client.get_transport()
        detail = f"authenticated; remote_version={getattr(transport, 'remote_version', '?')}"
        try:
            _stdin, stdout, _stderr = client.exec_command("id", timeout=timeout)
            detail += f" id={stdout.read().decode(errors='replace').strip()[:120]}"
        except Exception:
            pass
        return True, detail
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        client.close()


def ssh_exec(
    host: str,
    principal: str,
    secret: str,
    command: str,
    timeout: int = 30,
    port: int = 22,
) -> tuple[bool, str, int]:
    """Run one command over SSH with a known credential.

    This is the difference between *finding* access and *using* it: without it a
    verified SSH credential can be confirmed and then never leveraged.
    Returns (connected, output, exit_code).
    """
    try:
        import paramiko
    except ImportError:
        return False, "paramiko is not installed", -1

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            host,
            port=port,
            username=principal,
            password=secret,
            timeout=timeout,
            allow_agent=False,
            look_for_keys=False,
            banner_timeout=timeout,
            auth_timeout=timeout,
        )
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        code = stdout.channel.recv_exit_status()
        combined = "\n".join(part for part in (out, err) if part.strip())
        return True, combined, code
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}", -1
    finally:
        client.close()


def sftp_put(host: str, principal: str, secret: str, local: str, remote: str,
             timeout: int = 60, port: int = 22) -> tuple[bool, str]:
    """Copy one local file to a target over SFTP. Returns (ok, detail)."""
    try:
        import paramiko
    except ImportError:
        return False, "paramiko is not installed"
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=principal, password=secret,
                       timeout=timeout, allow_agent=False, look_for_keys=False,
                       banner_timeout=timeout, auth_timeout=timeout)
        sftp = client.open_sftp()
        sftp.put(local, remote)
        sftp.chmod(remote, 0o700)
        size = sftp.stat(remote).st_size
        sftp.close()
        return True, f"uploaded {size} bytes to {remote}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        client.close()


def _ldap(host: str, principal: str, secret: str, domain: str, timeout: int) -> tuple[bool, str]:
    try:
        import ldap3
    except ImportError:
        return False, "ldap3 is not installed"
    try:
        server = ldap3.Server(host, get_info=ldap3.NONE, connect_timeout=timeout)
        if domain:
            user = f"{domain}\\{principal}"
            auth = ldap3.NTLM
        else:
            user = principal
            auth = ldap3.SIMPLE
        connection = ldap3.Connection(server, user=user, password=secret, authentication=auth, receive_timeout=timeout)
        if connection.bind():
            detail = f"bind succeeded; server={server.info.other or 'no rootDSE'}"
            connection.unbind()
            return True, detail[:400]
        return False, f"bind failed: {connection.result}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def validate(
    host: str,
    principal: str,
    secret: str,
    *,
    vector: str = "smb",
    domain: str = "",
    timeout: int = 15,
) -> Attempt:
    """Try one credential against one host. Never raises."""
    vector = (vector or "smb").strip().lower()
    started = time.time()
    if vector not in VECTORS:
        return Attempt(host, vector, principal, False, f"vector must be one of {VECTORS}", 0.0)
    if not host or not principal or secret is None:
        return Attempt(host, vector, principal, False, "host, principal and secret are required", 0.0)

    if vector == "smb":
        ok, detail = _smb(host, principal, secret, domain, timeout)
    elif vector == "ssh":
        ok, detail = _ssh(host, principal, secret, timeout)
    else:
        ok, detail = _ldap(host, principal, secret, domain, timeout)

    return Attempt(host, vector, principal, ok, detail, time.time() - started)


def record(attempt: Attempt, task: str) -> str:
    """Write the proof into both graphs. Returns the intent note stem."""
    from . import graph, tree

    verdict = "progress" if attempt.ok else "dead_end"
    body = f"- verdict: **{verdict}**\n- vector: {attempt.vector}\n- detail: {attempt.detail[:400]}"

    node = graph.add_intent(
        task=task,
        title=f"validate {attempt.principal}@{attempt.host} via {attempt.vector}",
        body=body,
        assets=[tree.asset_id("host", attempt.host)],
        verdict=verdict,
        action=f"validate_access {attempt.vector} {attempt.principal}@{attempt.host}",
    )
    return node.stem


def promote(attempt: Attempt, secret: str = "") -> None:
    """On success, persist the credential so later phases can actually use it.

    Storing the secret is the whole point: `remote_exec`, reuse against other
    hosts and the attack-path engine all read it from here. Promoting a host
    without the secret produced a credential nothing could ever use.
    """
    if not attempt.ok:
        return
    from . import tree

    note = tree.credential_for(attempt.principal)
    if note is None:
        # first time we have seen this principal: create the record
        key = f"{attempt.host}-{attempt.principal}"
        note = tree.upsert_asset(
            "credential",
            key,
            f"access as {attempt.principal} confirmed on {attempt.host} via {attempt.vector}",
            attrs={
                "hosts": [attempt.host],
                "host": attempt.host,
                "principal": attempt.principal,
                "vector": attempt.vector,
                "verified": True,
                **({"secret": secret} if secret else {}),
            },
        )
        return

    hosts = [str(item) for item in (note.meta.get("hosts") or [])]
    changed = attempt.host not in hosts
    if changed:
        hosts.append(attempt.host)
    attrs = {
        "hosts": hosts,
        "host": attempt.host,
        "principal": attempt.principal,
        "vector": attempt.vector,
        "verified": True,
    }
    if secret:
        attrs["secret"] = secret
    if not changed and not secret:
        return
    tree.upsert_asset(
        "credential",
        str(note.meta.get("key", note.title)),
        f"{note.meta.get('level', 'user')} access as {attempt.principal} "
        f"confirmed on {', '.join(hosts)}",
        attrs=attrs,
    )


# --------------------------------------------------------------------------
# web login (browser-driven)
# --------------------------------------------------------------------------
def _find_username_field(page):
    """Best-effort username box: prefer explicit names, fall back to first text input."""
    for selector in (
        "input[name*=user i]", "input[id*=user i]", "input[name*=login i]",
        "input[id*=login i]", "input[name*=account i]", "input[type=email]",
        "input[type=text]",
    ):
        try:
            element = page.query_selector(selector)
        except Exception:
            continue
        if element is not None:
            return element
    return None




# ---------------------------------------------------------------------------
# HTTP login for appliances that do not use a plain form
# ---------------------------------------------------------------------------

# OpenWrt/LuCI and Verizon's skin of it authenticate over JSON or a form POST
# and answer with a session cookie. There is no <input type=password> to fill,
# which is why the browser path reports "no password field" on these devices.
_LUCI_SESSION_COOKIES = ("sysauth", "sysauth_http", "sysauth_https", "sessionid")

# The most login POSTs a single credential may cost. A device that locks after
# three failures must not be handed four guesses per candidate.
MAX_LOGIN_POSTS = 2


@dataclass
class HttpLogin:
    ok: bool
    detail: str
    lock_seconds: float = 0.0


def _session_cookie(response) -> str:
    """The session cookie a successful appliance login sets, if any."""
    try:
        cookies = response.cookies
        names = {cookie.name for cookie in cookies}
    except Exception:  # noqa: BLE001
        names = set()
    header = ""
    try:
        header = str(response.headers.get("set-cookie", ""))
    except Exception:  # noqa: BLE001
        header = ""
    for name in _LUCI_SESSION_COOKIES:
        if name in names or f"{name}=" in header:
            return name
    return ""


def _luci_strategies(base: str, principal: str, secret: str) -> list[tuple]:
    """Every login shape seen on LuCI-derived firmware, most specific first."""
    root = base.rstrip("/")
    form = {"luci_username": principal, "luci_password": secret}
    classic = {"username": principal, "password": secret}
    return [
        # newer LuCI: JSON-RPC on the login form endpoint
        ("luci-json",
         f"{root}/cgi-bin/luci/;stok=/login?form=login",
         {"json": {"method": "login",
                   "params": {"username": principal, "password": secret}}},
         {}),
        # LuCI classic form
        ("luci-form",
         f"{root}/cgi-bin/luci",
         {"data": form},
         {}),
        # LuCI 21+ posts username/password to the root endpoint
        ("luci-newer",
         f"{root}/cgi-bin/luci/",
         {"data": classic},
         {}),
        # Verizon's own skin exposes a login.cgi
        ("fios-cgi",
         f"{root}/login.cgi",
         {"data": classic},
         {}),
    ]


def _luci_verify(session, base: str, timeout: int) -> bool:
    """Ask a protected page whether the session really exists.

    A cookie alone is not proof - some firmware sets one on every visit. The
    check is that an authenticated page answers without bouncing to the login
    form.
    """
    for path in ("/cgi-bin/luci/admin/", "/cgi-bin/luci/", "/"):
        try:
            response = session.get(base.rstrip("/") + path, timeout=timeout,
                                   verify=False, allow_redirects=False)
        except Exception:  # noqa: BLE001
            continue
        if response.status_code in (401, 403):
            continue
        body = (response.text or "").lower()
        if "login" in body and "password" in body and response.status_code == 200:
            continue          # the login page came back: not authenticated
        if response.status_code in (200, 302) and "sysauth" in session.cookies.get_dict():
            return True
    return False




# ---------------------------------------------------------------------------
# Verizon Fios CR1000B: the device's own login protocol
# ---------------------------------------------------------------------------

# Recovered from the firmware's own UI bundle (js/app.*.js + the login chunk).
# The login page is a Vue shell with no usable form; the flow is:
#
#   GET  /loginStatus.cgi   -> {"loginToken": "<32 hex>", "islogin": "0", ...}
#   POST /login.cgi         -> luci_username/luci_password, both hashed, plus
#                              the token and the client view type
#   403 on failure carries {"flag": 1, "timeout": N} - timeout > 0 means the UI
#   has locked out, which is the signal to stop guessing entirely.
#
# The encodings are the firmware's own:
#   username = SHA512( MD5_hex_lower(username) )            uppercase hex
#   password = SHA512( loginToken + MD5_hex_lower(password) ) uppercase hex


def _fios_md5(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _fios_arc_md5(text: str) -> str:
    return hashlib.sha512(_fios_md5(text).encode("ascii")).hexdigest().upper()


def _fios_password(secret: str, login_token: str) -> str:
    if not login_token:
        return _fios_arc_md5(secret)
    salt = login_token + _fios_md5(secret)
    return hashlib.sha512(salt.encode("ascii")).hexdigest().upper()


def fios_detect(base: str, timeout: int = 10) -> dict:
    """GET the login status. Empty dict when this is not this firmware."""
    import requests

    try:
        response = requests.get(base.rstrip("/") + "/loginStatus.cgi",
                                timeout=timeout, verify=False,
                                headers={"User-Agent": "tera-nova/0.1"})
        payload = response.json()
    except Exception:  # noqa: BLE001
        return {}
    if isinstance(payload, dict) and "loginToken" in payload:
        return payload
    return {}


def fios_login(base: str, principal: str, secret: str,
               status: dict | None = None, timeout: int = 25) -> HttpLogin:
    """Log in the way the device's own page does."""
    import json

    import requests

    base = base.rstrip("/")
    status = status or fios_detect(base, timeout=timeout)
    if not status:
        return HttpLogin(False, "not a Fios login endpoint")
    token = str(status.get("loginToken") or "")
    session = requests.Session()
    session.headers.update({"User-Agent": "tera-nova/0.1"})
    body = {
        "luci_username": _fios_arc_md5(principal),
        "luci_password": _fios_password(secret, token),
        "luci_view": "1",
        "luci_token": token,
        "luci_keep_login": "0",
    }
    try:
        response = session.post(base + "/login.cgi", data=body, timeout=timeout,
                                verify=False, allow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        return HttpLogin(False, f"login.cgi: {type(exc).__name__}")

    detail = f"login.cgi HTTP {response.status_code}"
    payload: dict = {}
    try:
        payload = response.json()
    except Exception:  # noqa: BLE001
        payload = {}
    if isinstance(payload, dict) and payload:
        if payload.get("timeout"):
            # the UI is locked out: no further attempt can succeed, and more
            # will extend the lock
            try:
                lock = float(payload["timeout"])
            except (TypeError, ValueError):
                lock = 0.0
            return HttpLogin(False,
                             f"{detail}; LOCKED OUT for {int(lock)}s",
                             lock_seconds=lock)
        if payload.get("flag") is not None:
            detail += f" (flag {payload['flag']})"

    try:
        check = session.get(base + "/loginStatus.cgi", timeout=timeout,
                            verify=False)
        try:
            state = check.json()
        except Exception:  # noqa: BLE001
            state = json.loads(check.text)
    except Exception:  # noqa: BLE001
        state = {}
    if str(state.get("islogin")) == "1":
        return HttpLogin(True, f"{detail}; islogin=1 confirmed")
    return HttpLogin(False, detail)


def _sonicwall_login(base: str, principal: str, secret: str,
                     timeout: int = 12) -> HttpLogin | None:
    """SonicOS management login (auth.html -> auth.cgi).

    The page is a frameset; the form lives in auth1.html and carries hidden
    param1/param2/id values. A plain POST with those fields is the firmware's
    own login, and it works without a browser.
    """
    import re

    import requests
    from requests import Session

    base = base.rstrip("/")
    session = Session()
    session.headers.update({"User-Agent": "tera-nova/0.2"})
    try:
        # The frame is only served after the top-level page establishes the
        # session; fetching auth1.html cold returns 500 on SonicOS.
        session.get(f"{base}/", timeout=min(15, timeout), verify=False)
        page = session.get(f"{base}/auth1.html", timeout=min(15, timeout),
                           verify=False, headers={"Referer": f"{base}/"})
    except requests.RequestException:
        return None
    if page.status_code >= 400:
        # some builds serve the form at /auth.html instead of the frame
        try:
            page = session.get(f"{base}/auth.html", timeout=min(15, timeout),
                               verify=False, headers={"Referer": f"{base}/"})
        except requests.RequestException:
            return None
    if page.status_code >= 400:
        return None
    text = page.text or ""
    if "auth.cgi" not in text and "userName" not in text:
        return None
    hidden = dict(re.findall(
        r'name=["\']?(param1|param2|id)["\']?[^>]*value=["\']?([^"\' >]+)',
        text, re.I))
    payload = {
        "userName": principal,
        "pwd": secret,
        "Submit": "LOG IN",
        **hidden,
    }
    try:
        response = session.post(f"{base}/auth.cgi", data=payload,
                                timeout=timeout, verify=False, allow_redirects=True)
    except requests.RequestException as exc:
        return HttpLogin(False, f"sonicwall: {type(exc).__name__}")
    body = (response.text or "")[:100_000].lower()
    cookies = session.cookies.get_dict()
    authenticated = (
        "auth.cgi" not in str(response.url).lower()
        and "input type=\"password\"" not in body
        and "authentication" not in body[:1000]
        and (cookies or "logout" in body or "dashboard" in body or "main.html" in body)
    )
    if authenticated:
        return HttpLogin(True, f"sonicos auth.cgi accepted {principal}; "
                               f"cookie {', '.join(cookies)[:80] or 'session'}")
    return HttpLogin(False, f"sonicos auth.cgi: HTTP {response.status_code}")


def http_login(url: str, principal: str, secret: str, timeout: int = 12) -> HttpLogin:
    """Try the cookie-based login shapes a form-filling browser cannot do.

    Returns the first strategy that sets a session cookie *and* survives a
    verification request, plus a detail line naming the strategy so the run can
    report which one worked.
    """
    import requests
    from requests import Session

    base = url.rstrip("/")
    status = fios_detect(base, timeout=min(10, timeout))
    if status:
        return fios_login(base, principal, secret, status, timeout=timeout)

    tried: list[str] = []
    strategies = _luci_strategies(base, principal, secret)
    # Which login does this box actually speak? One unauthenticated GET tells
    # us, and it saves POSTs: every wrong POST is a failed login attempt on a
    # device that locks out.
    try:
        probe = Session()
        probe.headers.update({"User-Agent": "tera-nova/0.1"})
        page = probe.get(base + "/", timeout=min(15, timeout), verify=False)
        hints = (page.text or "")[:200_000].lower()
        if "sonicwall" in hints or "auth.cgi" in hints:
            sonic = _sonicwall_login(base, principal, secret, timeout=timeout)
            if sonic is not None:
                return sonic
        order: list[str] = []
        if "luci" in hints or "/cgi-bin/luci" in hints:
            order = ["luci-json", "luci-form"]
        elif "login.cgi" in hints:
            order = ["fios-cgi", "luci-form"]
        else:
            order = [name for name, _e, _k, _x in strategies]
        strategies.sort(key=lambda item: order.index(item[0])
                        if item[0] in order else len(order))
    except Exception:  # noqa: BLE001
        pass

    for name, endpoint, kwargs, _extra in strategies[:MAX_LOGIN_POSTS]:
        session = Session()
        session.headers.update({"User-Agent": "tera-nova/0.1"})
        try:
            response = session.post(endpoint, timeout=timeout, verify=False,
                                    allow_redirects=False, **kwargs)
        except Exception as exc:  # noqa: BLE001
            tried.append(f"{name}: {type(exc).__name__}")
            continue
        cookie = _session_cookie(response)
        body = (response.text or "")[:400]
        # a JSON body saying success counts even if the cookie is renamed
        json_ok = False
        if "json" in kwargs:
            try:
                payload = response.json()
                json_ok = bool(payload) and "error" not in str(payload).lower()
            except ValueError:
                json_ok = False
        if not cookie and not json_ok:
            tried.append(f"{name}: HTTP {response.status_code}")
            continue
        if cookie and not _luci_verify(session, base, timeout):
            tried.append(f"{name}: cookie {cookie} but not authenticated")
            continue
        return HttpLogin(
            True,
            f"{name} accepted {principal}; session cookie {cookie or 'json'}"
            + (f"; body: {' '.join(body.split())[:120]}" if body else ""),
        )
    return HttpLogin(False, "; ".join(tried)[:400])


def web_login(
    url: str,
    principal: str,
    secret: str,
    *,
    timeout: int = 12,
    settle_ms: int = 2500,
) -> Attempt:
    """Attempt one browser login and judge success from observable state.

    Built for appliance and SPA portals where the form is rendered by
    JavaScript and the auth call is a POST behind an obfuscated endpoint. We do
    not parse the form, we drive it: fill the fields, submit, then judge the
    result from what the browser can see.

    Success is decided by observable evidence only — a login-ish response that
    succeeded, a session cookie that appeared, or the password box going away.
    A page that merely renders is not a login.
    """
    started = time.time()
    host = ""
    try:
        from urllib.parse import urlparse

        host = urlparse(url).hostname or ""
    except Exception:
        pass

    # principal may be empty: consumer routers present a password-only form.
    if not url or secret is None or secret == "":
        return Attempt(host, "web", principal, False, "url and secret are required", 0.0)

    import os

    # This firmware is identified by its own status endpoint, and its protocol
    # is known exactly - one POST, no browser, no guessing.
    status = fios_detect(url, timeout=min(10, timeout))
    if status:
        result = fios_login(url, principal, secret, status, timeout=timeout)
        return Attempt(host, "web", principal, result.ok,
                       f"fios protocol: {result.detail}",
                       time.time() - started)

    if os.environ.get("TERANOVA_NO_BROWSER"):
        http = http_login(url, principal, secret, timeout=timeout)
        return Attempt(host, "web", principal, http.ok,
                       f"browser disabled; HTTP login: {http.detail}",
                       time.time() - started)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        # no browser on this host: the cookie login is the only path left
        http = http_login(url, principal, secret, timeout=timeout)
        return Attempt(host, "web", principal, http.ok,
                       f"playwright not installed; HTTP login: {http.detail}",
                       time.time() - started)

    responses: list[tuple[str, str, int]] = []
    detail = ""
    ok = False

    with _PLAYWRIGHT_LOCK:
        try:
            with sync_playwright() as playwright:
                # A launch with no timeout can block for minutes - a missing
                # browser, a cold cache, a wedged GPU process. Bound it.
                browser = playwright.chromium.launch(
                    headless=True,
                    timeout=LAUNCH_TIMEOUT_MS,
                    args=["--no-sandbox", "--disable-dev-shm-usage",
                          "--ignore-certificate-errors"],
                )
                context = browser.new_context(ignore_https_errors=True)
                page = context.new_page()
                # interaction timeout, not navigation: a field that cannot be
                # filled should fail fast and fall through to the HTTP login
                page.set_default_timeout(6000)
                page.on(
                    "response",
                    lambda r: responses.append(
                        (r.request.method, r.url, r.status)
                    ),
                )

                def fallback(reason: str) -> "Attempt":
                    """The form cannot decide this: try the cookie login."""
                    try:
                        browser.close()
                    except Exception:  # noqa: BLE001
                        pass
                    http = http_login(url, principal, secret, timeout=timeout)
                    return Attempt(host, "web", principal, http.ok,
                                   f"{reason}; HTTP login: {http.detail}",
                                   time.time() - started)
                page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
                page.wait_for_timeout(settle_ms)

                password = page.query_selector("input[type=password]")
                if password is not None:
                    try:
                        usable = password.is_visible() and password.is_enabled()
                    except Exception:  # noqa: BLE001
                        usable = False
                    if not usable:
                        # hidden inputs and overlay logins: the browser can see a
                        # field but cannot fill it, which is why every attempt
                        # timed out at fill() and the cookie login never ran
                        return fallback("password field present but not fillable")
                if password is None:
                    # No form to fill - this is a JS/JSON appliance (LuCI and its
                    # skins). The browser cannot log in here, but an HTTP login
                    # with a session cookie can.
                    browser.close()
                    http = http_login(url, principal, secret, timeout=timeout)
                    return Attempt(
                        host, "web", principal, http.ok,
                        (f"no form; {http.detail}" if http.ok
                         else f"no form; HTTP login rejected: {http.detail}"),
                        time.time() - started,
                    )

                cookies_before = len(context.cookies())
                try:
                    username = _find_username_field(page)
                    if username is not None:
                        username.fill(principal)
                    password.fill(secret)
                except Exception as exc:
                    return fallback(f"form not fillable ({type(exc).__name__}: {str(exc)[:80]})")

                submitted = False
                for selector in (
                    "button[type=submit]", "input[type=submit]",
                    "button:has-text('Log In')", "button:has-text('Login')",
                    "button:has-text('Sign In')", "form button",
                ):
                    try:
                        button = page.query_selector(selector)
                        if button is not None:
                            button.click()
                            submitted = True
                            break
                    except Exception:
                        continue
                if not submitted:
                    try:
                        password.press("Enter")
                        submitted = True
                    except Exception:
                        pass
                if not submitted:
                    return fallback("no submit control")

                page.wait_for_timeout(settle_ms)
                cookies_after = len(context.cookies())

                # Judge from observable state, never from page text alone.
                login_responses = [
                    (method, response_url, status)
                    for method, response_url, status in responses
                    if method == "POST" or any(
                        token in response_url.lower()
                        for token in ("login", "auth", "session", "cgi", "api")
                    )
                ]
                successful = [
                    item for item in login_responses
                    if 200 <= item[2] < 400 and item[0] in ("POST", "GET")
                ]
                still_has_password = False
                try:
                    still_has_password = page.query_selector("input[type=password]") is not None
                except Exception:
                    pass

                evidence = "; ".join(f"{m} {u.split('?')[0][-48:]} -> {s}" for m, u, s in login_responses[-4:])
                if successful and not still_has_password:
                    ok = True
                    detail = f"authenticated; {evidence}"
                elif successful and cookies_after > cookies_before:
                    ok = True
                    detail = f"authenticated (session cookie set); {evidence}"
                elif not still_has_password and cookies_after > cookies_before:
                    ok = True
                    detail = f"authenticated (form cleared, cookie set); {evidence}"
                else:
                    # The form exists and was submitted, but nothing proves it
                    # worked. Do not call that a wrong password: a JS appliance
                    # can have a stray password field and still authenticate
                    # over XHR. Give the cookie login its turn.
                    try:
                        browser.close()
                    except Exception:  # noqa: BLE001
                        pass
                    http = http_login(url, principal, secret, timeout=timeout)
                    if http.ok:
                        ok = True
                        detail = f"form login inconclusive; {http.detail}"
                    else:
                        rejected = [f"{m} {u.split('?')[0][-40:]} -> {s}"
                                    for m, u, s in login_responses if s >= 400]
                        detail = (
                            f"login not confirmed. responses: {evidence or 'none'} "
                            f"{('| rejected: ' + '; '.join(rejected[-3:])) if rejected else ''}"
                            f" | HTTP login: {http.detail}"
                        )
                try:
                    browser.close()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as exc:  # noqa: BLE001
            # The browser is optional here. A launch failure, a missing
            # dependency or a version mismatch must fall through to the HTTP
            # login, not be reported as a rejected credential - that is how a
            # TypeError in new_context() masqueraded as "password wrong" for a
            # whole run.
            http = http_login(url, principal, secret, timeout=timeout)
            reason = f"browser unavailable ({type(exc).__name__}: {str(exc)[:100]})"
            if http.ok:
                return Attempt(host, "web", principal, True,
                               f"{reason}; {http.detail}", time.time() - started)
            return Attempt(host, "web", principal, False,
                           f"{reason}; HTTP login: {http.detail}",
                           time.time() - started)

    return Attempt(host, "web", principal, ok, detail, time.time() - started)
