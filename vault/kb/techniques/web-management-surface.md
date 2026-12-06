---
type: kb
title: Web management surface testing — forms, SPA auth, cookies, default paths
tags: [web, authentication, management-ui, csrf, sessions, appliances]
created: 2026-12-06T00:36:55-0500
---

# Web management surface

Every appliance ships a web UI, and the UI is usually weaker than the CLI: it is
built by the same team, shipped once, and rarely patched. It is also the lowest
noise way in — a login page is load-bearing, so you cannot crash it by looking.

The order is fixed: **fetch → identify → map the auth surface → enumerate paths
→ only then credentials.** Skipping to credentials against an unmapped form is
how attempts get spent on the wrong protocol.

## 1. What the first fetch tells you

`http_probe` returns status, headers, title and a body snippet. Read all four
together — they disagree often, and the disagreement is the fingerprint.

| field | tells you | trap |
|---|---|---|
| `Server` | web server / embedded stack (`lighttpd`, `nginx`, `GoAhead`, `mini_httpd`, `Boa`) | rewritten by proxies; embedded builds lie |
| `X-Powered-By` | PHP/ASP.NET/JSP generation | often removed in hardened builds |
| `Set-Cookie` names | framework, language, session model | see table below |
| `<title>` | product name or generic `Login` | generic titles identify nothing |
| body shape | form vs SPA shell vs redirect | an SPA shell with no form means JSON auth |
| favicon | stable per-product hash (mmh3) | free fingerprint, no noise |
| JS bundle paths | vendor, build hash, API base URL | this is the real map of an SPA |

## 2. Cookies are identity

| cookie | implies | what to test |
|---|---|---|
| `PHPSESSID` | PHP | session fixation, predictable IDs |
| `JSESSIONID` | Java (Tomcat/WebLogic/Jetty) | `/manager/html`, `/console` |
| `ASP.NET_SessionId` | IIS / ASP.NET | `__VIEWSTATE`, machine key |
| `laravel_session`, `XSRF-TOKEN` | Laravel | CSRF token required for POST |
| `connect.sid` | Node/Express | session store, JWT in cookie |
| `webvpncontext`, `SVPNCOOKIE` | VPN portal (see `vpn-remote-access`) | pre-auth CVE family |
| `i18n_language`, `smart` | appliance UI | vendor-specific auth flow |
| `remember_token` | persistent auth | token reuse, weak signing |

Check the flags too: `HttpOnly` and `Secure` missing on a session cookie is a
finding on its own; `SameSite` absent means CSRF is possible from a browser.

**A cookie is not authentication.** Some firmware sets a session cookie on the
first GET so the login form can carry a CSRF token. Require a protected page to
answer *with data* before recording success.

## 3. Form login: what to record before the first attempt

From the fetched HTML (and `web_surface` for JS bundles):

- the form `action` URL and `method` — a `POST` to `/cgi-bin/login.cgi` is a
  different protocol from an XHR to `/api/auth`;
- the exact field names (`username`/`user`/`luci_username`, `password`/`pass`);
- hidden inputs (`csrf_token`, `nonce`, `redirect`, `realm`) — missing them
  produces a login that "fails" for the wrong reason;
- the error string for a bad credential vs a lockout — they are usually
  different, and the difference is your success oracle;
- whether the form posts JSON, `application/x-www-form-urlencoded`, or multipart;
- whether a token endpoint is fetched first (the CR1000B flow: `GET
  /loginStatus.cgi` → `loginToken`, then a SHA512(`token`+MD5(`password`)) POST).

That last case is why "post the form" is not a universal action: the password
may be hashed client-side with a per-session token. Read the JS bundle before
concluding a credential is wrong.

## 4. SPA and JSON auth

Signals: `<div id="app">`, `<script src="/static/js/app.<hash>.js">`, HTTP 401
with `{"error":"unauthorized"}`, `Authorization: Bearer` in XHR.

Steps:

1. `web_surface` — list JS/CSS bundles and endpoints referenced in them.
2. Read the bundle for `fetch(`/`axios.`/`/api/` strings; grep for `login`,
   `token`, `refresh`.
3. Identify the token model: cookie session, `localStorage` JWT, or header JWT.
4. Find the post-login landing route; forced browsing to it without a token is a
   legitimate, low-noise test.

JWT checks (read-only): `alg: none` accepted, `HS256` with a guessable secret,
missing `exp`, and a `role`/`admin` claim the server trusts from the client.
Do not brute-force a signature — that is offline work on a captured token, not
traffic against the device.

## 5. Default paths worth one pass

One `content_discovery` pass, calibrated wordlist, no recursion into 404
cascades. These are the paths that pay:

| path | device family |
|---|---|
| `/cgi-bin/luci`, `/cgi-bin/luci/;stok=/login` | OpenWrt / ISP LuCI |
| `/HNAP1/`, `/goform/`, `/setup.cgi`, `/cgi-bin/` | consumer routers (Realtek/Broadcom/Netgear) |
| `/ISAPI/`, `/onvif/device_service`, `/index.htm` | IP cameras |
| `/admin`, `/login`, `/manager`, `/console` | generic, Tomcat, WebLogic |
| `/ui`, `/api`, `/api/v1`, `/rest` | SPA appliances, UniFi-style controllers |
| `/swagger`, `/swagger-ui`, `/openapi.json` | API-first appliances |
| `/actuator`, `/actuator/env`, `/actuator/heapdump` | Spring Boot (BMC, NAS, hypervisor) |
| `/.git/config`, `/backup`, `/config`, `/download`, `/export` | config exposure — the real prize |
| `/certsrv`, `/certsrv/` | ADCS web enrollment |

If `/backup` or a "download configuration" endpoint answers **without** a
session, that is a critical finding (users, RADIUS secrets, SNMP communities)
and often easier than the login.

## 6. Post-login enumeration (read-only)

Once authenticated, the first five minutes decide the report:

1. **Version/firmware page** — confirms identity and CVE applicability.
2. **Configuration export** — the whole device in one file.
3. **Users / administrators** — local accounts, and whether defaults persist.
4. **Logs** — other admins, failed logins, source IPs.
5. **Diagnostics** (ping/traceroute/DNS lookup) — a command-injection surface,
   but do not inject; record that it exists.
6. **Services**: VPN, SNMP, syslog, certificates, scheduled jobs.

Do not change settings, do not add a user, do not upload firmware. Reading the
config is the objective; writing is an outage.

## 7. Auth-bypass classes, at planning level

| class | tell | test (check-only) |
|---|---|---|
| default/blank credential | vendor default table | 1–3 attempts, capped |
| forced browsing | authenticated route returns 200 with data and no session | GET the route without a cookie |
| path normalisation | `/admin/..;/` or `/%2e%2e/admin` | one or two variants, no fuzzing |
| header trust | `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL` | one header, one request |
| JWT confusion | `alg` header, `none` | decode, then one forged token |
| API version downgrade | `/api/v2` enforces auth, `/api/v1` does not | one request to the old path |
| session fixation | token in URL, predictable IDs | fix a token, then log in |
| CSRF | no token on state-changing POST, no `SameSite` | demonstrate one change you then revert — usually **do not** |
| known CVE | version + vendor | `vuln_scan` tags, `exploit_run check=true` |

The last two are where planning stops: CSRF proof requires a state change
(destructive), and a CVE needs the exploit-follow-up gate
(`exploit-follow-up.md`).

## 8. Do this next

1. One `http_probe`; record status, server, title, cookies.
2. If the page has no form → `web_surface`, find the JSON auth call.
3. If a form exists → record action, method, fields, hidden inputs, error text.
4. One `content_discovery` pass against the short list above.
5. Read `/backup`-class endpoints unauthenticated before any credential attempt.
6. Only now: ordered candidates, ≤3 attempts.
7. On success: version page → config export → users → stop.

## Sources

- OWASP Web Security Testing Guide, Authentication Testing — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/
- OWASP WSTG, Session Management Testing — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/
- OWASP WSTG, Authorization Testing (forced browsing, path traversal) — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/
- OWASP CSRF prevention cheat sheet — https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- PortSwigger, JWT attacks — https://portswigger.net/web-security/jwt
- MITRE ATT&CK T1190, Exploit Public-Facing Application — https://attack.mitre.org/techniques/T1190/
- Local: `docs/ATTACK-FLOW.md` (LuCI JSON-RPC, CR1000B login flow, cookie-only rejection), `docs/TOOLS.md` (`web_surface`, `content_discovery`, `web_login`)
