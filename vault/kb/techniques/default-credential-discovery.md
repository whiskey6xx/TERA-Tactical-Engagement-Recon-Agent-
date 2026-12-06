---
type: kb
title: Default credential discovery — labels, vendor policy, lockout math, three attempts
tags: [credentials, defaults, lockout, web-login, appliances]
created: 2026-12-06T00:36:55-0500
---

# Default credential discovery

Default credentials are the highest-yield class in existence and the easiest way
to cause an outage. Mirai's entire success rested on roughly sixty factory
pairs tried at internet scale
([Hikvision advisory](https://www.hikvision.com/ueditor/net/upload/2017-08-29/94cee51a-aff0-4322-a6b7-cf06e9e9d271.pdf)).
The technique is identical for us; the difference is a hard cap, because a
locked-out appliance locks out the humans who run the building.

The rule that governs everything below: **a credential attempt is a physical
action on someone's infrastructure.** Treat the count as a budget you must
justify.

## Where the credential actually is

Before guessing, read. Defaults are frequently published *on the device*.

| place | what is there | how to use it |
|---|---|---|
| device label (bottom, back, under battery) | model, serial, default SSID, WPA2 key, admin URL, sometimes a device-specific password | photograph/transcribe; the label password overrides the vendor default |
| quick-start / install guide | initial username, blank password, forced-change policy | the exact build matters |
| vendor support KB | per-model default table and **lockout policy** | this is the authoritative source |
| firmware release notes | credentials changed between builds | explains "admin/admin didn't work" |
| FCC ID database (`fccid.io`) | internal photos, manual PDFs, sometimes serial formats | fills gaps when the label is gone |
| router default-password sites | pattern, not truth | corroboration only |
| UPnP device description | `<serialNumber>`, `<modelNumber>` | serial-derived passwords |
| prior research note (`vault/kb/research/`) | extracted candidates + sources | reuse across hosts of the same model |

The Verizon CR1000B in this repo is the worked example: the vendor guide states
the label carries the Wi-Fi name, Wi-Fi password, local URL and network settings
password, and the login is `admin` / `password`
([vendor guide](https://www.verizon.com/content/dam/verizon/support/consumer/documents/internet/verizon-cr1000b-router-guide.pdf),
[vault note](../research/cr1000b.md)). That is a *confirmed* candidate, not a
guess — it belongs first in the queue.

## The three policies that decide the attempt budget

Vendor policy falls into three shapes. Identify which one you are facing before
the first attempt.

| policy | behaviour | attempt budget |
|---|---|---|
| **unique-per-device** | password printed on the label, or a random PIN; no shared default exists | 1–2 (only the label value, then its case variants) |
| **shared default, forced change** | `admin`/`admin`, `admin`/blank, then a change prompt | 3, then stop |
| **shared default, no forced change** | classic SOHO/embedded behaviour | 3, then stop |

Never exceed three on an unknown policy. `web_crack` stops at three for exactly
this reason (`docs/ATTACK-FLOW.md`, "Attempt caps"), and the campaign's wide pass
(`max_attempts=9`) is only justified when the device is *known* to have a high
threshold and is *known* not to be production-critical.

### Lockout math

Lockout is usually a counter with a cooldown, not a permanent ban:

- 3–5 failures → 30 s to 5 min lock, sometimes escalating (5 min, 15 min, 1 h);
- some appliances lock the **account**, some the **source IP**, some both;
- a 403/429 with a body containing `timeout`, `locked`, `too many` is a lockout
  signal, not a wrong password — stop immediately;
- retrying during a lock can *extend* it on devices that count attempts while
  locked.

Worked example: 3 attempts at 09:00, failure, 5-minute lock. A second batch at
09:06 extends the lock to 09:21. Two batches cost 40 minutes of a real
administrator's morning and produced zero information. **A wrong password and a
lockout carry the same information value; only one costs availability.**

Pseudo-rule for the planner:

```
budget = min(3, policy_threshold - attempts_already_made, remaining_attempts_cap)
if lockout_seen: budget = 0 until the cooldown is documented, then reassess once
```

## Candidate ordering

Order is not cosmetic: with three attempts, order *is* the strategy.

1. **Read or derived from this device** — label password, serial suffix,
   MAC-derived value, credential in a config backup, credential from a previous
   host of the same model. Highest value: it is unique, so it cannot be a
   coincidence.
2. **Exact-model vendor default for this firmware train** — from the vendor KB,
   not from memory. Record the build, because defaults change between builds.
3. **Device-specific default the vendor forces on first boot** (`admin` +
   device PIN) — test blank first, then the PIN.
4. **Class defaults, in likelihood order** — `admin`/`admin`, `admin`/blank,
   `root`/blank, `admin`/`password`, `support`/`support`, vendor name as
   password (`cisco`/`cisco`, `ubnt`/`ubnt`).
5. **Organisation convention** — `Season+Year`, site name, `Company123`. Only
   after 1–4, and only when the device is *not* production-critical.

Username variants cost attempts too: try `admin`, `root`, `support`, `cisco`,
`ubnt`, `Admin` — but note the *username* is usually the default one; a wrong
username often returns the same error as a wrong password, so do not burn
attempts on username guessing unless the form reveals which field failed.

## Why three, specifically

- It covers the top three candidates for almost every consumer and SMB device.
- It stays inside the smallest common lockout threshold (3) and the most common
  (5) with margin.
- It bounds noise: three failed logins is a Monday; thirty is an incident.
- It makes the campaign's memory meaningful: the fourth candidate is only
  attempted after new information (research, a label, a config), never from
  entropy.

## Safe verification

A success signal is not "HTTP 200". In order of strength:

1. a second, **protected** request succeeds with the session (e.g. a settings or
   status page that previously redirected to login);
2. the response contains data only an authenticated user sees (serial, config
   fragment, user list);
3. the login response sets a session cookie **and** the cookie is accepted;
4. a redirect to a dashboard — weakest; many appliances redirect everyone.

The LuCI case in `docs/ATTACK-FLOW.md` is the cautionary tale: some firmware sets
a session cookie on every visit, so a cookie alone must never be recorded as
access. Require 1 or 2.

Record only after verification:

```
credential:verified   (never before a second endpoint proves it)
credential:web        (a credential believed valid for the web UI)
access:admin|user     (only with a protected page or command output)
```

Never: change the password, create a user, or "fix" a default. That is a
configuration change on production, not evidence.

## The five failure modes

| failure | cause | fix |
|---|---|---|
| all three fail, no lockout | wrong branch (HTTPS vs HTTP, wrong port, alternate UI) | confirm the actual login endpoint before another attempt |
| lockout on attempt 2 | the device had prior attempts from someone else | stop; record the lockout evidence in the dossier; do not "wait and retry" |
| login succeeds, page loops | session needs a header/CSRF token/JWT | treat as auth-protocol work, not credential work |
| default works but is read-only | low-privilege account | record as `access:user`; the prize is the config, not root |
| credential from research fails | wrong model or firmware train | verify the model first; the default table is per-model |

## Do this next

1. Read the label/vendor KB/UPnP serial **before** the first attempt.
2. Look for `lockout`, `timeout`, `too many` in any prior probe output.
3. Set the budget: 3, or fewer.
4. Order candidates 1→5; write the order down before firing.
5. Fire **one** attempt, read the body, not just the status.
6. On success: verify on a protected page, then stop.
7. On lockout: stop the run's credential work for that host and say so.

## Sources

- Mirai and factory defaults — Hikvision advisory, https://www.hikvision.com/ueditor/net/upload/2017-08-29/94cee51a-aff0-4322-a6b7-cf06e9e9d271.pdf
- Mirai analysis — https://www.cloudsek.com/knowledge-base/mirai-botnet
- Verizon CR1000B guide (label fields, default login) — https://www.verizon.com/content/dam/verizon/support/consumer/documents/internet/verizon-cr1000b-router-guide.pdf
- FCC ID database (labels, internal photos, manuals) — https://fccid.io/
- MITRE ATT&CK T1078.001, Default Accounts — https://attack.mitre.org/techniques/T1078/001/
- MITRE ATT&CK T1110, Brute Force (and account lockout risk) — https://attack.mitre.org/techniques/T1110/
- CISA, Choosing and Protecting Passwords / default credential advisories — https://www.cisa.gov/secure-our-world/use-strong-passwords
- Local: `docs/ATTACK-FLOW.md` (three-attempt cap, LuCI cookie trap), `terranova/campaign.py` (`web-crack` then `web-crack-wide`)
