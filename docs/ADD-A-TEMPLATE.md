# Adding a template

An attack template is **one generic YAML file in the live vault library**:
`vault/templates/`. On first run a seed module in the package populates that
folder; from then on the vault copy is the library — edit it freely and the
planner reloads on mtime, with no restart. Auto-created generic templates land
here too.

```
vault/templates/
  devices/    per-device-class automation (routers, Windows, NAS, printers, ...)
  network/    whole-network sweeps and discovery
  scenarios/  composite campaigns (full takeover, credential sweep, SNMP)
  wireless/   radio link, MAC rotation, monitor capture, isolation workarounds
```

> **Templates are generic.** A template is the pattern, not the run. It contains
> placeholders such as `{target}`, `{url}` and `{net}` and **never** a host, IP,
> session id or fact value baked in. TERA renders it into a script for one
> session; the template itself stays reusable by every session.

Who writes what:

| file | written by | lifetime |
|---|---|---|
| `vault/templates/<category>/<id>.yaml` | the seeded library, you, or `/promote` | permanent, generic |
| `vault/sessions/<id>/scripts/<job>.sh` | TERA at pick time | one session |
| `vault/sessions/<id>/plans/<time>_<id>.yaml` | TERA after a run | one session (audit) |
| `vault/runbooks/<runbook>/` | you / `scripts/seed-runbooks.py` / thinking mode | permanent, scenario reference |
| `vault/skills/<skill>/SKILL.md` | `scripts/seed-skills.py` via `terranova/seedskills_internal.py` | permanent, internal operations |

Before writing one, read the relevant **internal skills** with `skill_read`
(always available): `tera-templates` for this contract, `tera-workflow` for the
pass that uses it, `tera-jobs` for how the generated script runs and is
monitored. The scenario **runbooks** in `vault/runbooks/` are a different layer
— read those when planning a device class, with `runbook_read`.

If you find yourself wanting a per-host copy of a template, you do not: the
session script is that copy, and it is generated automatically. See
[LEARNING.md](LEARNING.md) for how a half-working script is refined.

---

## The file

```yaml
id: soho-router-access              # unique, kebab-case
name: SOHO router access            # shown in the console and the report
class: [web-appliance, network-device]   # target classes this fits
category: devices                   # devices | network | scenarios | wireless
stage: access                       # identify | access | escalate
requires: [web:ui]                  # facts that must ALL hold
signature: [device:model, upnp:exposed, web:ui]   # facts where ANY makes it "the" fit
success: [credential:web, access:admin]           # any one ends the template
produces: [credential:web, device:model]
noise: medium                       # low | medium | high (tie-break)
blast: high                         # low | medium | high (gates approval)
timeout: 900                        # seconds for the whole plan

script: |
  # Generic automation body. Placeholders are replaced for one session:
  # {target} -> the host, {url} -> https://<host>/, {net} -> the engagement CIDR.
  echo "[*] identity on {target}"
  timeout 20 curl -sk -o /dev/null -w 'https=%{http_code}\n' {url} || true

  echo "[*] vendor defaults and the serial (capped at three attempts)"
  timeout 60 curl -sk {url} | grep -Eio 'serial[^<]*' | head -3 || true

  echo "[*] login endpoint behaviour"
  timeout 20 curl -sk -o /dev/null -w 'login.cgi=%{http_code}\n' {url}login.cgi || true
```

A template is **metadata plus an optional `script:` bash body**. Older templates
may also express their automation as structured `steps:` (a tool step or a shell
`run:`); both forms render the same placeholders and both end up as a session
script. Write whichever is clearer — the contract is the same.

## The fields that matter

| field | meaning |
|---|---|
| `id` | unique and stable; `/promote` and the console refer to it |
| `class` | the target classes this applies to (from `terranova/profile.py`); empty means any |
| `category` | the folder: `devices`, `network`, `scenarios`, `wireless` |
| `stage` | `identify` runs before `access`, which runs before `escalate` |
| `requires` | facts that must **all** hold, or the template is not applicable |
| `signature` | facts where **any one** makes this *the* fit. Without it, a template with `requires: [host:live]` is chosen for everything |
| `success` | any one of these facts ends the template and moves the loop on |
| `noise` / `blast` | pacing tie-break / approval gate (`high` asks the operator) |
| `script` | the bash automation body, rendered per session |
| `steps` | optional structured form of the same automation |

### Placeholders

| placeholder | becomes |
|---|---|
| `{target}` | the host being attacked |
| `{url}` | `https://<target>/` |
| `{net}` | the engagement network, e.g. `192.168.1.0/24` |
| `{serial}` | the device serial, if a probe found one |
| `{model}` | the device model, if a probe found one |
| `{wordlist}` | a wordlist name |

`%{http_code}` is a curl directive and is left alone. A template that uses
`{net}` scans the whole network, so it is **refused** on a focused engagement —
that is deliberate.

## Runbook linkage

A template does not replace the runbook. When TERA writes the session script it
reads the runbook for the template's target class from `vault/runbooks/`:

| class | runbook |
|---|---|
| `web-appliance` | `attack-router` |
| `network-device` | `attack-network-gear` |
| `windows` | `attack-windows` |
| `macos` | `attack-macos` |
| `linux` / `server` | `attack-server` |
| `printer` | `attack-printer` |
| `camera` | `attack-camera` |
| `nas` | `attack-nas` |
| `iot` | `attack-iot` |
| `mobile-hotspot` / `phone` | `attack-mobile-hotspot` |
| anything unidentified | `attack-vuln-scan` |

The runbook is **scenario reference** — steps, decision trees, success signals,
boundaries — not a command list. It makes the generated script specific without
making the template specific. Runbooks live in `vault/runbooks/` and are seeded
with `./venv/bin/python scripts/seed-runbooks.py`; `scripts/seed-skills.py` seeds the
internal skills into `vault/skills/` via `terranova/seedskills_internal.py`.

---

## What happens to a template after it is picked

```
vault/templates/<category>/<id>.yaml          the generic pattern (stays generic)
        │  planner: choose by data + facts, read the class runbook
        ▼
vault/sessions/<id>/scripts/<job>.sh         the full bash automation for this run
        │  run_script: start as a background job in tera-kali
        ▼
job status via job_status + log tail          timed checks, not a blocking wait
        │  executor: exit code + facts
        ▼
vault/sessions/<id>/plans/<time>_<id>.yaml   the rendered instance (audit)
```

Execution is **background**: a full nmap sweep, a nuclei batch or a generated
orchestration can run for minutes while the interface and the model stay
responsive. The pass starts the script, keeps the job id, and checks it with
`job_status` every N seconds. A job that is still running when the pass ends is
simply re-checked on the next pass — it is never re-started blindly.

`blast: high` templates ask for `/confirm <token>` before the script starts
(unless `/auto on`). That gate is shared with the model's own `run_script` calls:
the operator cannot tell, and does not need to tell, whether a script came from a
template or from the model.

---

## Growing the library from a run

- **`/promote <session plan instance>`** turns a rendered instance from
  `vault/sessions/<id>/plans/` back into a generic `vault/templates/` entry with the
  placeholders restored (`192.168.1.1` → `{target}`,
  `https://192.168.1.1/` → `{url}`). It is the only path from a session script
  back into the library.
- **Only generic values survive.** `/promote` refuses to bake a host, an IP, a
  session id or a device fact into the template; those become placeholders or are
  dropped. The promoted file lands in `vault/templates/` and is live
  immediately. Review it before relying on it.
- **Refine in the session, not the library.** If a plan half-worked, the next
  pass writes a new version of the *session script* with the working steps kept
  and the failing ones marked non-blocking. That refinement stays in the
  session; promote it only when it is a pattern other sessions should start from.

---

## Rules worth following

1. **Generic only.** No hosts, IPs, session ids or fact values. If a value
   changes per engagement, it is a placeholder or it does not belong.
2. **Identify before you attack.** A template that guesses wastes a pass.
3. **Quiet first.** Order the cheapest, least noisy checks first; `noise` is the
   tie-break when two templates fit equally.
4. **Say what success is.** A template with no reachable `success` fact will run
   and look like a failure no matter what it found.
5. **Keep it short.** Every step costs wall-clock on a Deck. Four to six checks
   is a good ceiling; start the long scans with `run_script`, not inline.
6. **Use real commands.** The smoke suite parses every template and fails if a
   tool step names a tool that is not in `tools.CATALOG`.
7. **Boundaries do not move.** No persistence, no anti-forensics, no destructive
   commands in a template body — the policy layer will refuse them anyway.
8. **Read the internal skills first.** `skill_read tera-templates` before writing,
   `tera-workflow` for the pass and `tera-jobs` for background execution. The
   runbook (`runbook_read`) is the scenario, not the template contract.

## Testing it

```bash
# parses every template in vault/templates/ and checks tools/classes
./venv/bin/python scripts/smoke.py

# read the script the template would actually produce for a target
./venv/bin/python -c "
from terranova import planner
facts = {'host:live','port:443','web:ui','device:model=CR1000B'}
t = planner.choose(facts, 'web-appliance')
print(planner.render_script(t, '192.168.1.1', facts))
"
```

The rendered script is the thing to read: if the commands look wrong, they are
wrong. Run it against a lab target before trusting it in an engagement.
