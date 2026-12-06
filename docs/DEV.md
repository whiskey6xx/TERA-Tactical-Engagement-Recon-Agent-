# Development

## Setup

```bash
git clone https://github.com/whiskey6xx/TERA-Tactical-Engagement-Recon-Agent-.git
cd TERA-Tactical-Engagement-Recon-Agent-
./install.sh
./venv/bin/python main.py --doctor
```

Python 3.10+ is required; the reference is Python 3.14 on a Steam Deck.

## Run

```bash
./tera                       # TUI
./tn                         # TUI
./tn --doctor                # environment check
./tn --mode attack --scope 192.168.1.0/24 --authorized --goal "..."
```

The TUI can be rendered headlessly for screenshots/tests:

```bash
./venv/bin/python scripts/tui_probe.py --wait 14 --send "/status"
./venv/bin/python scripts/tui_probe.py --wait 14 --send "/help attack"
```

## Tests

```bash
./venv/bin/python scripts/smoke.py        # 208 checks, temp vault
./venv/bin/python scripts/qa_0_2.py       # 10 checks incl. proof & /fresh
./venv/bin/python scripts/qa_library.py   # every template/KB/runbook
```

Tests never scan a real network; they use documentation ranges and stubs. A
temporary vault is created with `TERANOVA_VAULT`, so your engagement data is
not touched.

Hosted CI is intentionally not included: this repository uses Git's SHA-256
object format, which `actions/checkout` cannot currently fetch. Run the suite
locally before a pull request.

## Adding a template

1. Read `docs/ADD-A-TEMPLATE.md`.
2. Put it under `vault/templates/<class>/<id>.yaml`.
3. Use only tools from `terranova.tools.CATALOG`.
4. Run `scripts/qa_library.py` — a template that cannot render fails CI.
5. Test against a disposable local target or a documentation-only stub.

Templates must be read-only unless the class is explicitly an approved access
path. No `rm`, no writes, no factory resets, no persistence.

## Adding a tool

- Define the model-facing class and register it in `CATALOG`.
- Classify blast radius in `approval.py`.
- Add allowlist/parse rules in `policy.py` if it shells out.
- Add smoke coverage for output parsing and policy.
- Update `docs/TOOLS.md` and the count in README/tests.

## Campaign changes

`campaign.py` is the heart. Keep the invariants:

- one hypothesis per pass;
- stable fingerprints;
- host-scoped facts;
- explicit credential budget;
- evidence before access;
- strategist cannot execute;
- a slow model never dead-ends the run.

Add a regression test in `scripts/qa_0_2.py` for any proof/campaign bug.

## Style

- Python 3.10+ syntax, `from __future__ import annotations`.
- Standard library first; pin dependencies deliberately.
- Keep prompts bounded; measure characters, not vibes.
- Comments explain *why* (safety, a past bug), not *what*.

## Releasing

1. Update `terranova/__init__.py` and `requirements.txt` comments.
2. Run all tests and `qa_library`.
3. `git tag -a vX.Y.Z -m ...`
4. Write release notes: features, breaking changes, migration, known issues.
5. Never attach a real vault, model weights or credentials to a release.
