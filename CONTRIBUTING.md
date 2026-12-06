# Contributing

TERA-NOVA is built to be forked. Contributions are welcome from operators,
developers, writers, translators and people who just want their router
supported.

## Ground rules

- Authorized testing only. Examples and tests use documentation ranges and
  disposable local targets.
- No persistence, evasion, destructive actions or mass exploitation.
- Keep the safety rails: scope, approval, credential budget, evidence.
- One change per pull request; include a test or a library validation.
- Be decent. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Development setup

```bash
git clone https://github.com/whiskey6xx/TERA-Tactical-Engagement-Recon-Agent-.git
cd TERA-Tactical-Engagement-Recon-Agent-
./install.sh
./venv/bin/python main.py --doctor
```

TERA needs a local Ollama (or any OpenAI-compatible endpoint) for model-driven
modes. `TERANOVA_LLM_BASE` points at an OpenAI-compatible server.

## Tests

```bash
./venv/bin/python scripts/smoke.py      # 208 core checks, temp vault
./venv/bin/python scripts/qa_0_2.py     # campaign, proof, fresh, sessions
./venv/bin/python scripts/qa_library.py # every template/tool/KB/runbook
```

The TUI can be rendered headlessly at Steam Deck size:

```bash
./venv/bin/python scripts/tui_probe.py --wait 14 --send "/status"
```

## Adding a device class

1. **Template** — `vault/templates/<class>/<id>.yaml`. Required: `id`, `name`,
   `stage`, `applies_to`, `requires`, `signature`, `steps`, `success`, `noise`,
   `blast`. Use only `tools.CATALOG`; read-only shell is allowed, writes are not.
2. **KB note** — `vault/kb/<class>/<topic>.md` with `type: kb`, sources, and a
   "never do this" section.
3. **Runbook** — `vault/runbooks/attack-<class>/<name>/RUNBOOK.md` with
   front-matter and a decision tree.
4. Run `scripts/qa_library.py`; a template that cannot render is a bug.
5. Open a PR with the device class, the evidence behind the defaults/CVEs, and
   the legal/safety notes.

## Code

- Python 3.10+ (the reference machine is Python 3.14 on a Steam Deck).
- Standard library first; keep dependencies lean.
- Keep context budgets small: the model is a 9B on 16 GB.
- Add a regression test for a bug you fix.
- Update docs when behavior changes.

## Commit style

Short imperative subject; explain *why* in the body. Don't commit generated
caches, model weights, vault sessions or a real engagement vault.

## License

By contributing you agree your contribution is licensed under the project's
MIT License. No CLA, no copyright assignment.
