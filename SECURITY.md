# Security policy

## Supported versions

The current development line is 0.2.x. Security fixes land on `main`.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** (Security → Report a
vulnerability) rather than a public issue. Include:

- the affected file/command,
- a minimal reproduction against a disposable local target,
- the impact (scope escape, command injection, credential exposure, etc.),
- any suggested fix.

Do not include live credentials, personal data, customer IPs or third-party
targets. We aim to acknowledge within 7 days.

## The security model

TERA-NOVA is an agent that can run scanners and credential tests. Its safety
model is layered:

- **Scope guard** — every target must be inside the declared engagement; excluded
  hosts are refused and omitted from sweeps.
- **Policy allowlist** — shell commands are parsed, not run through a free shell;
  dangerous flags and destructive verbs are blocked.
- **Approval gates** — high-blast actions need `/approve` or an explicit
  `/auto on`; the campaign defers rather than waiting forever.
- **Credential budget** — a per-host attempt cap prevents lockout loops.
- **Evidence gate** — an access claim without a command, output, timestamp and
  confirmation step is retracted, not reported as a win.
- **No persistence/evasion** — not implemented, and not accepted as a feature.

## Agent-specific risks

- **Prompt injection** from web pages or tool output is treated as untrusted
  data. The model may still be influenced; review high-blast actions.
- **The model can be wrong.** `/evidence` and `/report` are the source of truth,
  not the model's prose.
- **Local model endpoints** are unauthenticated by default. Bind Ollama/vLLM to
  localhost or a trusted network.
- **The Kali container is powerful.** Do not run the agent as root, and do not
  mount sensitive host directories into it.

## Secrets

Never commit `.env`, tokens, model keys, credentials or a real vault. The
repository's `.gitignore` excludes them; verify with `git status` before a push.
