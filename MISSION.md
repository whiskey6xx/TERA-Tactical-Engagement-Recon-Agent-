# Mission

**Put a capable, local, open-source penetration-testing agent in the hands of
every working-class person who wants to understand and secure their own
network — without a subscription, a cloud account, or a vendor deciding what
they are allowed to know.**

At **1.0**, TERA should be a single-click install on ordinary hardware: a
Steam Deck, a refurbished laptop, a Raspberry Pi, or a small home lab. It should
profile a network, explain what it found, and prove access with reproducible
evidence. It should be useful to a student, a tradesperson, a small-business
owner, or a privacy-conscious household — not only to a consultancy with a
five-figure tooling budget.

## The ethos

Hacking power has been concentrated in expensive platforms, closed appliances
and invitation-only communities. That concentration decides who gets to ask
questions about a network, whose findings are believed, and which research
becomes a product.

TERA-NOVA is an attempt to move that power into the open:

- **Local first.** Your network map, credentials and findings stay in your vault,
  on your disk. No telemetry, no cloud dependency, no vendor lock-in.
- **Auditable.** Every action is code you can read. The planner, policy guard,
  perceptor, campaign and evidence gate are ordinary Python.
- **Small-model friendly.** A 9B model on a 16 GB machine should be enough to
  reason with a good harness. Scale should not be the entry fee.
- **Evidence over vibes.** A model saying "I got access" is not access. A
  credential, a session, a command and its output are. `/evidence` is the
  contract.
- **Community-owned direction.** Forks, device classes, runbooks and regional
  legal guidance should be contributed by the people who use them. The people
  who use this technology should democratically decide where it goes; no single
  company should own the roadmap.
- **Safety is structural.** Scope, authorization, approvals and the "never do
  this" list in each device class live in code and documentation, not in a
  promise.

## What 1.0 means

1. One-click installer for Linux (and a documented path for macOS/WSL).
2. A model that runs out of the box on 8–16 GB, with a no-model fallback for
   reconnaissance.
3. Utility and attack modes that a non-expert can operate safely.
4. A library that identifies and reasons about consumer routers, enterprise
   firewalls, switches, appliances, identity systems and modern servers.
5. Proof, not claims: every access statement has a command, output and a
   confirmation step.
6. A community process for templates, runbooks, translations and legal notes.

## The line

**Use it only on systems you own or have explicit written permission to test.**
Open source does not mean unaccountable. The project will never include
internet-wide scanning, persistence, evasion, destructive actions or
"fire-and-forget" exploitation. Read [LEGAL.md](LEGAL.md).
