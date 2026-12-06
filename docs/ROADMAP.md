# Roadmap

## Now — 0.2 alpha

- Campaign engine with persisted state, fingerprint dedupe and proof gate.
- Utility/attack/thinking/dream modes; 3-pane streaming TUI.
- 98-template class library, 41 curated KB notes, 54 runbooks.
- Public-web, NVD, Exploit-DB and MSF research.
- DeepHat / Qwen / OpenAI-compatible routes.
- Session resume, evidence command, `/fresh`.
- Steam Deck tuning: 8–16k context, SD-card workbench, bounded scans.

## 0.3 — operator polish

- First-run wizard: scope, authorization, model, network check.
- One-command Kali container bootstrap with a validated tool manifest.
- Better long-run dashboards: cost, tokens, per-host progress, ETA.
- Campaign review UI: approve/defer/reprioritise hypotheses.
- More parser tests for exploit output and session proof.

## 0.4 — library and community

- Community template contribution flow with CI validation.
- More device classes: ISP gateways by region, industrial/OT read-only,
  printers, VoIP, NAS, hypervisors.
- Translations of the README/quickstart and command help.
- Legal notes per jurisdiction (not legal advice).

## 0.5 — packaging

- Signed AppImage/Flatpak and a `.deb`/AUR package.
- Bundled model runtime option (llama.cpp/Ollama) with model auto-fit.
- Reproducible builds and SBOM.
- Offline install bundle for air-gapped labs.

## 1.0 — single click

The 1.0 promise:

1. **One installer per platform.** Linux first; macOS/WSL documented.
2. **No terminal required for setup.** Desktop entry, first-run wizard,
   model download with a size/RAM recommendation.
3. **A safe default.** Scope starts empty, authorization off, auto off.
4. **Proof is the product.** Every win has `/evidence` and a report section.
5. **Community-owned library.** A reviewed contribution path and a stable
   template schema.
6. **Honest limits.** Documented hardware floor, model caveats, legal line.

## Non-goals

- Internet-wide scanning or mass exploitation.
- Persistence, evasion, anti-forensics, destructive actions.
- Cloud-only operation or telemetry.
- Targeting people rather than systems.
- A model that claims access without evidence.

## How to help

Pick a device class, a parser test, a translation, or a packaging target. Open
an issue with the exact model/hardware and what failed. See
[CONTRIBUTING.md](../CONTRIBUTING.md).
