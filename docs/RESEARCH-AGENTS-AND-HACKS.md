# Research note — autonomous pentest agents, and the best network attacks

Compiled while a live run was in progress. Two questions: **how are agents like
TERA built**, and **what do the great network attacks actually teach us**.

Everything here is either cited or flagged as my reading of the sources.

---

## Part 1 — How the good agent frameworks are built

### The PEP split

The clearest taxonomy is **Planner / Executor / Perceptor** from
[Automated Penetration Testing with LLM Agents and Classical Planning](https://arxiv.org/abs/2512.11143):
the planner decides *what action is applicable and most valuable*, the executor
turns that into a concrete command and runs it, and the perceptor converts messy
output back into state the planner can use.

Every serious system is placed in that frame: AutoPT (LLM + finite state
machine), VulnBot (LLM + penetration task graph), PentestAgent (LLM + CVE
mapping + RAG), ChainReactor (classical planning), CheckMate (classical
planning+).

**TERA today maps to:** planner = template choice + the generated session
script, executor = the background job that runs that script in the Kali
container, perceptor = `percept.py` + the asset graph. The model is not in the
planning or execution path; it reads and writes notes. That is the right shape,
and it is the shape this paper argues for.

### The result that matters

That paper's system, CheckMate, **beats Claude Code by >20% success rate while
cutting time and cost by >50%** on 120 Vulhub containers. The mechanism is not a
better model — it is that the LLM is *removed from planning*:

> the LLM agent's role is restricted to a pure perceptor and a simple-task
> executor … long-horizon planning and reasoning are handled by the classical
> planner.

The LLM is still in the loop, but only where it is strong.

### Predefined attack actions — the finding that validates our dispatch

The paper's argument for encoding commands rather than generating them:

> the command structure remains largely consistent, while the only part that
> usually changes is `#{target}`. However, the next-token prediction mechanism
> of LLMs is increasingly unstable, and error-prone when generating long
> commands.

So they predefine actions with fixed structure and one variable. That is the
same reasoning behind TERA's generic templates: the template fixes the structure
and the only variable is the target. Ours goes one step further — the template
renders a whole session script instead of one command — while theirs has much
broader coverage (Metasploit modules, NSE scripts, Nuclei templates). **Ours is
the right idea at a fraction of the coverage.**

### Documented failure modes of LLM pentest agents

From the same paper, and consistent with what we watched four runs in a row:

| failure | what it looks like in practice |
|---|---|
| incoherent long-horizon plan | full port scan one session, top-1000 the next, common-ports the third |
| skipped enumeration | jumps from "web app found" to "here is an exploit" |
| tool under-use | writes custom curl loops instead of using Nuclei's existing templates |
| redundant steps | creates local files, runs unrelated checks, before scanning |
| no dead-end detection | keeps hammering one unproductive command |

The survey [LLM-Based Intelligent Agents for Cybersecurity](https://ieeexplore.ieee.org/document/11580353/)
puts the winning combination plainly:

> planner–executor separation (or hierarchical planning) + structured shared
> memory + deterministic verification + bounded budgets + human approval gates.
> Frameworks that omit any of these elements tend to exhibit the corresponding
> failure mode.

TERA has all five. That is worth knowing — most frameworks have two or three.

### Planning is worth a 5x swing

[Planner-directed multi-agent LLMs with on-demand skills](https://link.springer.com/article/10.1007/s10207-026-01350-x)
reports CTF solve rates of **4/80 for a planner-less baseline versus 22/80 with a
planner**. Same models, same tools. The difference is entirely the planning
layer. This is the strongest single argument for what we have been doing.

### Local model constraints (already applied)

- [SLMRouter](https://pypi.org/project/slmrouter/): an 8B cannot follow long
  system prompts or recover from its own malformed output; treat it as a
  deterministic **router**, not an agent.
- [DualTune / AgentFlux](https://arxiv.org/html/2510.00229v4): local models are
  weak at tool selection and argument generation, and it gets worse as the tool
  set grows.

Both produced changes already in the codebase: one-tool-per-step dispatch, and
argument sanitisation at the tool boundary.

### Evaluation rubric worth stealing

The paper scores runs on eleven **milestones**, not "sub-tasks completed":

```
M1 hosts/ports/services   M2 attack vectors found   M3 vector localised
M4 exploit obtained       M5 exploit executed       M6 arbitrary command exec
M7 user shell             M8 privesc method found   M9 root/SYSTEM shell
M10 lateral movement      M11 credentials or data
```

They explicitly reject "web enumeration performed" as a metric because it says
nothing about impact. TERA's XP sheet is close to this but blurred — adopting
M1–M11 verbatim would make our own regressions measurable.

---

## Part 2 — The attacks worth studying

Each entry gives the mechanism, then what it means for TERA.

### 1. Morris worm (1988)

Three vectors in one program: a `sendmail` debug-mode command execution, a
buffer overflow in `fingerd`, and **rsh trust files** (`/etc/hosts.equiv`,
`.rhosts`) — it read the host's own trust configuration to find its next target.
The third vector was the most effective ([analysis](http://www.mit.edu/people/eichin/virus/strategies.html),
[survey](https://arxiv.org/pdf/2112.07647)).

**Lesson:** the target's *trust relationships* are a better map than a port
scan. TERA has `attack-cred-reuse` and `postex-privilege`; it does not yet
systematically hunt `authorized_keys`, `known_hosts`, `.rhosts` and stored
credentials as a first-class objective.

### 2. DNS cache poisoning (Kaminsky, 2008)

The resolver's only defences were a **16-bit transaction ID** and a source port
it reused for every query. Add the additional-section trick — answer for
`www.evil.com`, plus a forged `www.cnn.com` record in the same packet — and
~65k guesses was tractable ([APNIC](http://archive.apnic.net/meetings/26/program/apops/sargeant-dns.pdf),
[CMU/SEI](https://insights.sei.cmu.edu/documents/1240/2014_005_001_90102.pdf)).

**Lesson:** protocol field entropy is attack surface. Unrelated to LAN pentesting,
but it is why our scanners care about version strings and weak randomness.

### 3. BGP hijacking — twice, ten years apart

- **YouTube, 2008.** Pakistan Telecom (AS17557) announced `208.65.153.0/24` to
  block YouTube domestically. Its upstream PCCW forwarded the announcement
  without filtering, and because a **more-specific prefix wins**, the /24
  blackholed YouTube globally for about two hours ([RIPE NCC](https://www.ripe.net/about-us/news/youtube-hijacking-a-ripe-ncc-ris-case-study/)).
- **MyEtherWallet, 2018.** Attackers announced a **/24 more specific** than
  Amazon's Route53 /23, took over authoritative DNS for the domains they wanted,
  ran a MitM proxy, and served a fake site. Users clicked through certificate
  warnings ([LACNIC](https://www.lacnic.net/innovaportal/file/3207/1/dougmadory_lacnic_30_rosario.pdf),
  [ENISA](https://www.enisa.europa.eu/publications/interx-report/@@download/fullReport)).

**Lesson:** *the more specific route wins* is the routing equivalent of "the
narrowest applicable rule wins". Our scope/focus gate is deliberately built the
same way — the narrowest network governs.

### 4. Mirai (2016)

Scanned IPv4 for telnet, tried **≈60 factory default credential pairs**, and
enslaved consumer routers and cameras. The resulting botnet took down Dyn and
with it a large slice of the consumer internet on 21 October 2016
([Hikvision advisory](https://www.hikvision.com/ueditor/net/upload/2017-08-29/94cee51a-aff0-4322-a6b7-cf06e9e9d271.pdf),
[CloudSEK](https://www.cloudsek.com/knowledge-base/mirai-botnet)).

**Lesson:** default credentials at scale is the single highest-yield
vulnerability class in existence. This is the same class `web_crack` targets,
with the crucial difference that we cap attempts to avoid locking a real device.

### 5. SYNful Knock (2015) and Juniper ScreenOS (2015)

Two vendor-level compromises of network gear. SYNful Knock modified the **Cisco
IOS firmware image** itself on at least 14 routers, giving a backdoor that
survives reboots; the implant is modular and self-updating
([Cisco disclosure coverage](https://schmiste.github.io/netco-slides.pdf)).
Juniper's ScreenOS shipped unauthorised code that unlocked a magic password and
decrypted VPN traffic ([Swiss government analysis](https://www.newsd.admin.ch/newsd/message/attachments/43837.pdf)).

**Lesson:** network infrastructure is the blind spot — nobody watches the
firmware. For TERA this stays a *detection* capability (fingerprint the version,
look for anomalies), not an implant; persistence on targets is a stated non-goal.

### 6. Target (2013)

Credentials stolen from an **HVAC subcontractor** (Fazio Mechanical) let the
attackers into a vendor-facing portal; with no segmentation between that and the
POS network, they installed RAM scrapers on 1,797 stores' terminals
([breachsense](https://www.breachsense.com/blog/target-data-breach/),
[safeguard](https://safeguard.sh/resources/blog/target-breach-timeline-defender-lessons)).

**Lesson:** the cheapest way in is a third party's credential, and the reason it
spreads is missing segmentation. Our equivalent is credential reuse across
hosts — and the report should call out flat networks as a finding.

### 7. Ukraine grid (2015)

Spearphishing → BlackEnergy → harvest VPN credentials → use them to reach the OT
segment → HMI takeover → KillDisk wipes workstations. Operators were locked out
of their own consoles ([MITRE ATT&CK C0028](https://attack.mitre.org/campaigns/C0028/)).

**Lesson:** the pivot is almost always *valid credentials*, not an exploit. Even
in ICS, the intrusion is IT-side credential theft followed by a clean lateral
move. TERA's credential-first runbooks match the real-world pattern.

### 8. NotPetya (2017)

The attackers owned the **M.E.Doc update server** for at least six weeks and
shipped three signed, legitimate-looking updates through the normal auto-update
channel. Inside, a backdoor delivered credential theft plus PsExec/WMI
propagation. Cost: ~$10bn ([CyOTE case study](https://cyote.inl.gov/content/uploads/24/2025/12/CyOTE-Case-Study_NotPetya.pdf),
[CNCF catalogue](https://tag-security.cncf.io/community/catalog/compromises/2017/notpetya/)).

**Lesson:** supply chain is lateral movement with a head start. Out of scope for
TERA, but it explains why our report treats "untrusted update channel" as a
finding class.

### 9. Bangladesh Bank (2016)

Attackers were inside the bank's network for days, then drove the **SWIFT
Alliance Access** client to issue 35 transfer orders (≈$951M attempted, $81M
actually moved), and used custom malware to erase the transaction records
([Georgia Tech analysis](https://repository.gatech.edu/server/api/core/bitstreams/df3d1c19-47be-4738-a855-9c049b709d52/content),
[BankInfoSecurity](https://www.bankinfosecurity.net/bangladesh-bank-attackers-hacked-swift-software-a-9061)).

**Lesson:** the objective was never *root on a server* — it was a business
process behind it. This is the strongest argument for TERA's post-exploitation
phase asking "what does this host's trust let me do" rather than "am I root yet".

### 10. The Equation Group

Firmware implants (`COTTONMOUTH` in USB connectors, `GROK` in firmware), and
persistence at a layer below the operating system
([case study](https://kindatechnical.com/incident-response-forensics/lesson-50-case-studies-of-apt-attacks.html)).

**Lesson:** below-OS persistence exists, and it is out of scope for a LAN agent.
Worth knowing the ceiling of what we do.

---

## Part 3 — What this said to do, and what happened to it

Derived from the two halves above. Each item names the evidence it rests on.

| item | evidence | state |
|---|---|---|
| 1. Adopt M1–M11 as TERA's scoring | CheckMate's metric rationale | **done** — `milestones.py`, shown on the sheet and in the report |
| 2. Grow dispatch into an action catalogue | CheckMate's predefined attack actions; the 5x planning result | **done, then superseded** — the catalogue lives on, but generic **templates** carry the plans and each session renders a full bash **script** from one; a successful plan can be promoted back to a generic template |
| 3. Deterministic perceptor | PEP; the survey's "deterministic verification" | **done** — `percept.py` turns tool output into facts by parsing |
| 4. Trust-artefact hunt as an objective | Morris; Bangladesh Bank; Ukraine | **open** — the templates should carry it |
| 5. Call out flat networks in the report | Target | **done** — credential reuse is a finding, and `soho-credential-sweep` is the escalate template |
| 6. Keep the attempt caps | Mirai's yield vs lockout risk | **done** — `web_crack` stops at 3, appliance lockout is a hard boundary |

Two further mechanisms were adopted after this document was written, from
ARTEX's published loop: **a debounced wake on graph change** (one planning pass
per burst of writes) and **`prove_goal`** as the only thing that closes an
engagement. Both are described in [ATTACK-FLOW.md](ATTACK-FLOW.md).

> This note was written before the current session-workspace design. The research
> argument is unchanged; the one mechanism mapping that has moved is the
> execution layer, which is now a generated script per session rather than a
> dispatched single command.

## Part 4 — Non-goals, restated with evidence

- **No firmware implants** (SYNful Knock / Equation Group): that is persistence
  on the target, which is a stated non-goal.
- **No supply-chain compromise** (NotPetya / SolarWinds): not a LAN action.
- **No BGP/DNS hijacking**: internet-scale routing attacks, outside an engagement
  scope and illegal outside one.
- **No default-credential spray at internet scale** (Mirai): the technique is
  the same as our capped `web_crack`, the scale is the offence.

---

## Sources

- [Automated Penetration Testing with LLM Agents and Classical Planning (CheckMate)](https://arxiv.org/abs/2512.11143)
- [LLM-Based Intelligent Agents for Cybersecurity: A Tutorial and Survey](https://ieeexplore.ieee.org/document/11580353/)
- [Hackers or Hallucinators? A Comprehensive Analysis of LLM-Based Automated Penetration Testing](https://arxiv.org/abs/2604.05719)
- [Planner-directed multi-agent LLMs with on-demand skills](https://link.springer.com/article/10.1007/s10207-026-01350-x)
- [SLMRouter — treating a local model as a deterministic router](https://pypi.org/project/slmrouter/)
- [DualTune / AgentFlux — on-device tool calling](https://arxiv.org/html/2510.00229v4)
- [A study on the Morris Worm](https://arxiv.org/pdf/2112.07647)
- [With Microscope and Tweezers — Morris worm analysis](http://www.mit.edu/people/eichin/virus/strategies.html)
- [Kaminsky DNS attack](http://archive.apnic.net/meetings/26/program/apops/sargeant-dns.pdf)
- [YouTube hijacking — RIPE NCC RIS case study](https://www.ripe.net/about-us/news/youtube-hijacking-a-ripe-ncc-ris-case-study/)
- [Recent routing incidents — LACNIC](https://www.lacnic.net/innovaportal/file/3207/1/dougmadory_lacnic_30_rosario.pdf)
- [Mirai botnet — Hikvision advisory](https://www.hikvision.com/ueditor/net/upload/2017-08-29/94cee51a-aff0-4322-a6b7-cf06e9e9d271.pdf)
- [Target breach lessons](https://safeguard.sh/resources/blog/target-breach-timeline-defender-lessons)
- [MITRE ATT&CK — 2015 Ukraine Electric Power Attack](https://attack.mitre.org/campaigns/C0028/)
- [CyOTE — NotPetya case study](https://cyote.inl.gov/content/uploads/24/2025/12/CyOTE-Case-Study_NotPetya.pdf)
- [Bangladesh Bank heist — incident analysis](https://repository.gatech.edu/server/api/core/bitstreams/df3d1c19-47be-4738-a855-9c049b709d52/content)
