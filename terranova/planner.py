"""Attack plan templates, and the planner that turns one into a runnable plan.

The model cannot be trusted to choose every command on this hardware, and it
does not have to be. The shape is:

    recon facts  ->  pick a template  ->  render it  ->  run it  ->  review

A template is a YAML file that names the situation it applies to, the facts it
needs, the steps to run, and what success looks like. Rendering substitutes the
target context into those steps. Running is the executor's job; reviewing is a
matter of checking the facts the run produced.

This is the same design as the published systems that beat a frontier agent -
predefined actions with the target as the only variable - but the actions are
whole plans rather than single commands.
"""

from __future__ import annotations

import os

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# ONE library, one source of truth: the vault's templates/ folder. The package
# only seeds it on first run. A per-target or per-session copy is how hostnames
# leak between engagements; auto-created templates are generic and land here too.
def _template_dir() -> Path:
    from . import config

    return config.VAULT_DIR / "templates"


class _TemplateDir:
    """Lazy path so tests and fresh vaults resolve after config binds."""

    def __fspath__(self) -> str:
        return str(_template_dir())

    def __truediv__(self, other):
        return _template_dir() / other

    def mkdir(self, *args, **kwargs):
        return _template_dir().mkdir(*args, **kwargs)


TEMPLATE_DIR = _TemplateDir()

# Operator and learned templates live in the vault, beside the engagement data.
# They load after the shipped library and override it by id, so a template can
# be edited in the vault without touching the code.

# Facts a template may reference as {placeholder} in its arguments.
PLACEHOLDERS = ("target", "url", "net", "serial", "model", "wordlist")

_CACHE: dict[str, tuple[float, "Template"]] = {}


@dataclass(frozen=True)
class Step:
    name: str
    tool: str = ""
    args: dict = field(default_factory=dict)
    run: str = ""
    keep_going: bool = False
    depends_on: str = ""          # a fact that must hold before this step runs
    host: bool = False            # run on the host, not in the container
    background: bool = False      # long script: start a job, read its log later

    @property
    def is_shell(self) -> bool:
        return bool(self.run)


@dataclass(frozen=True)
class Template:
    id: str
    name: str
    applies_to: tuple[str, ...]
    requires: tuple[str, ...]
    steps: tuple[Step, ...]
    success: tuple[str, ...]
    signature: tuple[str, ...] = ()
    produces: tuple[str, ...] = ()
    noise: str = "medium"
    stage: str = "identify"
    blast: str = "low"
    timeout: int = 600
    script: str = ""              # bash automation body, rendered per target
    not_for: tuple[str, ...] = ()     # classes this must never be used on
    source: str = ""
    # lineage: an edit is tied to the host it was made for, a composition to
    # the facts it was built from
    composed_for: str = ""

    def applicable(self, facts: set[str], kind: str) -> bool:
        """Does this template fit what we know about the target?

        `requires` must all hold. `signature` is the set of facts that make this
        template *the* fit rather than merely a permissible one - a printer
        template needs something that says printer, or it will be chosen for a
        router that happens to answer HTTP.
        """
        if self.applies_to and kind not in self.applies_to:
            return False
        if self.not_for and kind in self.not_for:
            return False
        if not all(_holds(need, facts) for need in self.requires):
            return False
        if self.signature:
            return any(_holds(need, facts) for need in self.signature)
        return True

    def score(self, facts: set[str]) -> int:
        """How much of the template's signature the target actually matches.

        Proof beats a plausible guess: a template that names two facts we have
        outranks one that happens to be permitted by a single generic fact.
        A vendor/family signature is worth extra: SonicWall's own plan must
        beat a generic consumer-router guess on the same web facts.
        """
        needs = self.signature or self.requires
        base = sum(1 for need in needs if _holds(need, facts))
        specific = sum(1 for need in needs
                       if (need in ("device:vendor", "device:family")
                           or need.startswith(("device:vendor=", "device:family=")))
                       and _holds(need, facts))
        return base + 2 * specific


def _holds(need: str, facts: set[str]) -> bool:
    """A bare kind matches a valued fact: 'service:smb' ~ 'service:smb'."""
    if need in facts:
        return True
    return any(fact.startswith(need + "=") for fact in facts)


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------


def load(directory: Path | None = None) -> list[Template]:
    """Every template on disk: the shipped library, then the vault's.

    A vault template with the same id replaces the shipped one, so an operator
    (or TERA later) can refine a plan without editing the package.
    """
    found: list[Template] = []
    directories: list[Path] = [Path(directory)] if directory else [_template_dir()]
    for one_directory in directories:
        found.extend(_load_dir(one_directory))
    # later directories win
    by_id: dict[str, Template] = {}
    for template in found:
        by_id[template.id] = template
    return list(by_id.values())


def _load_dir(directory: Path) -> list[Template]:
    """Load a directory of templates, including edited/ and composed/ copies.

    `_drafts/` is skipped on purpose: a repair draft is a proposal for an
    operator, not a plan the run may execute.
    """
    found: list[Template] = []
    for path in sorted(Path(directory).rglob("*.yaml")):
        if "_drafts" in path.parts:
            continue
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        cached = _CACHE.get(str(path))
        if cached is not None and cached[0] == mtime:
            found.append(cached[1])
            continue
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        template = _parse(raw, path)
        if template is not None:
            _CACHE[str(path)] = (mtime, template)
            found.append(template)
    return found


# A template may describe a narrower class than the classifier can prove
# (an enterprise firewall is still a network device). Map the specific label
# onto the broad kind the asset graph actually produces.
_KIND_ALIASES = {
    "firewall": "network-device", "switch": "network-device",
    "router": "network-device", "vpn": "network-device",
    "gateway": "network-device", "hypervisor": "server",
    "load-balancer": "server", "mail": "server", "database": "server",
    "container": "server", "cloud": "server", "identity": "windows",
    "voip": "embedded", "ups": "embedded", "bmc": "embedded",
    "appliance": "web-appliance", "printer": "printer", "camera": "camera",
    "nas": "nas",
}


def _kinds(values) -> tuple[str, ...]:
    return tuple(_KIND_ALIASES.get(str(value), str(value)) for value in values or ())


def _parse(raw: dict, path: Path) -> Template | None:
    if not isinstance(raw, dict) or not raw.get("id"):
        return None
    steps: list[Step] = []
    for entry in raw.get("steps") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        steps.append(
            Step(
                name=str(entry["name"]),
                tool=str(entry.get("tool") or ""),
                args=dict(entry.get("args") or {}),
                run=str(entry.get("run") or ""),
                keep_going=bool(entry.get("keep_going")),
                depends_on=str(entry.get("depends_on") or ""),
                host=bool(entry.get("host")),
                background=bool(entry.get("background")),
            )
        )
    if not steps and not raw.get("script"):
        return None
    return Template(
        id=str(raw["id"]),
        name=str(raw.get("name") or raw["id"]),
        applies_to=_kinds(raw.get("applies_to")),
        requires=tuple(raw.get("requires") or ()),
        signature=tuple(raw.get("signature") or ()),
        steps=tuple(steps),
        success=tuple(raw.get("success") or ()),
        produces=tuple(raw.get("produces") or ()),
        noise=str(raw.get("noise") or "medium"),
        stage=str(raw.get("stage") or "identify"),
        blast=str(raw.get("blast") or "low"),
        timeout=int(raw.get("timeout") or 600),
        not_for=_kinds(raw.get("not_for")),
        script=str(raw.get("script") or ""),
        source=path.name,
        composed_for=str(raw.get("composed_for") or ""),
    )


def load_generated(task: str) -> list[Template]:
    """Rendered plan instances for a session (audit trail), newest last."""
    from . import sessionreg, workspace

    session = ""
    for entry in sessionreg.entries():
        if str(entry.get("task") or "") == vault.slug(task):
            session = str(entry.get("id") or "")
            break
    folder = workspace.plans(session) if session else None
    if folder is None or not folder.exists():
        return []
    found: list[Template] = []
    for path in sorted(folder.glob("*.yaml")):
        try:
            import yaml as _yaml

            raw = _yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, Exception):  # noqa: BLE001
            continue
        template = _parse(raw, path) if isinstance(raw, dict) else None
        if template is not None:
            found.append(template)
    return found


def index() -> dict[str, Template]:
    return {template.id: template for template in load()}


# ---------------------------------------------------------------------------
# choosing
# ---------------------------------------------------------------------------


def choose(facts: set[str], kind: str, tried: set[str] | None = None) -> Template | None:
    """The best template for this target that has not been tried yet."""
    tried = tried or set()
    candidates = [
        template
        for template in load()
        if template.id not in tried and template.applicable(facts, kind)
    ]
    # a template is "done" only when it has actually been tried AND its success
    # facts are held. Untried templates are always candidates: a success fact can
    # arrive from another template's work (an exposure found by a scan) and used
    # to disable a template that had never run.
    candidates = [
        t for t in candidates
        if t.id not in tried or not _already_done(t, facts)
    ]
    if kind in ("unknown", "", "device"):
        # no identity yet: discovery and fingerprinting only. This is what
        # stops a phone hotspot being treated as a router because it answers on
        # port 80 with something.
        identifying = [t for t in candidates if t.stage == "identify"]
        if identifying:
            candidates = identifying
        else:
            return None
    if not candidates:
        return None
    # Once the host has a vendor/model, stop spending passes on generic
    # identification: move to the doors. Access templates are still filtered by
    # requires/signature above, so this cannot pick a plan that does not fit.
    # A model alone can still be a guess (a web title says "router"); a vendor
    # or family fact is the strong identity that justifies moving to access.
    strong = any(fact.startswith(("device:vendor=", "device:family="))
                 for fact in facts)
    versioned = any(fact.startswith(("device:model=", "device:firmware=",
                                     "app:version="))
                    for fact in facts)
    identified = strong and versioned
    if identified:
        access = [template for template in candidates if template.stage == "access"]
        if access:
            candidates = access
        family = next((fact.split("=", 1)[1] for fact in facts
                       if fact.startswith("device:family=") and "=" in fact), "")
        if family:
            scoped = [template for template in candidates
                      if any(need in ("device:vendor", "device:family")
                             or need.startswith(("device:vendor=", "device:family="))
                             for need in (*template.requires, *template.signature))]
            if scoped:
                candidates = scoped
    # identify before access before escalate; then best fit; then what has
    # actually worked here before; then quietest.
    stage_order = {"identify": 0, "access": 1, "escalate": 2}
    noise_order = {"low": 0, "medium": 1, "high": 2}
    history = track_record(kind)

    def wins(template: Template) -> float:
        succeeded, attempts = history.get(template.id, (0, 0))
        if not attempts:
            return 0.5                 # unknown: neutral, neither trusted nor avoided
        return succeeded / attempts

    candidates.sort(
        key=lambda t: (
            stage_order.get(t.stage, 1),
            -t.score(facts),
            -wins(t),
            noise_order.get(t.noise, 1),
            t.id,
        )
    )
    return candidates[0]


def _already_done(template: Template, facts: set[str]) -> bool:
    """True when this template has nothing left to establish.

    Success is "any of these facts ends it": a template that can finish either
    by identifying the box or by finding a hidden path is done once it has
    done one of them.
    """
    return bool(template.success) and any(_holds(need, facts) for need in template.success)


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------


@dataclass
class Plan:
    template: Template
    target: str
    steps: list[tuple[Step, dict | str]]      # (step, rendered dict or command)

    def scans_network(self) -> bool:
        """True when this plan touches more than the one target."""
        return any(isinstance(r, str) and "{net}" in r for _s, r in self.steps) or any(
            isinstance(r, str) and "/24" in r for _s, r in self.steps
        )

    def describe(self) -> str:
        lines = [f"{self.template.id} on {self.target} ({len(self.steps)} steps)"]
        for step, rendered in self.steps:
            what = rendered if isinstance(rendered, str) else f"{step.tool}({_fmt(rendered)})"
            lines.append(f"  - {step.name}: {what}")
        return "\n".join(lines)

    def script(self) -> str:
        """The shell half of the plan, marked so the executor can parse it."""
        out = ["#!/bin/sh", "set -u", f"# {self.template.name} against {self.target}"]
        for step, rendered in self.steps:
            if not isinstance(rendered, str):
                out.append(f"# (in-process) {step.name}")
                continue
            out.append(f"echo '### TERA STEP: {step.name}'")
            out.append(rendered)
            out.append("echo \"### TERA RESULT: " + step.name + " exit=$?\"")
        return "\n".join(out) + "\n"


def _fmt(args: dict) -> str:
    return ", ".join(f"{key}={value}" for key, value in args.items())


def render(template: Template, target: str, facts: set[str] | None = None,
           url: str = "", net: str = "") -> Plan:
    """Fill the template's placeholders from the target and the collected facts."""
    facts = facts or set()
    context = {
        "target": target,
        "url": url or f"https://{target}/",
        "net": net or f"{target}/32",
        "serial": _fact_value(facts, "device:serial"),
        "model": _fact_value(facts, "device:model"),
        "wordlist": "common",
    }
    steps: list[tuple[Step, dict | str]] = []
    for step in template.steps:
        if step.is_shell:
            steps.append((step, _substitute(step.run, context)))
        else:
            args = {key: _substitute(str(value), context) for key, value in step.args.items()}
            steps.append((step, args))
    return Plan(template=template, target=target, steps=steps)


def _fact_value(facts: set[str], key: str) -> str:
    for fact in facts:
        if fact.startswith(key + "="):
            return fact.split("=", 1)[1]
    return ""


def _substitute(text: str, context: dict[str, str]) -> str:
    def repl(match: re.Match) -> str:
        return context.get(match.group(1), match.group(0))

    return re.sub(r"\{(\w+)\}", repl, text)


# ---------------------------------------------------------------------------
# executed instances: the rendered plan, kept so the next run can learn from it
# ---------------------------------------------------------------------------


def save_instance(plan: "Plan", report=None, session: str = "") -> str:
    """Write the plan as it was actually run, into the vault.

    The shipped template is a pattern; this is the concrete plan a target got -
    every placeholder resolved, every step that ran, and the outcome. Keeping it
    is what lets a later run (or an operator) see which rendered form worked,
    instead of re-deriving it from nothing.
    """
    import datetime as _dt

    from . import config, workspace as workspace_mod

    folder = (workspace_mod.plans(session) if session
              else config.VAULT_DIR / "sessions" / "_system" / "plans")
    if folder is None:
        return ""
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        return ""

    stamp = _dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    safe_host = plan.target.replace(".", "-").replace(":", "-")
    path = folder / f"{stamp}_{plan.template.id}_{safe_host}.yaml"

    try:
        import yaml as _yaml
    except ImportError:
        _yaml = None

    document = {
        "template": plan.template.id,
        "target": plan.target,
        "ran_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "stage": plan.template.stage,
        "succeeded": bool(getattr(report, "succeeded", False)),
        "facts": sorted(getattr(report, "facts", set()) or ()),
        "steps": [
            {
                "name": step.name,
                "tool": step.tool or "",
                "run": rendered if isinstance(rendered, str) else "",
                "args": rendered if isinstance(rendered, dict) else {},
                **(
                    {
                        "ok": result_ok,
                        "output": (result_out or "")[:400],
                    }
                    if report is not None
                    else {}
                ),
            }
            for step, rendered in plan.steps
            for result_ok, result_out in [_result_for(report, step.name)]
        ],
    }
    try:
        text = (_yaml.safe_dump(document, sort_keys=False, width=100)
                if _yaml is not None else repr(document))
    except Exception:  # noqa: BLE001
        text = repr(document)
    try:
        path.write_text(text, encoding="utf-8")
    except OSError:
        return ""
    return str(path)


def _result_for(report, name: str) -> tuple[bool, str]:
    if report is None:
        return True, ""
    for step in getattr(report, "steps", ()):
        if step.name == name:
            return bool(step.ok), step.output
    return True, ""


def record_outcome(template_id: str, target: str, succeeded: bool,
                   facts: set[str] | None = None, kind: str = "") -> None:
    """Append one result so ranking can prefer templates with a track record.

    The target kind is stored with it: a router failure and a printer failure
    are not the same evidence, and averaging them made the score meaningless.
    """
    import json

    from . import config

    folder = config.VAULT_DIR / "sessions" / "_system"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "outcomes.jsonl"
        row = {
            "template": template_id,
            "target": target,
            "kind": kind,
            "succeeded": bool(succeeded),
            "facts": sorted(facts or ()),
        }
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
    except OSError:
        return


# Only recent history counts: a template repaired today should not stay
# penalised by failures from last week.
RECENT = 20


def _outcomes() -> list[dict]:
    import json

    from . import config

    folder = config.VAULT_DIR / "sessions" / "_system"
    path = folder / "outcomes.jsonl"
    if not path.exists():
        return []
    rows: list[dict] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict) and row.get("template"):
                rows.append(row)
    except OSError:
        return []
    return rows


def track_record(kind: str | None = None) -> dict[str, tuple[int, int]]:
    """template id -> (successes, attempts) over its most recent runs.

    With `kind`, only outcomes against that kind of target are counted, so a
    template that works on routers is not judged by how it did on printers.
    """
    per_template: dict[str, list[dict]] = {}
    for row in _outcomes():
        if kind is not None and row.get("kind") not in (kind, "", None):
            continue
        per_template.setdefault(str(row["template"]), []).append(row)

    scores: dict[str, tuple[int, int]] = {}
    for template, rows in per_template.items():
        recent = rows[-RECENT:]
        wins = sum(1 for row in recent if row.get("succeeded"))
        scores[template] = (wins, len(recent))
    return scores


def promote(instance_path: str, new_id: str = "") -> str:
    """Lift a saved instance back into a reusable template.

    The instance is a plan that ran against one target. Promotion puts the
    placeholders back, copies the pattern's metadata, and writes it as a vault
    template - so a plan that worked once becomes the starting point next time
    instead of being rewritten by hand.
    """
    import yaml as _yaml

    path = Path(instance_path)
    if not path.exists():
        return ""
    try:
        document = _yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, _yaml.YAMLError):
        return ""
    if not isinstance(document, dict) or not document.get("template"):
        return ""

    base_id = str(document["template"])
    target = str(document.get("target") or "")
    base = index().get(base_id)
    promoted_id = new_id or f"{base_id}-promoted"

    def unrender(value: str) -> str:
        if not target:
            return value
        text = value
        for scheme in ("https", "http"):
            text = text.replace(f"{scheme}://{target}", "{url}")
        text = text.replace(target, "{target}")
        return text

    steps = []
    for step in document.get("steps") or []:
        if not isinstance(step, dict):
            continue
        entry: dict = {"name": str(step.get("name") or "step")}
        if step.get("tool"):
            entry["tool"] = str(step["tool"])
            entry["args"] = {key: unrender(str(value))
                             for key, value in (step.get("args") or {}).items()}
        else:
            entry["run"] = unrender(str(step.get("run") or ""))
        steps.append(entry)
    if not steps:
        return ""

    folder = _template_dir()
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        return ""

    out = {
        "id": promoted_id,
        "name": f"{base.name} (promoted)" if base else promoted_id,
        "stage": base.stage if base else "access",
        "applies_to": list(base.applies_to) if base else [],
        "requires": list(base.requires) if base else [],
        "signature": list(base.signature) if base else [],
        "noise": base.noise if base else "medium",
        "blast": base.blast if base else "low",
        "timeout": base.timeout if base else 600,
        "success": list(base.success) if base else ["credential:any"],
        "promoted_from": base_id,
        "promoted_at": path.name,
        "steps": steps,
    }
    target_path = folder / f"{promoted_id}.yaml"
    try:
        target_path.write_text(
            _yaml.safe_dump(out, sort_keys=False, width=100), encoding="utf-8"
        )
    except OSError:
        return ""
    return str(target_path)


def repeated_failures(template_id: str, session: str = "") -> set[str]:
    """Steps that failed on this template's last saved instance, if any."""
    import yaml as _yaml

    from . import workspace

    folder = workspace.plans(session) if session else None
    if folder is None or not folder.exists():
        root = workspace.sessions_root()
        candidates = sorted(root.glob("*/plans")) if root.exists() else []
        folder = candidates[-1] if candidates else None
    if folder is None or not folder.exists():
        return set()
    newest = None
    for path in sorted(folder.glob(f"*_{template_id}_*.yaml")):
        newest = path            # names sort by timestamp
    if newest is None:
        return set()
    try:
        document = _yaml.safe_load(newest.read_text(encoding="utf-8")) or {}
    except (OSError, _yaml.YAMLError):
        return set()
    return {
        str(step.get("name"))
        for step in document.get("steps") or []
        if isinstance(step, dict) and step.get("ok") is False
    }


def draft_repair(template_id: str, failing: list[str]) -> str:
    """Write a draft in the live library for a template whose steps keep failing.

    A template that fails every time is not useful as-is, and a run is the wrong
    place to notice. The draft disables those steps (`keep_going: true`) so the
    rest of the plan still executes, and leaves a comment saying why. It is a
    starting point for an operator, not an automatic fix.
    """
    import yaml as _yaml

    template = index().get(template_id)
    if template is None or not failing:
        return ""
    folder = _template_dir()
    drafts = folder / "_drafts"
    try:
        drafts.mkdir(parents=True, exist_ok=True)
    except OSError:
        return ""

    failing_set = set(failing)
    steps = []
    for step in template.steps:
        entry: dict = {"name": step.name}
        if step.tool:
            entry["tool"] = step.tool
            entry["args"] = dict(step.args)
        else:
            entry["run"] = step.run
        if step.name in failing_set:
            entry["keep_going"] = True
        elif step.keep_going:
            entry["keep_going"] = True
        if step.depends_on:
            entry["depends_on"] = step.depends_on
        steps.append(entry)

    document = {
        "id": template_id,
        "name": f"{template.name} (repaired draft)",
        "stage": template.stage,
        "applies_to": list(template.applies_to),
        "requires": list(template.requires),
        "signature": list(template.signature),
        "noise": template.noise,
        "blast": template.blast,
        "timeout": template.timeout,
        "success": list(template.success),
        "drafted_at": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
        "note": "steps that kept failing are marked keep_going; "
                f"review these: {', '.join(sorted(failing_set))}",
        "steps": steps,
    }
    path = drafts / f"{template_id}.yaml"
    try:
        path.write_text(_yaml.safe_dump(document, sort_keys=False, width=100),
                        encoding="utf-8")
    except OSError:
        return ""
    return str(path)


def health() -> list[tuple[str, int, int, str]]:
    """(template, wins, attempts, note) for every template we have tried.

    The note says what the numbers mean, so the console can show it without
    duplicating the thresholds.
    """
    rows = []
    for template_id, (wins, tries) in sorted(track_record().items()):
        rate = wins / tries if tries else 0.0
        if tries < 2:
            note = "too few runs to judge"
        elif rate >= 0.5:
            note = "works"
        elif rate > 0:
            note = "sometimes works"
        else:
            note = "has never worked"
        rows.append((template_id, wins, tries, note))
    return rows


__all__ = ["RECENT", "Plan", "Step", "Template", "choose", "compose",
           "exec_key", "plan_key",
           "draft_repair",
           "health", "index", "load", "promote", "record_outcome", "render",
           "repeated_failures", "save_instance", "track_record"]


# ---------------------------------------------------------------------------
# Editing and composing: a template is a starting point, not the plan
# ---------------------------------------------------------------------------

# Generated plans are per-task working state, not library templates: a copy
# edited for one host is not a pattern anyone should reuse on another. They live
# under the task that made them (vault/tasks/<task>/generated/) so the library
# stays exactly the shipped + operator-authored templates.
def plan_key(template: "Template") -> str:
    """Stable identity of a plan's steps: same plan => same key.

    Metadata (name, stage, noise), keep_going flags and comments do not change
    what would run, so they are excluded; ordering and arguments do.
    """
    import hashlib
    import json

    payload = []
    for step in template.steps:
        payload.append({
            "name": step.name,
            "tool": step.tool or "",
            "args": dict(step.args or {}),
            "run": step.run or "",
            "depends_on": step.depends_on or "",
            "script": bool(step.background),
        })
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha1(encoded).hexdigest()[:16]


def exec_key(template: "Template") -> str:
    """The exact commands a plan would execute: same commands => same work.

    This is what stops a pass re-running a plan against unchanged facts: a
    kept-alive step or renamed step is not new work.
    """
    import hashlib
    import json

    payload = []
    for step in template.steps:
        if step.tool:
            payload.append({"tool": step.tool, "args": dict(step.args or {})})
        else:
            payload.append({"run": step.run or ""})
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha1(encoded).hexdigest()[:16]


def _write_template(document: dict, task: str = "") -> str:
    """Persist a generic template in the shipped library.

    Anything that came out of one engagement must still make sense in the next
    one, so host/session lineage fields are dropped and the body keeps its
    placeholders. `task` is accepted for call compatibility and ignored.
    """
    template_id = str(document.get("id") or "")
    if not template_id:
        return ""
    document = dict(document)
    for field in ("composed_for",):
        document.pop(field, None)
    try:
        import yaml as _yaml

        body = ("# Auto-generated by TERA - generic; no target information.\n"
                + _yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
        TEMPLATE_DIR.mkdir(parents=True, exist_ok=True)
        path = _template_dir() / f"{template_id}.yaml"
        path.write_text(body, encoding="utf-8")
        return str(path)
    except Exception:  # noqa: BLE001
        return ""


def _runbook_for(kind: str) -> str:
    return {
        "web-appliance": "attack-router", "network-device": "attack-network-gear",
        "mobile-hotspot": "attack-mobile-hotspot", "phone": "attack-mobile-hotspot",
        "printer": "attack-printer", "camera": "attack-camera", "nas": "attack-nas",
        "windows": "attack-windows", "macos": "attack-macos", "linux": "attack-server",
        "server": "attack-server", "iot": "attack-iot", "unknown": "attack-vuln-scan",
    }.get(kind, "attack-vuln-scan")


def render_script(template: "Template", target: str, facts: set[str] | None = None,
                  url: str = "", net: str = "") -> str:
    """Render a template's script body for one session target."""
    facts = facts or set()
    context = {
        "target": target, "url": url or f"https://{target}/",
        "net": net or f"{target}/32", "serial": _fact_value(facts, "device:serial"),
        "model": _fact_value(facts, "device:model"), "wordlist": "common",
    }
    body = _substitute(template.script or "", context)
    kind = str(getattr(template, "kind", "") or "")
    if not kind and getattr(template, "applies_to", ()):
        kind = str(template.applies_to[0])
    runbook = _runbook_for(kind)
    header = (
        "#!/bin/bash\n"
        f"# TERA automation - template {template.id}\n"
        f"# target {target} | runbook {runbook}\n"
        f"# facts {', '.join(sorted(facts)[:16]) or '(none)'}\n"
        "# generated for this session; the library template stays generic\n"
    )
    return header + body


# recipes for a target no shipped template covers
_COMPOSE = {
    "ports": ("net_scan", {"target": "{target}", "depth": "services"}),
    "upnp": ("upnp_probe", {"target": "{target}"}),
    "web": ("web_surface", {"url": "{url}"}),
    "web_scan": ("web_scan", {"target": "{url}"}),
    "web_crack": ("web_crack", {"target": "{url}", "max_attempts": 3}),
    "paths": ("content_discovery", {"target": "{url}", "wordlist": "common"}),
    "nuclei": ("vuln_scan", {"target": "{target}"}),
    "smb": ("smb_enum", {"target": "{target}"}),
    "ssh": ("cred_test", {"target": "{target}", "service": "ssh"}),
    "snmp": ("snmp_probe", {"target": "{target}"}),
    "services": ("service_probe", {"target": "{target}"}),
    "privesc": ("privesc_scan", {"target": "{target}", "platform": "linux"}),
}


def compose(host: str, kind: str, facts: set[str],
            task: str = "") -> Template | None:
    """Build a plan for a target the library does not cover, and keep it.

    The loop must never idle just because no template matched. This assembles a
    plan from the tools that fit the facts, writes it to the vault as a new
    template, and returns it - so the next time a target looks like this, the
    shipped library has grown by one.
    """
    if not host:
        return None
    identify_kinds = {"unknown", "", "device", "mobile-hotspot", "phone",
                      "printer", "camera", "nas", "iot", "network-device",
                      "web-appliance"}
    by_kind = {
        "network-device": ["ports", "upnp", "snmp", "nuclei"],
        "windows": ["ports", "smb", "nuclei"],
        "macos": ["ports", "web", "nuclei"],
        "linux": ["ports", "services", "nuclei"],
        "server": ["ports", "services", "nuclei"],
        "web-appliance": ["ports", "web", "upnp", "nuclei"],
        "embedded": ["ports", "web", "upnp", "nuclei"],
        "mobile-hotspot": ["ports", "web", "upnp", "nuclei"],
        "phone": ["ports", "web", "upnp", "nuclei"],
        "printer": ["ports", "web", "nuclei"],
        "camera": ["ports", "web", "nuclei"],
        "nas": ["ports", "smb", "nuclei"],
        "iot": ["ports", "web", "upnp", "nuclei"],
    }
    recipe: list[str] = []
    if any(f.startswith("upnp") or f == "port:1900" for f in facts):
        recipe.append("upnp")
    if any(f.startswith(("web:ui", "service:http", "service:https")) for f in facts):
        recipe += ["web", "web_scan", "paths", "web_crack"]
    if "service:smb" in facts:
        recipe.append("smb")
    if "service:ssh" in facts:
        recipe += ["ssh", "privesc"]
    if any(f.startswith("service:snmp") for f in facts):
        recipe.append("snmp")
    if any(f.startswith(("share:nfs", "service:nfs", "service:docker", "service:redis",
                         "service:ldap")) for f in facts):
        recipe.append("services")
    recipe.append("nuclei")
    if kind in by_kind:
        recipe = list(by_kind[kind])
    elif kind in identify_kinds:
        # nothing known: find out what it is before reaching for a web login
        recipe = ["ports", "upnp", "web", "nuclei"]

    steps: list[dict] = []
    seen: set[str] = set()
    for key in recipe:
        if key in seen:
            continue
        seen.add(key)
        tool, args = _COMPOSE[key]
        steps.append({"name": key, "tool": tool, "args": dict(args),
                      "keep_going": True})
    if not steps:
        return None

    template_id = f"auto-{kind}"
    document = {
        "id": template_id,
        "name": f"Auto plan for {kind}",
        "stage": "identify" if kind in identify_kinds else "access",
        "applies_to": [],
        "not_for": [],
        "runbook": _runbook_for(kind),
        "requires": ["host:live"],
        "signature": sorted(fact for fact in facts
                            if fact.startswith(("web:", "service:", "port:")))[:4]
                            or ["host:live"],
        "noise": "medium",
        "blast": "high",
        "timeout": 900,
        "success": (["device:model", "device:vendor", "web:title"]
                    if kind in identify_kinds
                    else ["credential:web", "credential:any", "access:admin"]),
        "composed_from": sorted(facts)[:8],
        "steps": steps,
    }
    path = _write_template(document, task)
    if not path:
        return None
    return _parse(document, Path(path))

