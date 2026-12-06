# Add your own tool

How to drop an existing implementation into TERA-NOVA so it inherits the
scope gate, the event log, the trace, and the planner.

This is the seam. It takes one class and one registration line.

## The contract

A tool is a `smolagents.Tool` subclass with four class attributes and a
`forward` method. The constructor receives the session `Ctx`.

```python
from smolagents import Tool
from terranova.context import Ctx


class MyTool(Tool):
    name = "my_tool"                                  # how the model calls it
    description = "One sentence. What it does and when to use it."
    inputs = {
        "target": {"type": "string", "description": "in-scope host"},
    }
    output_type = "string"                            # always "string"

    def __init__(self, ctx: Ctx):
        super().__init__()
        self.ctx = ctx

    def forward(self, target: str) -> str:
        ...
        return "short result"
```

Rules that matter:
- `output_type` must be `"string"`. Return text, not objects.
- Every entry in `inputs` needs both `type` and `description`.
- Optional parameters get a default in `forward` **and** `"nullable": True` in
  `inputs`.
- `super().__init__()` must be called; smolagents validates the class on
  construction and will raise if an attribute is missing.
- Keep it to three parameters or fewer if you can. Small models degrade badly
  as the tool schema grows — this is a real constraint on a 9B, not style.

## Register it

One line, anywhere before the agent is built:

```python
from terranova import tools
tools.CATALOG["my_tool"] = MyTool
```

Then decide **who can see it**, which is two different questions:

**The model.** Attack mode's surface comes from `phases.PHASE_TOOLS`
(`terranova/phases.py`), capped at `MAX_TOOLS`; the other modes list theirs in
`terranova/modes/*.py`:

```python
tools=(
    "net_scan",
    "http_probe",
    ...
    "my_tool",
),
```

A tool that is in `CATALOG` but in no phase is **invisible to the model but
callable from code**. That is deliberate and used: `web_research` works this
way, so the workflow can look something up without widening the 9B's tool
surface.

**The workflow and the templates.** They call tools directly, no phase
involved:

```python
from terranova import tools
built = {tool.name: tool for tool in tools.build(("my_tool",), ctx)}
output = built["my_tool"].forward(target="10.0.0.5")
```

A template names it in YAML and the executor does the same:

```yaml
  - name: my step
    tool: my_tool
    args: {target: "{target}"}
```

Tools are constructed per session, so `ctx` is always the live session.

## What `ctx` gives you

| attribute | meaning |
|---|---|
| `ctx.session` | session id (e.g. `00001`), one per network; the workspace is `vault/sessions/<id>/` |
| `ctx.task` | the engagement task id behind the session |
| `ctx.mode` | `utility` / `attack` / `thinking` / `dream` |
| `ctx.goal` | the operator objective |
| `ctx.iteration` | current outer-loop iteration |
| `ctx.scope` | `policy.Scope` or `None` |
| `ctx.authorized` | `--authorized` was passed |
| `ctx.write_scope` | vault folders this mode may write |
| `ctx.events` | every tool call this session, with `ok` and `iteration` |
| `ctx.last_command` | last command run, used for evidence |
| `ctx.last_output` | last result, shown to the model as `LAST RESULT` |
| `ctx.log(tool, detail, ok=True)` | append to the event log |
| `ctx.can_write(rel)` | is this vault path writable in this mode |

`ctx.log(...)` is not optional bookkeeping. It feeds the session's
`events.jsonl`/`trace.jsonl`, the journal and the detection export. A tool that
does not log is invisible to every downstream artifact.

## Long-running tools: use a background job

If the tool shells out for one command, run it through `sandbox.run` and pass the
progress callback. Container jobs take minutes; the agent waits for them and the
interface shows that it is still working:

```python
def tick(elapsed: float) -> None:
    if self.ctx.on_event:
        self.ctx.on_event("wait", f"my_tool {int(elapsed)}s")

proc = sandbox.run(argv, timeout=120, on_tick=tick)
```

Always give a hard timeout as well. A wait is not a hang: `sandbox.run` kills
the process at the timeout and raises, and a tool that would run for many
minutes should cap itself and let the next iteration continue (see
`service_probe`, which stops after 6 probes).

For **multi-minute automation** — a sweep, a nuclei batch, a generated
orchestration — do not write a tool that blocks at all. Use the shared background
machinery (`run_script` / `job_status` / `job_cancel`): the script is written to
`vault/sessions/<id>/scripts/`, started in the workbench, and the pass polls it
with timed `job_status` checks. A template expresses this with a `script:` body
(or a `background: true` step) and gets the same treatment. See
[ATTACK-FLOW.md](ATTACK-FLOW.md) and [TOOLS.md](TOOLS.md).

## Gate it

Do not roll your own authorization check. Call the shared one:

```python
from terranova import policy

decision = policy.evaluate(
    f"nmap -sT {target}",
    authorized=self.ctx.authorized,
    scope=self.ctx.scope,
)
if not decision.allowed:
    self.ctx.log("my_tool", target, ok=False)
    return f"BLOCKED: {decision.reason}"
```

`policy.evaluate` enforces, in order: no shell metacharacters, the binary
allowlist, per-binary blocked flags, and scope membership of every IPv4 literal
in the command.

If your tool does not shell out — it speaks a protocol directly, like
`validate_access` does — call `terranova.tools._scope_gate(ctx, host)` instead,
and require a declared scope explicitly if the action authenticates or modifies
state:

```python
if self.ctx.scope is None or not self.ctx.scope.networks:
    return "BLOCKED: needs a declared engagement scope (--scope)"
```

`validate_access` is the reference implementation for this pattern.

## Test it

`scripts/smoke.py` checks that every tool is named by the catalogue, that the
catalogue names only real tools, and that every dispatched call matches the
tool's schema. Run it after registering:

```bash
./venv/bin/python scripts/smoke.py
```

If the tool changes `docs/TOOLS.md`, regenerate it:

```bash
./venv/bin/python scripts/doc-tools.py
```

## Record the result

A tool that changes the world should leave evidence in the asset graph and in the
session's record.

```python
from terranova import tree

# what is true (this session's asset graph: vault/sessions/<id>/assets/)
tree.upsert_asset(
    "finding", f"{principal}@{host}",
    "valid credential",
    attrs={"severity": "high", "host": host},
    links=[tree.asset_id("host", host)],
)

# what we did (session event trace, read back by the next pass)
self.ctx.log("my_tool", f"{principal}@{host} -> valid", ok=True)
self.ctx.last_command = self.ctx.last_command or f"validate {principal}@{host}"
self.ctx.last_output = "valid credential"
```

`tree.upsert_asset` is what makes a discovery durable and visible to the next
plan. `ctx.log` appends the action to the session's `events.jsonl`/`trace.jsonl`,
which is how the next pass knows it happened. A tool that returns text but
records nothing will be repeated forever by the next iteration, because the agent
has no memory of it.

## Full working example

```python
from smolagents import Tool
from terranova import policy, tree
from terranova.context import Ctx


class TcpReachTool(Tool):
    name = "tcp_reach"
    description = "Check whether one TCP port is open on an in-scope host."
    inputs = {
        "host": {"type": "string", "description": "in-scope IPv4 address"},
        "port": {"type": "integer", "description": "TCP port"},
    }
    output_type = "string"

    def __init__(self, ctx: Ctx):
        super().__init__()
        self.ctx = ctx

    def forward(self, host: str, port: int) -> str:
        decision = policy.evaluate(
            f"nc -zv {host} {port}",
            authorized=self.ctx.authorized,
            scope=self.ctx.scope,
        )
        if not decision.allowed:
            self.ctx.log("tcp_reach", host, ok=False)
            return f"BLOCKED: {decision.reason}"

        result = policy.run(
            f"nc -zv {host} {port}",
            authorized=self.ctx.authorized,
            scope=self.ctx.scope,
        )
        self.ctx.log("tcp_reach", f"{host}:{port}", ok=result.ok)
        if result.ok:
            self.ctx.last_command = f"nc -zv {host} {port}"
            self.ctx.last_output = result.output
            tree.upsert_asset(
                "service", f"{host}-{port}-tcp", f"{port}/tcp open",
                attrs={"host": host, "port": port},
                links=[tree.asset_id("host", host)],
            )
        return "open" if result.ok else f"closed ({result.output[:120]})"
```

```python
from terranova import tools
tools.CATALOG["tcp_reach"] = TcpReachTool
```

## Verify without a model

`--dry-run` skips the LLM and exercises the plumbing, which is the fastest way
to check a new tool is registered and gated correctly:

```bash
python main.py --mode attack --scope 10.0.0.0/24 --authorized --dry-run --iterations 1 --goal x
```

Then call the tool directly to test its own logic — `tools.CATALOG[name](ctx)`
returns an instance bound to whatever `Ctx` you pass, so you can test each
branch (no scope, off-scope, valid) in a few lines without touching Ollama.
