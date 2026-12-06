"""One command surface for the interface.

There used to be two help tables and a 300-line if-chain: 24 commands, two of
them hidden, three ways to say yes, and silent argument degradation. This
module is the single source of truth for what a command is called, what it
does, how it is spelled, and how it is discovered.

Grammar, applied everywhere:

    /verb                       show or toggle
    /verb <value>               set
    /verb on|off                booleans
    /verb list|use|show|new     collections

Aliases keep old muscle memory (`/auth`, `/sessions`, `/iterations`) but the
help only shows the canonical name. The palette (typing `/`, or `/commands`)
is generated from the same table, so it can never drift from the docs.
"""

from __future__ import annotations

import difflib
import shlex
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Command:
    name: str
    group: str
    summary: str
    usage: str = ""
    detail: str = ""
    aliases: tuple[str, ...] = ()
    examples: tuple[str, ...] = ()
    hidden: bool = False
    # alias name -> arguments prepended when that alias is used
    alias_args: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def invocation(self) -> str:
        return self.usage or f"/{self.name}"


GROUPS: tuple[tuple[str, str], ...] = (
    ("run", "Run"),
    ("engagement", "Engagement"),
    ("sessions", "Sessions"),
    ("knowledge", "Knowledge"),
    ("interface", "Interface"),
)


def _c(*args, **kwargs) -> Command:
    return Command(*args, **kwargs)


COMMANDS: tuple[Command, ...] = (
    # ------------------------------------------------------------- run
    _c(
        "start", "run", "start a task now (typing a goal does the same)",
        usage="/start <goal>",
        detail="Runs the goal in the current mode. Free text on the prompt is "
               "exactly the same thing; /start is for when the line begins with "
               "a slash or you want to be explicit.",
        aliases=("run", "goal"),
        examples=("/start scan the gateway and find a way in",),
    ),
    _c(
        "stop", "run", "stop the run and cancel its jobs",
        usage="/stop",
        detail="Sets the cancel flag, cancels this session's background jobs, "
               "and wakes any approval waiter. Safe to press twice.",
        aliases=("cancel",),
    ),
    _c(
        "status", "run", "mode, scope, target, auth, session, model and limits",
        usage="/status", aliases=("st",),
    ),
    _c(
        "mode", "run", "choose utility | attack | thinking | dream | auto",
        usage="/mode <name>",
        detail="An explicit mode is forced until /mode auto. Attack mode still "
               "needs a scope and /authorize on.",
        aliases=("m",),
        examples=("/mode utility", "/mode attack", "/mode auto"),
    ),
    _c(
        "model", "run", "choose the model for the next run",
        usage="/model [name|default]",
        detail="No argument lists the installed fleet. Any tools-capable Ollama "
               "model can be named; an uncensored build is expected for attack.",
        aliases=("models",),
    ),
    _c(
        "budget", "run", "set the run limits (iterations, wall clock)",
        usage="/budget [time 8h|iterations 0|off]",
        detail="Attack is unlimited by default. 'iterations 0' is unlimited; "
               "'time off' removes the wall clock. A stopped run is always "
               "recoverable from its session.",
        aliases=("iterations", "limits"),
        alias_args={"iterations": ("iterations",)},
        examples=("/budget time 8h", "/budget iterations 40", "/budget off"),
    ),
    _c(
        "jobs", "run", "list background jobs, or cancel one",
        usage="/jobs [cancel <id>]",
        detail="Jobs are the scripts running in the Kali container. A job keeps "
               "running across iterations; /stop cancels this session's jobs.",
        aliases=("job",),
    ),
    _c(
        "approve", "run", "approve the pending high-blast action",
        usage="/approve [token|all]",
        detail="No argument approves the action waiting in front of you. "
               "'all' clears a queue. /auto on stops asking for this session.",
        aliases=("confirm", "ok"),
    ),
    # ------------------------------------------------------ engagement
    _c(
        "scope", "engagement", "set the engagement network",
        usage="/scope <cidr|local>",
        detail="Only addresses inside the scope can be touched; the guard is in "
               "code. 'local' adopts this machine's routable network.",
        examples=("/scope 192.168.1.0/24", "/scope local"),
    ),
    _c(
        "target", "engagement", "narrow the engagement to one host",
        usage="/target <ip|any>",
        detail="Focus is enforced: a subnet sweep is refused while one host is "
               "focused. 'any' clears the focus.",
        aliases=("focus",),
    ),
    _c(
        "exclude", "engagement", "never touch a host (e.g. TERA's own machine)",
        usage="/exclude <ip|none>",
        detail="Excluded hosts are refused by the scope guard and are never "
               "scheduled by the campaign. The sweep also passes --exclude.",
        examples=("/exclude 10.10.0.21", "/exclude none"),
    ),
    _c(
        "authorize", "engagement", "allow intrusive actions inside the scope",
        usage="/authorize on|off",
        detail="Attack mode refuses to start without this. It scopes what may "
               "be attempted; it does not pre-approve a high-blast action.",
        aliases=("auth", "authorized"),
    ),
    _c(
        "noise", "engagement", "scan pacing: quiet | balanced | aggressive",
        usage="/noise <profile>", aliases=("profile", "pace"),
    ),
    _c(
        "breadth", "engagement", "allow recon across the whole scope, not just the focus",
        usage="/breadth on|off",
    ),
    _c(
        "auto", "engagement", "run high-blast actions without asking",
        usage="/auto on|off",
        detail="Every grant is still logged. /approve is the one-shot form.",
    ),
    # ---------------------------------------------------------- sessions
    _c(
        "session", "sessions", "list, switch, inspect or resume a session",
        usage="/session [list|use <n>|show <n>|new|resume|rename <n> <label>]",
        detail="A session is one engagement; runs append to it. Switching loads "
               "that engagement's scope and workspace. 'resume' repeats its last "
               "goal with the same session id.",
        aliases=("sessions",),
        examples=("/session list", "/session use 2", "/session resume"),
    ),
    # ---------------------------------------------------------- knowledge
    _c(
        "research", "knowledge", "search the web and save a dossier",
        usage="/research <query>",
        detail="Public web only; never touches the target. Results are cached "
               "under vault/kb/research and reused across sessions.",
        aliases=("web",),
        examples=("/research Verizon CR1000B default password",),
    ),
    _c(
        "vault", "knowledge", "search the vault",
        usage="/vault <query>", aliases=("search",),
    ),
    _c(
        "evidence", "knowledge", "show the exact proof behind an access claim",
        usage="/evidence [session]",
        detail="Prints the tool, command, observed output, timestamp and the "
               "manual confirmation steps recorded when access was claimed. "
               "No evidence means no access, regardless of what the model said.",
        examples=("/evidence", "/evidence 00003"),
    ),
    _c(
        "report", "knowledge", "write the engagement report",
        usage="/report [session]",
    ),
    # ---------------------------------------------------------- interface
    _c(
        "help", "interface", "this list, or one command in detail",
        usage="/help [command]",
        detail="Type / and press Tab to filter the palette. Every command has "
               "one canonical spelling; the old aliases still work.",
        aliases=("h", "?"),
    ),
    _c(
        "commands", "interface", "compact list of every command",
        usage="/commands [filter]", aliases=("cmds", "palette"),
    ),
    _c(
        "detail", "interface", "how much activity to show: normal|thinking|verbose",
        usage="/detail <level>",
        detail="normal shows answers and tool names; thinking adds the model's "
               "reasoning; verbose adds tool arguments and output.",
        aliases=("verbosity",),
    ),
    _c(
        "advanced", "interface", "operator tools: mac, memory, templates, chat",
        usage="/advanced", aliases=("more",),
    ),
    _c(
        "fresh", "interface", "reset TERA to a fresh install (archives the vault first)",
        usage="/fresh",
        detail="Two-step on purpose: /fresh shows what will happen, /fresh confirm "
               "archives the entire vault beside it and rebuilds templates, "
               "skills, runbooks and an empty session registry. Code, model and "
               "container are untouched.",
        examples=("/fresh", "/fresh confirm"),
    ),
    _c(
        "clear", "interface", "clear both panes",
        usage="/clear", aliases=("cls",),
    ),
    _c(
        "quit", "interface", "exit TERA (stops the run and freezes the workbench)",
        usage="/quit", aliases=("exit", "q"),
    ),
    # ------------------------------------------------------------ hidden
    _c("attack", "run", "force attack mode and start", usage="/attack <goal>",
       hidden=True),
    _c("local", "engagement", "show / adopt this machine's network",
       usage="/local [confirm]", hidden=True),
    _c("mac", "advanced", "radio MAC rotation", usage="/mac ...", hidden=True),
    _c("memory", "advanced", "memory and disk headroom", usage="/memory",
       hidden=True),
    _c("templates", "advanced", "template library and track record",
       usage="/templates", hidden=True),
    _c("promote", "advanced", "promote a saved plan to a template",
       usage="/promote <file>", hidden=True),
    _c("chat", "advanced", "one conversational turn, no tools", usage="/chat <text>",
       hidden=True),
)


BY_NAME: dict[str, Command] = {command.name: command for command in COMMANDS}
ALIASES: dict[str, tuple[str, tuple[str, ...]]] = {}
for _command in COMMANDS:
    for _alias in _command.aliases:
        ALIASES[_alias] = (
            _command.name,
            tuple(_command.alias_args.get(_alias, ())),
        )
# canonical names also need to accept the "extra args" mapping (e.g.
# /iterations 5 resolves through the budget command)
for _command in COMMANDS:
    for _alias, _extra in _command.alias_args.items():
        if _alias in BY_NAME:
            ALIASES.setdefault(_alias, (_command.name, tuple(_extra)))


def resolve(name: str) -> Command | None:
    key = (name or "").strip().lstrip("/").lower()
    if key in BY_NAME:
        return BY_NAME[key]
    hit = ALIASES.get(key)
    return BY_NAME.get(hit[0]) if hit else None


def parse(line: str) -> tuple[Command, list[str]] | None:
    """Split a typed line into a command and its arguments.

    A leading slash is optional for canonical names so `help` and `/help` are
    the same request; unknown text returns None (free text is a goal).
    """
    text = (line or "").strip()
    if not text:
        return None
    head, _sep, rest = text.partition(" ")
    if not text.startswith("/") and head.lower() not in BY_NAME \
            and head.lower() not in ALIASES:
        return None
    key = head.lstrip("/").lower()
    command = BY_NAME.get(key)
    extra: tuple[str, ...] = ()
    if command is None:
        alias = ALIASES.get(key)
        if alias is None:
            return None
        command = BY_NAME[alias[0]]
        extra = alias[1]
    try:
        args = shlex.split(rest)
    except ValueError:
        args = rest.split()
    return command, [*extra, *args]


def suggest(name: str, limit: int = 3) -> list[str]:
    key = (name or "").strip().lstrip("/").lower()
    pool = list(BY_NAME) + list(ALIASES)
    return difflib.get_close_matches(key, pool, n=limit, cutoff=0.55)


def visible(include_hidden: bool = False) -> list[Command]:
    return [command for command in COMMANDS
            if include_hidden or not command.hidden]


def groups(include_hidden: bool = False) -> list[tuple[str, list[Command]]]:
    out: list[tuple[str, list[Command]]] = []
    for key, label in GROUPS:
        rows = [command for command in visible(include_hidden)
                if command.group == key]
        if rows:
            out.append((label, rows))
    return out


def help_lines(command: Command | None = None, width: int = 12) -> list[str]:
    """Plain lines for the console. The TUI styles them by prefix."""
    if command is not None:
        lines = [
            f"/{command.name}  —  {command.summary}",
            f"usage    {command.invocation}",
        ]
        if command.aliases:
            lines.append("aliases  " + ", ".join("/" + a for a in command.aliases))
        if command.detail:
            lines.append(f"detail   {command.detail}")
        for example in command.examples:
            lines.append(f"example  {example}")
        return lines

    lines: list[str] = []
    for label, rows in groups():
        lines.append(label.upper())
        for row in rows:
            lines.append(f"  /{row.name:<{width - 1}} {row.summary}")
    lines.append("")
    lines.append("Type /help <command> for usage and examples · / for the palette")
    lines.append("Old aliases still work: /auth /sessions /iterations /q")
    return lines


def palette_rows(filter_text: str = "") -> list[tuple[str, str]]:
    """(name, description) for the completion menu, filtered by a prefix."""
    needle = (filter_text or "").strip().lstrip("/").lower()
    rows: list[tuple[str, str]] = []
    for command in visible():
        if needle and not command.name.startswith(needle):
            continue
        rows.append((command.name, command.summary))
    return rows


__all__ = ["ALIASES", "BY_NAME", "COMMANDS", "Command", "GROUPS", "groups",
           "help_lines", "palette_rows", "parse", "resolve", "suggest",
           "visible"]
