"""Command policy and scope guard.

A 9B model with `subprocess.run(shell=True)` is an unguarded root shell.
That was the old `run_terminal_command`; this replaces it.

Three layers:
  1. No shell. Commands are `shlex.split` and executed directly, so `|`,
     `;`, `&&`, `$(...)` and friends are inert.
  2. A binary allowlist plus per-binary blocked flags. Read-only recon is
     always available; anything state-changing needs `intrusive=True` and
     an explicit authorization flag.
  3. A scope guard: every IP/CIDR literal in the argv must fall inside the
     engagement's declared scope, so an attack run cannot wander off-target.

Output is truncated head/tail so one `nmap -sV` cannot evict the brief.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache

from . import config

_SHELL_CHARS = re.compile(r"[|;&`$<>\n\r\\]")
# Anchored so an SNMP OID such as 1.3.6.1.2.1.1 is not read as the address
# 1.3.6.1 — that false positive blocked every snmpwalk.
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")

# NSE scripts that only read a service's own banner/metadata.
SAFE_NSE = frozenset({
    "upnp-info", "http-title", "http-headers", "http-server-header",
    "ssl-cert", "ssl-enum-ciphers", "banner", "http-methods", "smb-os-discovery",
    "ftp-anon", "ssh-auth-methods", "http-robots.txt", "snmp-info",
})


def _nse_scripts(argv: list[str]) -> list[str]:
    """Every script named by a --script flag, comma-split."""
    found: list[str] = []
    for index, token in enumerate(argv):
        if token == "--script" and index + 1 < len(argv):
            found.extend(part.strip() for part in argv[index + 1].split(",") if part.strip())
        elif token.startswith("--script="):
            found.extend(part.strip() for part in token.split("=", 1)[1].split(",") if part.strip())
    return found


# Flags that turn an otherwise read-only binary into something that writes,
# persists, uploads, or runs arbitrary payloads.
BLOCKED_FLAGS: dict[str, tuple[str, ...]] = {
    "nmap": (
        "--script", "-sU", "-O", "--osscan-guess", "--osscan-limit",
        "-oA", "-oN", "-oG", "-oS", "-oX", "-iL", "--datadir", "--resume",
        "-sI", "--spoof-mac", "-D", "--send-eth", "--privileged",
    ),
    "curl": (
        "-o", "--output", "-O", "--remote-name", "-X", "--request",
        "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
        "-F", "--form", "-T", "--upload-file", "-u", "--user",
        # -k / --insecure deliberately allowed: internal appliances use
        # self-signed certs, and the scope guard already constrains targets.
        "--config", "-K", "--proxy", "-x",
    ),
    "ssh": ("-oProxyCommand", "-oLocalCommand", "-oPermitLocalCommand", "-i"),
    "smbclient": ("-c", "--command", "-U"),
    "nc": ("-l", "-e", "-c", "--exec", "--sh-exec", "-o"),
    # ip: block the verbs that change state, allow `ip addr show` and friends
    "ip": ("set", "add", "del", "delete", "flush", "change", "replace", "append"),
    "dig": ("-f",),
    "host": (),
}

# `cat` is only permitted on files that describe the local system. Reading
# arbitrary paths is a different risk class from printing /proc/cpuinfo.
SAFE_CAT_PREFIXES = (
    "/etc/os-release", "/etc/hostname", "/etc/issue", "/etc/machine-id",
    "/etc/system-release", "/etc/redhat-release", "/etc/fedora-release",
    "/proc/cpuinfo", "/proc/meminfo", "/proc/version",
)

# Binaries whose *use* mutates local state and so require intrusive=True.
INTRUSIVE_BINARIES = frozenset({"ssh", "smbclient", "nc", "curl"})


@dataclass(frozen=True)
class Scope:
    """An engagement's declared operational boundary."""

    name: str
    networks: tuple[ipaddress.IPv4Network, ...] = ()
    excluded: tuple[ipaddress.IPv4Network, ...] = ()
    note: str = ""
    # what the operator actually asked about; scanning beyond this is refused
    focus: tuple[ipaddress.IPv4Network, ...] = ()
    # quiet | balanced | aggressive — drives flags and pacing
    profile: str = "quiet"
    # explicit opt-in for scanning wider than focus (recon phase only)
    breadth: bool = False

    @classmethod
    def from_note(cls, note) -> "Scope":
        meta = note.meta or {}

        def parse(values) -> tuple[ipaddress.IPv4Network, ...]:
            out = []
            for value in values or []:
                for item in _IPV4.findall(str(value)):
                    try:
                        out.append(ipaddress.ip_network(item, strict=False))
                    except ValueError:
                        continue
            return tuple(out)

        breadth = meta.get("breadth", False)
        if isinstance(breadth, str):
            breadth = breadth.strip().lower() in ("true", "yes", "1")
        return cls(
            name=str(meta.get("title", note.title)),
            networks=parse(meta.get("networks")),
            excluded=parse(meta.get("excluded")),
            note=str(meta.get("authorization", "")),
            focus=parse(meta.get("focus")),
            profile=str(meta.get("profile", "quiet")).strip().lower() or "quiet",
            breadth=bool(breadth),
        )

    def contains(self, target: str) -> bool:
        try:
            network = ipaddress.ip_network(str(target), strict=False)
        except ValueError:
            return False
        if not any(network.subnet_of(net) or net.subnet_of(network) for net in self.networks):
            return False
        return not any(network.overlaps(block) for block in self.excluded)

    def in_focus(self, target: str) -> bool:
        """Is this target what the operator asked about?

        With no explicit focus, the declared networks are the focus — so a
        normal engagement behaves as before. With focus set, anything outside
        it is out of bounds unless breadth was granted.
        """
        try:
            network = ipaddress.ip_network(str(target), strict=False)
        except ValueError:
            return False
        candidates = self.focus or self.networks
        # strict: the target must sit INSIDE the focus. A /24 that merely
        # contains the focused host is not "in focus", or asking about one
        # machine would authorise sweeping the whole subnet.
        return any(network.subnet_of(net) for net in candidates)

    def allows_wide_scan(self, target: str, step_kind: str = "") -> tuple[bool, str]:
        """Gate a scan target. Returns (allowed, reason)."""
        if not self.contains(target):
            return False, f"{target} is outside {self.describe()}"
        if self.in_focus(target):
            return True, ""
        if self.breadth and step_kind in ("recon", "recon-network", ""):
            return True, ""
        focus = ", ".join(str(n) for n in (self.focus or self.networks))
        instead = ", ".join(str(n) for n in self.focus) if self.focus else focus
        return False, (
            f"{target} is outside the focus ({focus}). "
            f"Scan {instead} instead - the operator narrowed this engagement on purpose. "
            "Do not retry a wider target; it will be refused every time."
        )

    def describe(self) -> str:
        nets = ", ".join(str(n) for n in self.networks) or "none"
        return f"{self.name} scope=[{nets}]"


@dataclass
class Decision:
    allowed: bool
    reason: str = ""
    argv: list[str] = field(default_factory=list)
    intrusive: bool = False
    targets: list[str] = field(default_factory=list)


@dataclass
class Result:
    ok: bool
    output: str
    argv: str
    returncode: int = -1
    truncated: bool = False


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    text = text.strip()
    if len(text) <= limit:
        return text, False
    head = int(limit * 0.6)
    tail = limit - head
    return f"{text[:head]}\n... [{len(text) - limit} chars dropped] ...\n{text[-tail:]}", True


@lru_cache(maxsize=1)
def _local_ips() -> frozenset[ipaddress.IPv4Address]:
    """Addresses owned by this machine, so scanning yourself is never blocked."""
    import socket

    found: set[ipaddress.IPv4Address] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            try:
                found.add(ipaddress.ip_address(info[4][0]))
            except ValueError:
                continue
    except OSError:
        pass
    return frozenset(found)


def _is_private(target: str) -> bool:
    try:
        network = ipaddress.ip_network(str(target), strict=False)
    except ValueError:
        return False
    return network.is_private or network.is_loopback


def evaluate(
    command: str,
    *,
    intrusive: bool = False,
    authorized: bool = False,
    scope: Scope | None = None,
) -> Decision:
    """Decide whether a command may run, before it runs."""
    raw = (command or "").strip()
    if not raw:
        return Decision(False, "empty command")
    if len(raw) > config.Limits.max_command_bytes:
        return Decision(False, "command too long")
    if _SHELL_CHARS.search(raw):
        return Decision(False, "shell metacharacters are not allowed; run a single binary")

    try:
        argv = shlex.split(raw)
    except ValueError as exc:
        return Decision(False, f"could not parse command: {exc}")
    if not argv:
        return Decision(False, "empty command")

    binary = argv[0].rsplit("/", 1)[-1]
    if binary in config.FORBIDDEN_BINARIES:
        return Decision(False, f"'{binary}' is forbidden in every mode")
    if binary not in config.RECON_BINARIES:
        return Decision(False, f"'{binary}' is not in the allowlist")

    # Tools live in the Kali container now: ask where they actually run.
    from . import sandbox

    if not sandbox.has_binary(binary):
        return Decision(False, f"'{binary}' is not installed on the active backend")

    tokens = set(argv[1:])
    # --script is blocked wholesale, but a handful of NSE scripts are read-only
    # and are the only way to identify an appliance. Allow those by name.
    if binary == "nmap":
        scripts = _nse_scripts(argv)
        unsafe = [name for name in scripts if name not in SAFE_NSE]
        if unsafe:
            return Decision(
                False,
                f"nmap --script {unsafe[0]} is not a read-only script; "
                f"allowed: {', '.join(sorted(SAFE_NSE))}",
                argv=argv,
            )
        if scripts:
            tokens = {
                token for token in tokens
                if token != "--script" and not token.startswith("--script=")
            }
            tokens.discard(",".join(scripts))

    for blocked in BLOCKED_FLAGS.get(binary, ()):
        if any(token == blocked or token.startswith(blocked + "=") for token in tokens):
            return Decision(False, f"flag {blocked} is blocked for {binary}")

    if binary == "cat":
        paths = [arg for arg in argv[1:] if not arg.startswith("-")]
        if not paths:
            return Decision(False, "cat needs a system file to read")
        for path in paths:
            if not any(path.startswith(prefix) for prefix in SAFE_CAT_PREFIXES):
                return Decision(
                    False,
                    f"cat is limited to system description files; {path} is not one",
                )

    wants_intrusive = intrusive or binary in INTRUSIVE_BINARIES
    if wants_intrusive and not authorized:
        return Decision(
            False,
            f"'{binary}' can change target state and needs --authorized plus a scoped engagement",
            argv=argv,
            intrusive=True,
        )

    targets = _IPV4.findall(raw)
    if scope is not None:
        for target in targets:
            if not scope.contains(target):
                return Decision(False, f"target {target} is outside {scope.describe()}", argv=argv)
            # the focus narrows the engagement; run_command must honour it too,
            # or the agent can bypass the gate by shelling out to nmap
            if scope.focus and not scope.in_focus(target):
                return Decision(
                    False,
                    f"target {target} is outside the focus "
                    f"({', '.join(str(n) for n in scope.focus)})",
                    argv=argv,
                )
    else:
        for target in targets:
            if _is_own_address(target):
                continue
            if not _is_private(target):
                return Decision(
                    False,
                    f"no engagement scope defined and {target} is not a private address; "
                    "set --scope before touching it",
                    argv=argv,
                )

    return Decision(True, "", argv=argv, intrusive=wants_intrusive, targets=targets)


def _is_own_address(target: str) -> bool:
    try:
        address = ipaddress.ip_interface(str(target)).ip
        if address.is_loopback:
            return True
    except ValueError:
        return False
    return any(address == local for local in _local_ips())


def run(
    command: str,
    *,
    intrusive: bool = False,
    authorized: bool = False,
    scope: Scope | None = None,
    timeout: int | None = None,
    limit: int | None = None,
) -> Result:
    """Evaluate then execute. Never raises for policy failures."""
    decision = evaluate(command, intrusive=intrusive, authorized=authorized, scope=scope)
    printable = " ".join(decision.argv) if decision.argv else command.strip()
    if not decision.allowed:
        return Result(False, f"BLOCKED: {decision.reason}", printable)

    timeout = timeout or config.Budget.command_timeout
    limit = limit or config.Budget.tool_output_chars
    try:
        from . import sandbox
        proc = sandbox.run(decision.argv, timeout=timeout)
    except subprocess.TimeoutExpired:
        return Result(False, f"timed out after {timeout}s", printable, returncode=-1)
    except FileNotFoundError:
        return Result(False, f"binary not found: {decision.argv[0]}", printable)
    except OSError as exc:
        return Result(False, f"execution failed: {exc}", printable)

    combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part and part.strip())
    text, truncated = _truncate(combined or "(no output)", limit)
    return Result(proc.returncode == 0, text, printable, proc.returncode, truncated)
