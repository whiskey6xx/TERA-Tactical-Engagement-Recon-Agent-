"""Paths, model fleet, and context budgets.

Everything here is tuned for a Steam Deck LCD (16 GB shared RAM, 8 cores)
running a 9B model at Q6_K. The single most important number is
`num_ctx`: Ollama allocates KV cache per token, so 128k context on a 9B
is a multi-GB allocation that will thrash the Deck. 8-12k is the sweet
spot for this architecture because the briefs are assembled by Python,
not accumulated by the model.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VAULT_DIR = Path(os.environ.get("TERANOVA_VAULT", PROJECT_ROOT / "vault")).resolve()
OLLAMA_BASE = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
# Any OpenAI-compatible endpoint (Unsloth Studio, llama-server, vLLM, or a
# hosted DeepHat V2). Empty means "use Ollama".
LLM_BASE = os.environ.get("TERANOVA_LLM_BASE", "").strip().rstrip("/")
LLM_API_KEY = os.environ.get("TERANOVA_LLM_KEY", "local").strip()


@dataclass(frozen=True)
class ModelSpec:
    """One entry in the local model fleet."""

    model_id: str
    num_ctx: int = 12288
    temperature: float = 0.15
    num_predict: int = 900

    @property
    def short(self) -> str:
        return self.model_id.rsplit(":", 1)[-1]


FLEET: dict[str, ModelSpec] = {
    "9b": ModelSpec(
        model_id="ollama_chat/jaahas/qwen3.5-uncensored:9b",
        num_ctx=8192,
        temperature=0.15,
        num_predict=400,
    ),
    "4b": ModelSpec(
        model_id="ollama_chat/jaahas/qwen3.5-uncensored:4b",
        num_ctx=8192,
        temperature=0.2,
        num_predict=400,
    ),
    "2b": ModelSpec(
        model_id="ollama_chat/jaahas/qwen3.5-uncensored:2b",
        num_ctx=8192,
        temperature=0.2,
        num_predict=320,
    ),
    # WhiteRabbitNeo / DeepHat. The open 7B (Qwen2.5-Coder base) is the
    # security-reasoning model; a gated V2 endpoint can be named directly.
    # 16k context is the useful working window on a 16 GB Deck at Q4.
    "deephat": ModelSpec(
        model_id="ollama_chat/deephat:7b",
        num_ctx=16384,
        temperature=0.2,
        num_predict=700,
    ),
}

# Optional separate model for the campaign strategist (no tool calls needed).
# Empty means "use the run's model"; set TERANOVA_STRATEGIST_MODEL=deephat to
# keep the security model for judgement and the tool-capable model for actions.
STRATEGIST_MODEL = os.environ.get("TERANOVA_STRATEGIST_MODEL", "deephat").strip()

DEFAULT_MODEL = "9b"


def guess_ctx(params_b: float) -> int:
    """Pick a context window that fits a model of this size on a Deck.

    Rough rule: the smaller the weights, the more KV cache headroom exists,
    but total RAM (14 GB usable) is the ceiling either way.
    """
    if params_b <= 3.5:
        return 8192
    if params_b <= 6:
        return 10240
    return 12288


def spec_for(model_name: str, params_b: float | None = None) -> ModelSpec:
    """Build a spec for any Ollama model name, not just the bundled fleet.

    `model_name` may be 'qwen3:8b', 'huihui_ai/qwen3-abliterated:8b', or a
    name already carrying a provider prefix.
    """
    name = model_name.strip()
    if not name.startswith(("ollama_chat/", "ollama/")):
        name = f"ollama_chat/{name}"
    size = params_b if params_b and params_b > 0 else 8.0
    return ModelSpec(model_id=name, num_ctx=guess_ctx(size))


@dataclass(frozen=True)
class Budget:
    """Hard caps. Every one of these exists to protect a 9B on 16 GB.

    Tuned against measured performance on the target Deck: the 9b generates
    at roughly 3 tok/s and the 4b at roughly 4.4 tok/s, so output length — not
    context length — is the thing that sets wall-clock time. `num_predict` is
    kept small so one rambling step cannot cost five minutes.
    """

    brief_chars: int = 9000        # deterministic context handed to the model
    tool_output_chars: int = 2600  # anything longer is head/tail truncated
    max_steps: int = 4             # ReAct steps inside one iteration
    max_iterations: int = 8        # outer loop iterations per session
    max_seconds: int = 3600        # wall-clock budget for a whole session
    command_timeout: int = 180     # seconds per shell command
    scan_timeout: int = 420        # seconds per nmap scan
    history_items: int = 6         # exploration nodes shown in a brief
    # seconds to wait for the operator to /confirm a high-blast action
    approval_wait: float = 300.0
    knowledge_items: int = 8       # asset nodes shown in a brief


@dataclass(frozen=True)
class Limits:
    """Global safety rails."""

    max_hosts_per_scan: int = 256
    max_services_shown: int = 12
    max_command_bytes: int = 2000
    max_note_bytes: int = 24_000


# Consumed by policy.py. Read-only recon that is safe to run at any time.
RECON_BINARIES = (
    "nmap", "ping", "ip", "ss", "arp", "curl", "dig", "host", "whois",
    "traceroute", "nc", "smbclient", "ssh", "jq", "sort", "uniq", "head", "tail",
    # local system inspection: read-only, and an agent asked "what are you
    # running on" should not be blocked from answering
    "uname", "uptime", "free", "df", "nproc", "lscpu", "lsb_release", "whoami", "id", "cat",
    # read-only queries and Kerberos ticket requests (roasting). Deliberately
    # excludes secretsdump/psexec: dumping credentials or executing remotely is
    # a different class of action and is not reachable through run_command.
    "snmpwalk", "snmpget", "impacket-GetNPUsers", "impacket-GetUserSPNs",
)

# Never allowed, in any mode, at any authorization level.
FORBIDDEN_BINARIES = (
    "rm", "dd", "mkfs", "shutdown", "reboot", "systemctl", "sudo", "su",
    "chmod", "chown", "kill", "pkill", "killall", "mount", "umount",
    "bash", "sh", "zsh", "python", "python3", "perl", "ruby", "node",
    "eval", "exec", "source", "crontab", "iptables", "nft", "useradd",
    "passwd", "visudo",
)
