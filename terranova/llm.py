"""Model factory and discovery.

One place that knows how to talk to Ollama, so every mode gets identical
inference settings and the context budget is enforced centrally.

Deliberately permissive about which model is used: an abliterated or
uncensored build is a practical requirement for this kind of work, and models
get swapped often. Any installed Ollama model that advertises the `tools`
capability can be selected by name, and the context window is derived from its
parameter count rather than hard-coded.
"""

from __future__ import annotations

import json
import re
import urllib.request

from smolagents import LiteLLMModel

from . import config

_PARAM_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([bBmM])")


def catalog() -> list[dict]:
    """Full Ollama model info, or [] when the server is unreachable."""
    try:
        with urllib.request.urlopen(f"{config.OLLAMA_BASE}/api/tags", timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
        return list(payload.get("models", []))
    except Exception:
        return []


def installed() -> list[str]:
    return [item.get("name", "") for item in catalog()]


def _params_b(details: dict) -> float:
    """Parameter count in billions, from '9.0B' or similar strings."""
    raw = str(details.get("parameter_size", "") or "")
    match = _PARAM_RE.search(raw)
    if not match:
        return 0.0
    value = float(match.group(1))
    return value / 1000.0 if match.group(2).lower() == "m" else value


def info(name: str) -> dict | None:
    for item in catalog():
        if item.get("name") == name or item.get("model") == name:
            details = item.get("details", {}) or {}
            return {
                "name": item.get("name", name),
                "params_b": _params_b(details),
                "params": details.get("parameter_size", "?"),
                "quant": details.get("quantization_level", "?"),
                "size_gb": round(item.get("size", 0) / 1e9, 1),
                "tools": "tools" in (item.get("capabilities") or []),
            }
    return None


def supports_tools(name: str) -> bool:
    meta = info(name)
    return bool(meta and meta["tools"])


def resolve(selection: str | None) -> config.ModelSpec:
    """Turn a fleet key or a raw model name into a ModelSpec.

    Accepts: '9b' / '4b' / '2b' (fleet keys), a bare Ollama name, or a full
    'provider/name'. Unknown names still work — they are passed through, and
    `check()` reports whether the server actually has them.
    """
    key = (selection or config.DEFAULT_MODEL).strip()
    if key in config.FLEET:
        return config.FLEET[key]
    meta = info(key)
    return config.spec_for(key, meta["params_b"] if meta else None)


def recommend() -> dict[str, str]:
    """Suggest a fleet mapping from what is actually installed.

    Picks the largest tool-capable model for the heavy modes and the smallest
    for the offline ones. This is how a new abliterated model gets picked up
    without editing config.
    """
    usable = [item for item in catalog() if "tools" in (item.get("capabilities") or [])]
    if not usable:
        return {}
    ranked = sorted(usable, key=lambda item: _params_b(item.get("details", {}) or {}))
    return {
        "big": ranked[-1].get("name", ""),
        "small": ranked[0].get("name", ""),
    }


def loaded() -> list[dict]:
    """Models currently resident in memory, with their size in GB.

    On a 14 GB Deck, two resident models plus KV cache is enough to make
    Ollama die mid-run, so the doctor warns when more than one is loaded.
    """
    try:
        with urllib.request.urlopen(f"{config.OLLAMA_BASE}/api/ps", timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
        out = []
        for item in payload.get("models", []):
            # `size` is the whole loaded model; `size_vram` is the portion in
            # VRAM and is already included in it. Adding both double-counts.
            total = item.get("size", 0)
            vram = item.get("size_vram", 0)
            out.append(
                {
                    "name": item.get("name", ""),
                    "size_gb": round(total / 1e9, 1),
                    "vram_gb": round(vram / 1e9, 1),
                    "on_gpu": bool(vram) and vram >= total * 0.95,
                }
            )
        return out
    except Exception:
        return []


def build_model(spec: config.ModelSpec) -> LiteLLMModel:
    """Create a smolagents model bound to Ollama or an OpenAI-compatible base.

    `TERANOVA_LLM_BASE` switches the route without touching the code: point it
    at Unsloth Studio, llama-server, vLLM or a hosted DeepHat V2 and use the
    model name the server exposes.
    """
    if config.LLM_BASE:
        model_id = spec.model_id
        for prefix in ("ollama_chat/", "ollama/"):
            if model_id.startswith(prefix):
                model_id = model_id[len(prefix):]
        if not model_id.startswith(("openai/", "hosted_vllm/")):
            model_id = "openai/" + model_id
        return LiteLLMModel(
            model_id=model_id,
            api_base=config.LLM_BASE,
            api_key=config.LLM_API_KEY,
            num_ctx=spec.num_ctx,
            temperature=spec.temperature,
            num_predict=spec.num_predict,
            top_p=0.9,
            repeat_penalty=1.05,
        )
    return LiteLLMModel(
        model_id=spec.model_id,
        api_base=config.OLLAMA_BASE,
        api_key="ollama",
        num_ctx=spec.num_ctx,
        temperature=spec.temperature,
        num_predict=spec.num_predict,
        top_p=0.9,
        repeat_penalty=1.05,
    )


def check(selection: str | None) -> tuple[bool, str]:
    """Verify the selected model exists and can actually call tools."""
    spec = resolve(selection)
    target = spec.model_id.split("/", 1)[-1]
    if config.LLM_BASE:
        try:
            with urllib.request.urlopen(
                    f"{config.LLM_BASE}/v1/models", timeout=4) as response:
                payload = json.loads(response.read().decode("utf-8"))
            names = [str(item.get("id") or "") for item in payload.get("data") or []]
        except Exception:
            return False, f"OpenAI-compatible server unreachable at {config.LLM_BASE}"
        if names and target not in names:
            return False, (f"model '{target}' is not served by {config.LLM_BASE}. "
                           f"Have: {', '.join(names[:8])}")
        return True, (f"{target} via {config.LLM_BASE} "
                      f"(num_ctx={spec.num_ctx})")
    names = installed()
    if not names:
        return False, f"Ollama is not responding at {config.OLLAMA_BASE}"
    if target not in names:
        return False, f"model '{target}' is not installed. Have: {', '.join(names)}"
    if not supports_tools(target):
        return False, (
            f"'{target}' does not advertise the 'tools' capability, so it cannot "
            "drive a ToolCallingAgent. Use a tools-capable build."
        )
    return True, f"{target} (params={info(target)['params']}, num_ctx={spec.num_ctx})"
