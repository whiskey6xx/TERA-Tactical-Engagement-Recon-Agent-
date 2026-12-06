#!/usr/bin/env python3
"""Measure what this machine actually does, per model and per backend.

Reports prefill and decode separately, because they have different ceilings:
prefill is compute-bound (the GPU wins by a lot) and decode is bandwidth-bound
(a ~4.7 GB model caps near the mid-teens of tok/s on this APU).

    python scripts/bench.py                    # fleet models
    python scripts/bench.py --models 9b 4b
    python scripts/bench.py --check            # what backend is live right now?

Use it before and after scripts/ollama-tune.sh to see the GPU switch land.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))

from terranova import config, llm  # noqa: E402

# A realistic prefill load. TERA-NOVA sends ~1,800-2,200 tokens per step
# (system prompt + tool schemas + brief), so measuring prefill on a 30-token
# prompt measures fixed overhead, not prefill.
def make_prompt(words: int = 1400) -> str:
    lines = [
        "=== STATE ===",
        "mode=attack iteration=2/8 scope=192.168.50.0/24",
        "=== OBJECTIVE ===",
        "map the lab and find a path to the domain controller",
        "=== KNOWLEDGE (asset graph) ===",
    ]
    for index in range(words // 10):
        host = f"10.20.30.{(index % 240) + 1}"
        lines.append(
            f"- [[host-{host}]] host {host} ports=[22,80,443,445] "
            f"services ssh http https smb status live"
        )
    lines.append("=== RULES ===")
    lines.append("One tool call per step. Record every attempt with explore_record.")
    return "\n".join(lines)


def post(path: str, payload: dict, timeout: int = 900) -> dict:
    request = urllib.request.Request(
        f"{config.OLLAMA_BASE}{path}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode())


def bench_model(name: str, n_predict: int, prompt_words: int = 1400, num_ctx: int = 8192, num_gpu=None) -> dict:
    payload = {
        "model": name,
        "prompt": make_prompt(prompt_words),
        "stream": False,
        "options": {
            "num_predict": n_predict,
            "temperature": 0,
            "seed": 42,
            "num_ctx": num_ctx,
        },
    }
    if num_gpu is not None:
        payload["options"]["num_gpu"] = num_gpu
    started = time.time()
    try:
        data = post("/api/generate", payload)
    except Exception as exc:
        return {"model": name, "error": f"{type(exc).__name__}: {exc}"}
    wall = time.time() - started

    decode_n = data.get("eval_count") or 0
    decode_ns = data.get("eval_duration") or 1
    prefill_n = data.get("prompt_eval_count") or 0
    prefill_ns = data.get("prompt_eval_duration") or 1
    return {
        "model": name,
        "prefill_tok_s": prefill_n / (prefill_ns / 1e9) if prefill_n else 0.0,
        "decode_tok_s": decode_n / (decode_ns / 1e9) if decode_n else 0.0,
        "prefill_n": prefill_n,
        "decode_n": decode_n,
        "load_s": (data.get("load_duration") or 0) / 1e9,
        "wall_s": wall,
    }


def check() -> int:
    resident = llm.loaded()
    if not resident:
        print("no model resident — nothing to check")
        print("load one:  ollama run <model> --keepalive 30m 'hi'")
        return 1
    print("resident models:")
    for item in resident:
        print(f"  {item['size_gb']:>6.1f} GB  {item['name']}")
    catalog = {item.get("name"): item for item in llm.catalog()}
    for item in resident:
        meta = catalog.get(item["name"], {})
        total = meta.get("size", 0) / 1e9
        if total and item["size_gb"] < total * 0.8:
            print(f"  WARNING: {item['name']} is only {item['size_gb']:.1f} GB resident "
                  f"of {total:.1f} GB — likely partial CPU offload")
    print()
    print("For the authoritative split run:  ollama ps")
    print("  PROCESSOR '100% GPU' is what you want; '100% CPU' means")
    print("  OLLAMA_IGPU_ENABLE=1 is still unset (see scripts/ollama-tune.sh).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark local Ollama models.")
    parser.add_argument("--models", nargs="*", help="fleet keys or model names")
    parser.add_argument("--tokens", type=int, default=200, help="tokens to decode per run")
    parser.add_argument("--prompt-words", type=int, default=1400, help="rough prompt size for the prefill test")
    parser.add_argument("--ctx", type=int, default=8192, help="num_ctx, match the fleet default")
    parser.add_argument("--cpu", action="store_true", help="force num_gpu=0 for a same-machine A/B")
    parser.add_argument("--check", action="store_true", help="inspect the resident model and exit")
    args = parser.parse_args()

    if args.check:
        return check()

    names = args.models or list(config.FLEET)
    results = []
    for selection in names:
        spec = llm.resolve(selection)
        target = spec.model_id.split("/", 1)[-1]
        print(f"benchmarking {target} ...", flush=True)
        results.append(bench_model(target, args.tokens, args.prompt_words, args.ctx, 0 if args.cpu else None))

    print()
    header = f"{'model':<44} {'prefill':>10} {'decode':>9} {'load':>7} {'wall':>7}"
    print(header)
    print("-" * len(header))
    for row in results:
        if "error" in row:
            print(f"{row['model']:<44} ERROR {row['error'][:60]}")
            continue
        print(
            f"{row['model']:<44} {row['prefill_tok_s']:>7.1f} t/s "
            f"{row['decode_tok_s']:>6.1f} t/s {row['load_s']:>6.1f}s {row['wall_s']:>6.1f}s"
            f"   ({row['prefill_n']}p/{row['decode_n']}d)"
        )
    print()
    print("Measured on this Deck (qwen3.5-uncensored, ctx 8192, same prompt):")
    print("  model  quant   backend   prefill    decode")
    print("  9b     Q6_K    GPU       ~91 t/s    ~7.4 t/s")
    print("  9b     Q6_K    CPU       ~16 t/s    ~2.9 t/s")
    print("  4b     Q6_K    GPU      ~116 t/s   ~13.5 t/s")
    print()
    print("Confirm the backend with:  ollama ps   (PROCESSOR should read 100% GPU)")
    print("A CPU-forced run stays resident ~30 min; clear it with: ollama stop <model>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
