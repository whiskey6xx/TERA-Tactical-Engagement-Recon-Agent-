#!/usr/bin/env bash
# Enable the Vulkan iGPU path for Ollama on this Steam Deck (Van Gogh / gfx1033).
#
# Why this matters, measured on an LCD Deck:
#   GPU (Vulkan iGPU): ~707 tok/s prefill, ~14.2 tok/s decode (7B Q4_K_M)
#   CPU (8 Zen 2 thr) : ~ 18 tok/s prefill, ~ 5.3 tok/s decode
# TERA-NOVA sends multi-thousand-token prompts, so prefill is the difference
# between a 2-second prompt and a 2-minute one.
#
# Ollama DROPS integrated GPUs unless OLLAMA_IGPU_ENABLE=1:
#   "dropping integrated GPU; to enable, set OLLAMA_IGPU_ENABLE=1
#    id=0 library=Vulkan name=AMD Custom GPU 0405 (RADV VANGOGH)"
#
# Run:  sudo ./scripts/ollama-tune.sh
# Undo: sudo rm /etc/systemd/system/ollama.service.d/10-terranova.conf

set -euo pipefail

DROPIN_DIR=/etc/systemd/system/ollama.service.d
DROPIN="$DROPIN_DIR/10-terranova.conf"

if [ "$(id -u)" -ne 0 ]; then
    echo "needs root: sudo $0" >&2
    exit 1
fi

echo "== before =="
journalctl -u ollama -n 200 --no-pager 2>/dev/null \
    | grep -iE "dropping integrated GPU|inference compute" | tail -3 || true

mkdir -p "$DROPIN_DIR"
cat > "$DROPIN" <<'EOF'
[Service]
# --- the one that matters -------------------------------------------------
# Ollama skips iGPUs by default; without this everything runs on CPU.
Environment=OLLAMA_IGPU_ENABLE=1

# Vulkan backend (default on, pinned here so an upgrade cannot quietly flip it)
Environment=OLLAMA_VULKAN=1
# Avoid RADV spilling into GTT, which on this APU is most of the working set.
Environment=RADV_PERFTEST=nogttspill

# --- memory discipline ----------------------------------------------------
# 9b + 4b resident at once (7.4 + 3.5 GB) kills the service on 14 GB.
Environment=OLLAMA_MAX_LOADED_MODELS=1
# One request at a time: parallel slots multiply KV cache.
Environment=OLLAMA_NUM_PARALLEL=1
# Keep the model hot between agent steps (cold load is ~60 s).
Environment=OLLAMA_KEEP_ALIVE=30m

# --- context --------------------------------------------------------------
# q8_0 halves KV cache for ~zero quality loss -> more room for weights on GPU.
Environment=OLLAMA_KV_CACHE_TYPE=q8_0
# Flash attention helps long context; disable if you see slower generation.
Environment=OLLAMA_FLASH_ATTENTION=1
EOF

echo
echo "wrote $DROPIN"
systemctl daemon-reload
systemctl restart ollama
sleep 2

echo
echo "== after =="
journalctl -u ollama -n 200 --no-pager 2>/dev/null \
    | grep -iE "dropping integrated GPU|Vulkan0|inference compute" | tail -6 || true

echo
echo "Expected: a Vulkan0 line with total ~9 GiB, and NO 'dropping integrated GPU'."
echo "Next: load a model and confirm it is on the GPU:"
echo "  ollama run jaahas/qwen3.5-uncensored:9b --keepalive 30m 'hi' >/dev/null && ollama ps"
echo "  # PROCESSOR should read '100% GPU' or a high GPU split, not '100% CPU'"
echo
echo "Then measure:  python scripts/bench.py"
