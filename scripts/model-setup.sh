#!/usr/bin/env bash
# Install the open WhiteRabbitNeo/DeepHat 7B and register it with Ollama.
# Weights go to the SD card; Ollama imports them into its own store.
set -euo pipefail

here="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
root="$(dirname "$here")"
models="${TERANOVA_MODEL_DIR:-/mnt/tera/models}"
gguf="$models/DeepHat-V1-7B.Q4_K_M.gguf"
url="https://huggingface.co/mradermacher/DeepHat-V1-7B-GGUF/resolve/main/DeepHat-V1-7B.Q4_K_M.gguf"

if ! command -v ollama >/dev/null 2>&1; then
    echo "ollama is not installed or not on PATH" >&2
    exit 1
fi
if [ ! -d "$(dirname "$models")" ]; then
    echo "$(dirname "$models") is missing - is the SD card mounted?" >&2
    exit 1
fi
mkdir -p "$models"

if [ ! -s "$gguf" ]; then
    echo "downloading DeepHat 7B (Q4_K_M, ~4.4 GB) to $gguf"
    curl -L --fail --retry 3 -C - -o "$gguf" "$url"
else
    echo "using existing $gguf"
fi

echo "registering deephat:7b with Ollama"
ollama create deephat:7b -f "$root/scripts/DeepHat.Modelfile"
ollama show deephat:7b | sed -n '1,18p'
df -h / /mnt/tera | tail -2
echo
echo "select it with:  /model deephat"
echo "or keep it for judgement:  TERANOVA_STRATEGIST_MODEL=deephat ./tera"
