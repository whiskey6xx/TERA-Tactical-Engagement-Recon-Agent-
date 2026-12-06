# Models and storage

TERA 0.2 treats the model as a replaceable route, not a hard-coded name. Three
things matter on the Deck: the model must fit in the shared 16 GB, it must
support tool calling for utility/attack actions, and its weights must live on the
SD card rather than the 23 GB `/home`.

## The fleet

| key | model | size | role |
|---|---|---|---|
| `9b` | jaahas/qwen3.5-uncensored:9b Q6_K | 7.4 GB | default tool-calling model |
| `4b` | jaahas/qwen3.5-uncensored:4b Q6_K | 3.5 GB | lighter tool calls |
| `2b` | jaahas/qwen3.5-uncensored:2b Q8_0 | 2.0 GB | smoke tests / last resort |
| `deephat` | deephat:7b Q4_K_M (DeepHat-V1-7B) | 4.7 GB | security reasoning / strategist |

`/model deephat` selects it for the run. The campaign strategist uses
`TERANOVA_STRATEGIST_MODEL` (default `deephat`) so judgement comes from the
security model while the tool-calling model executes; set it to the same key as
the run, or empty to fall back.

`ollama show deephat:7b` reports `Capabilities: tools, completion`, so it can
also drive the tool loop directly.

## DeepHat V2

DeepHat V2 is the current Kindo/WhiteRabbitNeo model. It is **not public**:
Kindo's deployment guide requires a fine-grained Hugging Face token for the
weights and serves it with vLLM. The open weights are
[DeepHat/DeepHat-V1-7B](https://huggingface.co/DeepHat/DeepHat-V1-7B)
(Qwen2.5-Coder-7B, Apache-2.0, 32k context). 0.2 ships the open 7B and can point
at a V2 endpoint as an OpenAI-compatible base URL or a raw Ollama name once the
operator has access.

## Install the open DeepHat 7B on the SD card

The source GGUF is downloaded once; Ollama imports it into its own store.

```bash
mkdir -p /mnt/tera/models
curl -L -C - -o /mnt/tera/models/DeepHat-V1-7B.Q4_K_M.gguf \
  https://huggingface.co/mradermacher/DeepHat-V1-7B-GGUF/resolve/main/DeepHat-V1-7B.Q4_K_M.gguf
ollama create deephat:7b -f scripts/DeepHat.Modelfile
ollama show deephat:7b
```

`scripts/model-setup.sh` does both steps and refuses to run if the SD card is
missing. The GGUF is ~4.4 GB; Q4_K_M is the quality floor for agentic work.

## Ollama and disk

The system Ollama service stores blobs under `/usr/share/ollama/.ollama`, which
is on the root filesystem, not `/home`. Check it before adding another model:

```bash
df -h / /home /mnt/tera
du -sh /usr/share/ollama/.ollama/models
ollama list
```

If the root fills, move Ollama's store to the SD card with a systemd drop-in
(as root) or run a user-level server:

```bash
OLLAMA_MODELS=/mnt/tera/ollama OLLAMA_HOST=127.0.0.1:11435 ollama serve
```

Then start TERA with `OLLAMA_HOST=http://127.0.0.1:11435`.

## Unsloth

The Unsloth Desktop AppImage (`Unsloth-Desktop-Linux.AppImage`, ~178 MB) is the
training/quantisation studio, not an inference server. It can run from the SD
card, and its caches must not land in `/home`:

```bash
mkdir -p /mnt/tera/unsloth
export HF_HOME=/mnt/tera/unsloth/hf
export HF_HUB_CACHE=/mnt/tera/unsloth/hf/hub
export UNSLOTH_CACHE=/mnt/tera/unsloth/cache
export TMPDIR=/mnt/tera/tmp
/mnt/tera/apps/Unsloth-Desktop-Linux.AppImage
```

The AppImage self-mounts with FUSE. If FUSE is unavailable:
`APPIMAGE_EXTRACT_AND_RUN=1 ./Unsloth-Desktop-Linux.AppImage` extracts to a
temporary directory — point `TMPDIR` at the SD card first, or extraction fills
`/home`. Do not use `--appimage-extract` on the 700 MB-free home volume.

TERA does not need Unsloth at runtime. Use it to quantise or fine-tune, then
serve the GGUF through Ollama (or llama.cpp) and select it with `/model`.

## Why not 16k context everywhere

Ollama allocates KV cache per token. On the Deck, 8–16k is the working window;
the campaign and briefs are deliberately assembled by Python so the model never
needs a 128k conversation. `deephat` is configured for 16k, the Qwen fleet for
8k. `OLLAMA_KV_CACHE_TYPE=q8_0` is already set in the service drop-in and halves
the cache with little quality loss.
