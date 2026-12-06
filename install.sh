#!/usr/bin/env bash
# TERA-NOVA installer for Linux.
#
#   ./install.sh                 venv + pinned Python dependencies + launcher
#   ./install.sh --with-browser  also install Playwright Chromium
#   ./install.sh --with-container
#                                create the optional tera-kali distrobox
#   ./install.sh --no-desktop    skip the desktop entry
#
# It never installs system packages, never runs sudo, and never downloads model
# weights. Those are explicit operator choices documented in README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
WITH_BROWSER=0
WITH_CONTAINER=0
DESKTOP=1
for arg in "$@"; do
    case "$arg" in
        --with-browser) WITH_BROWSER=1 ;;
        --with-container) WITH_CONTAINER=1 ;;
        --no-desktop) DESKTOP=0 ;;
        -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }

command -v python3 >/dev/null || { warn "python3 is required"; exit 1; }
PY_OK=$(python3 - <<'PY'
import sys
print(1 if sys.version_info >= (3, 10) else 0)
PY
)
[ "$PY_OK" = "1" ] || { warn "Python 3.10+ is required"; exit 1; }

if [ ! -x "$ROOT/venv/bin/python" ]; then
    say "creating venv/"
    python3 -m venv "$ROOT/venv"
fi
say "installing pinned dependencies"
"$ROOT/venv/bin/python" -m pip install --upgrade pip >/dev/null
"$ROOT/venv/bin/python" -m pip install -r "$ROOT/requirements.txt"

chmod +x "$ROOT/tera" "$ROOT/tn" 2>/dev/null || true
mkdir -p "$ROOT/vault"

if [ "$WITH_BROWSER" = "1" ]; then
    say "installing Playwright Chromium"
    "$ROOT/venv/bin/python" -m playwright install chromium
fi

if [ "$WITH_CONTAINER" = "1" ]; then
    if command -v distrobox >/dev/null; then
        say "creating tera-kali distrobox (Kali rolling)"
        distrobox create -n tera-kali -i docker.io/kalilinux/kali-rolling:latest || true
        warn "inside the container run: sudo apt update && sudo apt install -y nmap nuclei ffuf nikto smbclient whatweb"
    else
        warn "distrobox is not installed; skipping the container"
    fi
fi

if [ "$DESKTOP" = "1" ] && [ -d "$HOME/.local/share/applications" ]; then
    DESKTOP_FILE="$HOME/.local/share/applications/tera-nova.desktop"
    cat > "$DESKTOP_FILE" <<DESK
[Desktop Entry]
Type=Application
Name=TERA-NOVA
Comment=Tactical Engagement & Reconnaissance Agent
Exec=$ROOT/tera
Path=$ROOT
Icon=$ROOT/art/emotes/cheer.png
Terminal=true
Categories=Network;Security;Utility;
DESK
    chmod +x "$DESKTOP_FILE"
    say "desktop entry: $DESKTOP_FILE"
fi

say "checking optional model runtime"
if command -v ollama >/dev/null; then
    echo "  ollama found. Pull a tools-capable model, for example:"
    echo "    ollama pull qwen2.5-coder:7b"
else
    echo "  ollama not found. Install it from https://ollama.com, or point"
    echo "  TERANOVA_LLM_BASE at any OpenAI-compatible local server."
fi

cat <<'DONE'

TERA-NOVA is installed.

  cd "$ROOT"
  ./tera

First run:
  /scope local
  /authorize on
  /model                 # choose a model that fits your RAM
  /help

Only test systems you own or have explicit written permission to test.
Read LEGAL.md and SECURITY.md first.
DONE
