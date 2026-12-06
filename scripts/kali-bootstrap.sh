#!/usr/bin/env bash
# Bootstrap the tera-kali distrobox with TERA's toolset.
#
#   ./scripts/kali-bootstrap.sh          # run from the host, no sudo needed
#   ./scripts/kali-bootstrap.sh --check  # report what is present
#
# Idempotent: safe to re-run after a container rebuild.
#
# Why this exists: distrobox creates ~/.config as root on first setup, so the
# container user cannot write its own nuclei config and `nuclei -update-templates`
# dies with "could not create config file". The chown below is that fix.

set -euo pipefail

CONTAINER="tera-kali"
CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

if ! command -v distrobox >/dev/null 2>&1; then
    echo "distrobox is not installed; run scripts/tera-workbench.sh first" >&2
    exit 1
fi
if ! distrobox list 2>/dev/null | grep -q "$CONTAINER"; then
    echo "container '$CONTAINER' does not exist; create it with:" >&2
    echo "  distrobox create --name $CONTAINER --image docker.io/kalilinux/kali-rolling --home /mnt/tera/homes/$CONTAINER" >&2
    exit 1
fi

# NOTE ON CAPABILITIES
#   distrobox containers do not get CAP_NET_RAW, so `nmap -sn` (and any SYN or
#   ARP scan) fails with "Couldn't open a raw socket". File capabilities do not
#   help: the container's bounding set excludes it.
#   TERA therefore uses TCP connect scans (-sT), which need no capabilities.
#   To get full nmap, recreate the container with:
#     distrobox create --name tera-kali --additional-flags "--cap-add=NET_RAW --cap-add=NET_ADMIN" ...
#   and re-run this script.

read -r -d '' SCRIPT <<'INNER' || true
set -e
export DEBIAN_FRONTEND=noninteractive
export NUCLEI_CONFIG_DIR="$HOME/.config/nuclei"

# 1. the ownership fix (distrobox makes ~/.config as root)
sudo chown -R "$(id -u):$(id -g)" "$HOME" 2>/dev/null || true
mkdir -p "$HOME/.config" "$HOME/.local/share" "$HOME/.local/nuclei-templates"

# 2. apt tooling
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends \
  nmap masscan nikto nuclei sqlmap hydra ffuf feroxbuster whatweb \
  smbclient enum4linux-ng hashcat seclists dnsutils whois netexec \
  snmp smbmap netcat-traditional jq curl git pipx python3-venv openssh-client

# 3. python tooling (SMB / AD / kerberos); netexec is apt-only, not on PyPI
for pkg in impacket certipy-ad bloodhound-python; do
  if ! command -v "${pkg%%-*}" >/dev/null 2>&1; then
    pipx install "$pkg" >/dev/null 2>&1 || echo "  pipx $pkg: failed"
  fi
done

# 3b. impacket ships only 5 scripts in apt; pipx has the roasting tools, which
#     install as GetNPUsers.py in ~/.local/bin and are not on a non-login PATH.
for pair in "GetNPUsers.py:impacket-GetNPUsers" "GetUserSPNs.py:impacket-GetUserSPNs"; do
  src="${pair%%:*}"; dst="${pair##*:}"
  if [ -f "$HOME/.local/bin/$src" ]; then
    chmod +x "$HOME/.local/bin/$src" 2>/dev/null || true
    sudo ln -sf "$HOME/.local/bin/$src" "/usr/local/bin/$dst" || true
  fi
done

# 4. nuclei templates
if [ "$(find "$HOME/.local/nuclei-templates" -name '*.yaml' 2>/dev/null | wc -l)" -lt 100 ]; then
  nuclei -update-templates >/dev/null 2>&1 || echo "  nuclei templates: failed"
fi
INNER

if [ "$CHECK_ONLY" -eq 1 ]; then
    distrobox enter "$CONTAINER" -- bash -lc '
      printf "  %-16s %s\n" "nmap"       "$(command -v nmap || echo MISSING)"
      printf "  %-16s %s\n" "nuclei"     "$(command -v nuclei || echo MISSING)"
      printf "  %-16s %s\n" "sqlmap"     "$(command -v sqlmap || echo MISSING)"
      printf "  %-16s %s\n" "hydra"      "$(command -v hydra || echo MISSING)"
      printf "  %-16s %s\n" "netexec"    "$(command -v nxc || command -v netexec || echo MISSING)"
      printf "  %-16s %s\n" "certipy"    "$(command -v certipy || echo MISSING)"
      printf "  %-16s %s\n" "bloodhound" "$(command -v bloodhound-python || echo MISSING)"
      printf "  %-16s %s\n" "impacket"   "$(python3 -c "import impacket; print(impacket.__file__)" 2>/dev/null || echo MISSING)"
      printf "  %-16s %s\n" "templates"  "$(find "$HOME/.local/nuclei-templates" -name "*.yaml" 2>/dev/null | wc -l)"
      printf "  %-16s %s\n" "seclists"   "$(du -sh /usr/share/seclists 2>/dev/null | cut -f1)"
      printf "  %-16s %s\n" "snmpwalk"   "$(command -v snmpwalk || echo MISSING)"
      printf "  %-16s %s\n" "roasting"   "$(command -v impacket-GetNPUsers || echo MISSING)"
    '
    exit 0
fi

echo "  bootstrapping $CONTAINER (this takes a while on SD)…"
printf '%s\n' "$SCRIPT" | distrobox enter "$CONTAINER" -- bash -ls
echo
echo "  done. verify with: ./scripts/kali-bootstrap.sh --check"
