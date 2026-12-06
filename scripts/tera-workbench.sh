#!/usr/bin/env bash
# Provision TERA's workbench on the SD card.
#
#   ./scripts/tera-workbench.sh --check      # detect only, changes nothing
#   sudo ./scripts/tera-workbench.sh         # provision
#   sudo ./scripts/tera-workbench.sh /dev/mmcblk0p1 /mnt/tera
#
# What it does:
#   1. finds the SD card's ext4 partition (any ext4 on an mmcblk device)
#   2. pins it to a stable mount point by UUID with a nofail fstab entry
#      (udisks' /run/media path is transient and unusable as a graphroot)
#   3. creates the workbench layout
#   4. points podman's storage at the card
#   5. makes sure distrobox is installed
#
# Safe to re-run.

set -euo pipefail

CHECK_ONLY=0
if [ "${1:-}" = "--check" ]; then
    CHECK_ONLY=1
    shift
fi

DEVICE_ARG="${1:-}"
TARGET_MOUNT="${2:-/mnt/tera}"

die() { printf '\n  ✗ %s\n\n' "$*" >&2; exit 1; }
ok()  { printf '  ✓ %s\n' "$*"; }
say() { printf '  · %s\n' "$*"; }

# ---------------------------------------------------------------- detect
detect_device() {
    if [ -n "$DEVICE_ARG" ]; then
        printf '%s' "$DEVICE_ARG"
        return
    fi
    # any ext4 partition living on an mmc device
    for part in /dev/mmcblk*p*; do
        [ -b "$part" ] || continue
        [ "$(lsblk -nlo FSTYPE "$part" 2>/dev/null | head -1)" = "ext4" ] || continue
        printf '%s' "$part"
        return
    done
}

DEVICE="$(detect_device)"
[ -n "$DEVICE" ] || die "no ext4 partition found on an mmc device"
[ -b "$DEVICE" ] || die "$DEVICE is not a block device"
case "$DEVICE" in
    /dev/mmcblk*p*) ;;
    *) die "$DEVICE is not an SD card partition" ;;
esac

FSTYPE="$(lsblk -nlo FSTYPE "$DEVICE" | head -1)"
[ "$FSTYPE" = "ext4" ] || die "$DEVICE is $FSTYPE, not ext4"

UUID="$(lsblk -nlo UUID "$DEVICE" | head -1)"
[ -n "$UUID" ] || die "could not read a UUID for $DEVICE"

LABEL="$(lsblk -nlo LABEL "$DEVICE" | head -1)"
SIZE="$(lsblk -nlo SIZE "$DEVICE" | head -1)"
CURRENT="$(findmnt -no TARGET "$DEVICE" 2>/dev/null || true)"

echo
echo "  card    : $DEVICE  ($SIZE, ext4, label '${LABEL:-none}')"
echo "  uuid    : $UUID"
echo "  mounted : ${CURRENT:-(not mounted)}"
echo "  target  : $TARGET_MOUNT"
echo

if [ "$CHECK_ONLY" -eq 1 ]; then
    if [ -n "$CURRENT" ] && [ "$CURRENT" != "$TARGET_MOUNT" ]; then
        say "would remount $CURRENT -> $TARGET_MOUNT and pin it in /etc/fstab"
    elif [ -z "$CURRENT" ]; then
        say "would mount at $TARGET_MOUNT and pin it in /etc/fstab"
    else
        ok "already at $TARGET_MOUNT"
    fi
    say "would set podman graphroot -> $TARGET_MOUNT/containers"
    say "would create containers/ wordlists/ loot/ tmp/"
    command -v distrobox >/dev/null 2>&1 \
        && ok "distrobox installed" \
        || say "would install distrobox via dnf"
    exit 0
fi

# ---------------------------------------------------------------- guards
[ "$(id -u)" -eq 0 ] || die "needs root: sudo $0${DEVICE_ARG:+ $DEVICE_ARG}"
USER_NAME="${SUDO_USER:-$USER}"
USER_HOME="$(getent passwd "$USER_NAME" | cut -d: -f6)"
[ -n "$USER_HOME" ] || die "cannot resolve home for $USER_NAME"

# ---------------------------------------------------------------- mount
if [ "$CURRENT" = "$TARGET_MOUNT" ]; then
    ok "already mounted at $TARGET_MOUNT"
else
    mkdir -p "$TARGET_MOUNT"
    if [ -n "$CURRENT" ]; then
        umount "$CURRENT" 2>/dev/null || umount -l "$CURRENT"
        ok "unmounted $CURRENT"
    fi
    mount "UUID=$UUID" "$TARGET_MOUNT"
    ok "mounted at $TARGET_MOUNT"
fi

if grep -q "UUID=$UUID" /etc/fstab 2>/dev/null; then
    ok "fstab already references $UUID"
else
    cp /etc/fstab "/etc/fstab.bak.$(date +%Y%m%d-%H%M%S)"
    # nofail: an absent card must never block boot
    printf 'UUID=%s %s ext4 defaults,nofail,x-systemd.device-timeout=10 0 2\n' \
        "$UUID" "$TARGET_MOUNT" >> /etc/fstab
    ok "fstab entry added (backup kept)"
fi

# ---------------------------------------------------------------- layout
mkdir -p "$TARGET_MOUNT"/{containers,wordlists,loot,tmp}
chown -R "$USER_NAME:$USER_NAME" "$TARGET_MOUNT"
ok "workbench directories ready"

# ---------------------------------------------------------------- podman
CONF_DIR="$USER_HOME/.config/containers"
CONF="$CONF_DIR/storage.conf"
mkdir -p "$CONF_DIR"
if [ -f "$CONF" ] && ! grep -q "$TARGET_MOUNT/containers" "$CONF"; then
    cp "$CONF" "$CONF.bak.$(date +%Y%m%d-%H%M%S)"
    ok "existing storage.conf backed up"
fi
cat > "$CONF" <<EOF
# TERA-NOVA workbench - container layers live on the SD card.
[storage]
driver = "overlay"
graphroot = "$TARGET_MOUNT/containers"

[storage.options.overlay]
mount_program = ""
EOF
chown -R "$USER_NAME:$USER_NAME" "$CONF_DIR"
ok "podman graphroot -> $TARGET_MOUNT/containers"

# ---------------------------------------------------------------- distrobox
if command -v distrobox >/dev/null 2>&1; then
    ok "distrobox already installed"
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y distrobox >/dev/null && ok "distrobox installed"
else
    say "distrobox missing and dnf unavailable - install it manually"
fi

# ---------------------------------------------------------------- next
echo
echo "  workbench ready:"
df -h "$TARGET_MOUNT" | sed 's/^/    /'
echo
echo "  one command left, as $USER_NAME (not root):"
echo
echo "    distrobox create --name tera-kali \\"
echo "        --image docker.io/kalilinux/kali-rolling \\"
echo "        --home \"$TARGET_MOUNT/containers/tera-kali-home\""
echo
