#!/usr/bin/env bash
# Turn the SD card into TERA's workbench: one ext4 partition at /mnt/tera.
#
#   sudo ./scripts/format-sdcard.sh            # formats /dev/mmcblk0
#   sudo ./scripts/format-sdcard.sh /dev/sdX   # explicit device
#
# DESTRUCTIVE. It refuses to run unless every guard passes, and it makes you
# type the device path before it touches anything.
#
# Why ext4: podman/distrobox storage needs POSIX permissions, symlinks and
# xattrs (overlayfs uses trusted.*). exFAT has none of those, so container
# images cannot live on it.

set -euo pipefail

DEVICE="${1:-/dev/mmcblk0}"
MOUNTPOINT="/mnt/tera"
LABEL="TERA-WORKBENCH"

die() { printf '\n  ✗ %s\n\n' "$*" >&2; exit 1; }
ok()  { printf '  ✓ %s\n' "$*"; }

# ---------------------------------------------------------------- guards
[ "$(id -u)" -eq 0 ] || die "needs root: sudo $0 $DEVICE"
[ -b "$DEVICE" ] || die "$DEVICE is not a block device"
case "$DEVICE" in
    /dev/mmcblk[0-9]*) ;;
    *) die "$DEVICE is not an mmc card; refusing to format anything else" ;;
esac

# never touch a disk that carries the running system
while read -r mp; do
    case "$mp" in
        ""|"[SWAP]") continue ;;
        /) die "$DEVICE has / mounted; refusing" ;;
        /boot*|/home|/var|/usr) die "$DEVICE has $mp mounted; refusing" ;;
    esac
done < <(lsblk -nlo MOUNTPOINT "$DEVICE")

SIZE_BYTES=$(blockdev --getsize64 "$DEVICE" 2>/dev/null || echo 0)
[ "$SIZE_BYTES" -ge $((8 * 1024 * 1024 * 1024)) ] || die "$DEVICE is smaller than 8 GB"

# ---------------------------------------------------------------- confirm
echo
echo "  Device : $DEVICE"
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT,LABEL "$DEVICE" | sed 's/^/  /'
echo
echo "  This will ERASE everything above and create:"
echo "    one ext4 partition, label $LABEL, mounted at $MOUNTPOINT"
echo
echo "  ┌──────────────────────────────────────────────────────────────┐"
echo "  │  TO CONFIRM, TYPE:   YES                                     │"
echo "  │  (or the device path: $DEVICE)"
echo "  └──────────────────────────────────────────────────────────────┘"
read -r -p "  > " answer
case "$answer" in
    YES|yes|${DEVICE}|$(basename "$DEVICE")) ;;
    *) die "aborted (you typed '$answer'; expected YES)" ;;
esac

# ---------------------------------------------------------------- unmount
echo
echo "  unmounting…"
while read -r part; do
    [ "$part" = "$(basename "$DEVICE")" ] && continue
    umount -l "/dev/$part" 2>/dev/null && ok "unmounted /dev/$part" || true
done < <(lsblk -nlo NAME "$DEVICE")
udevadm settle 2>/dev/null || true

# ---------------------------------------------------------------- wipe
echo "  wiping signatures (hybrid ISO + exFAT)…"
wipefs -a "$DEVICE" >/dev/null
ok "wipefs done"

# ---------------------------------------------------------------- partition
echo "  partitioning…"
parted -s "$DEVICE" mklabel gpt
parted -s "$DEVICE" mkpart primary ext4 1MiB 100%
partprobe "$DEVICE" 2>/dev/null || blockdev --rereadpt "$DEVICE" 2>/dev/null || true
udevadm settle 2>/dev/null || true
sleep 1

PART="${DEVICE}p1"
[ -b "$PART" ] || die "expected partition $PART did not appear"

# ---------------------------------------------------------------- format
echo "  formatting $PART…"
mkfs.ext4 -F -L "$LABEL" "$PART" >/dev/null
ok "ext4 created"

# ---------------------------------------------------------------- mount
mkdir -p "$MOUNTPOINT"
mount "$PART" "$MOUNTPOINT"
ok "mounted at $MOUNTPOINT"

if [ -n "${SUDO_USER:-}" ]; then
    chown "$SUDO_USER:$SUDO_USER" "$MOUNTPOINT"
fi

# ---------------------------------------------------------------- fstab
UUID=$(blkid -s UUID -o value "$PART")
if grep -q "UUID=$UUID" /etc/fstab 2>/dev/null; then
    ok "fstab already references $UUID"
else
    cp /etc/fstab "/etc/fstab.bak.$(date +%Y%m%d-%H%M%S)"
    # nofail: a missing card must never block boot
    printf 'UUID=%s %s ext4 defaults,nofail,x-systemd.device-timeout=10 0 2\n' \
        "$UUID" "$MOUNTPOINT" >> /etc/fstab
    ok "fstab entry added (backup kept)"
fi

# ---------------------------------------------------------------- layout
mkdir -p "$MOUNTPOINT"/{containers,wordlists,loot,tmp}
if [ -n "${SUDO_USER:-}" ]; then
    chown -R "$SUDO_USER:$SUDO_USER" "$MOUNTPOINT"
fi
ok "created containers/ wordlists/ loot/ tmp/"

echo
echo "  done. card is ready as TERA's workbench:"
df -h "$MOUNTPOINT" | sed 's/^/  /'
echo
echo "  next:"
echo "    sudo dnf install -y distrobox"
echo "    (then point podman at $MOUNTPOINT/containers)"
