#!/usr/bin/env bash
#
# xgs_make_usb.sh - builds the boot stick that copies a Sophos XGS firewall's disks (Linux)
#
#   sudo ./xgs_make_usb.sh --list        USB disks that could be used
#   sudo ./xgs_make_usb.sh /dev/sdX      erase that disk and turn it into the boot stick
#
# The stick starts on legacy BIOS and on UEFI. It holds two partitions:
#   XGSBOOT  (FAT32)  GRUB, a Linux kernel and one small memory-only system (usb/imager.sh)
#   XGSDATA  (ext4)   the disk copies, and a copy of this toolkit for the workstation
#
# Nothing is compiled and nothing is taken from unofficial places: the kernel, GRUB, BusyBox, dc3dd
# and zstd are the packages of the distribution this runs on. apt downloads them and checks their
# signatures; they are unpacked into a temporary folder and are not installed. With Debian's or
# Ubuntu's signed boot files the stick also starts with Secure Boot switched on, if the machine
# accepts the standard Microsoft third-party certificate.
#
# Requires Debian, Ubuntu or a relative on x86-64.
#
set -euo pipefail
umask 022
export LC_ALL=C                  # the script reads what apt prints, and apt translates it

STICK_VERSION="1.0.1"
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
HERE="$(dirname "$SCRIPT_PATH")"
DEVICE=""
IMAGE=""
SIZE=""
SPEED=38400
WAIT=15
YES=0
ANY_DISK=0
AUTO_INSTALL=0
KEEP=""
BOOT_MIB=256
START=2048                       # first sector of the boot partition
LIST=0

usage() {
  cat <<'EOF'
Usage: xgs_make_usb.sh [options] /dev/sdX
       xgs_make_usb.sh [options] --image FILE --size SIZE

  /dev/sdX             USB disk to turn into the boot stick. EVERYTHING ON IT IS ERASED.
                       Use one with more free space than the firewall has storage.
      --list           Show the USB disks that are plugged in, and exit
      --image FILE     Write a disk image file instead (to try it in a virtual machine)
      --size SIZE      Size of that image file, for example 8G
      --serial-speed N Speed of the firewall's serial console (default 38400)
      --wait N         Seconds the stick waits before it starts copying, and again before it
                       switches the firewall off (default 15)
      --packages DIR   Keep the downloaded packages in DIR and use them again next time
      --any-disk       Allow a disk that is not connected by USB
      --yes            Do not ask for confirmation
      --auto-install   Install missing tools without asking (apt packages)
  -h, --help           Show this help
EOF
}
die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "- $*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }
no_download() { die "$1. Nothing was written to a disk. Check the internet connection, run 'sudo apt-get update' and try again"; }
# http.kali.org hands every file over to some mirror, and one mirror that does not answer is enough to
# fail. On Kali, what is still missing is taken from Kali's own server instead. The checksums it must
# have are in the signed package lists that apt already has.
from_kali() {       # from_kali FOLDER PACKAGE...
  local dir="$1" uri name size sum said=0
  shift
  grep -qs '^ID=kali$' /etc/os-release || return 0
  while read -r uri name size sum; do
    case "$uri $sum" in "'"*/pool/*" SHA"[25]*) ;; *) continue ;; esac
    [ "$(stat -c %s "$dir/$name" 2>/dev/null)" != "$size" ] || continue
    [ "$said" = 1 ] || info "a mirror did not answer: taking the rest from Kali's own server, https://kali.download"
    said=1; uri="${uri//\'/}"; rm -f "$dir/$name"
    /usr/lib/apt/apt-helper -q=2 download-file "https://kali.download/kali/pool/${uri#*/pool/}" "$dir/$name" "$sum" 2>&1 \
      | grep -v 'unsandboxed as root' >&2 || true
  done < <(apt-get download --print-uris "$@" 2>/dev/null)
}

while [ $# -gt 0 ]; do
  case "$1" in
    --list)          LIST=1; shift ;;
    --image)         IMAGE="${2:?}"; shift 2 ;;
    --size)          SIZE="${2:?}"; shift 2 ;;
    --serial-speed)  SPEED="${2:?}"; shift 2 ;;
    --wait)          WAIT="${2:?}"; shift 2 ;;
    --packages)      KEEP="${2:?}"; shift 2 ;;
    --any-disk)      ANY_DISK=1; shift ;;
    --yes)           YES=1; shift ;;
    --auto-install)  AUTO_INSTALL=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    -*)              echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)               [ -z "$DEVICE" ] || { echo "only one device can be given" >&2; exit 2; }; DEVICE="$1"; shift ;;
  esac
done
case "$SPEED" in ''|*[!0-9]*) echo "bad --serial-speed" >&2; exit 2 ;; esac
case "$WAIT" in ''|*[!0-9]*) echo "bad --wait (whole seconds)" >&2; exit 2 ;; esac

list_usb() { lsblk -dno PATH,TRAN,SIZE,VENDOR,MODEL,SERIAL 2>/dev/null | awk '$2 == "usb"'; }
if [ "$LIST" -eq 1 ]; then
  out="$(list_usb)"
  if [ -n "$out" ]; then printf 'USB disks:\n%s\n' "$out"; else echo "No USB disk is plugged in."; fi
  exit 0
fi

# ------------------------------------------------------------------ checks before anything is written
if [ -n "$IMAGE" ]; then
  [ -z "$DEVICE" ] || die "give either a device or --image, not both"
  [ -n "$SIZE" ] || die "--image needs --size, for example --size 8G"
  [ ! -e "$IMAGE" ] || die "already exists: $IMAGE"
  TARGET="$IMAGE"
elif [ -n "$DEVICE" ]; then
  [ -b "$DEVICE" ] || die "not a disk: $DEVICE (try --list)"
  DEVICE="$(readlink -f "$DEVICE")"
  case "$(lsblk -dno TYPE "$DEVICE"):$ANY_DISK" in
    disk:*|loop:1) ;;
    *) die "$DEVICE is not a whole disk. Give the disk itself, for example /dev/sdb and not /dev/sdb1" ;;
  esac
  [ "$(id -u)" -eq 0 ] || die "writing to a disk needs root: run with sudo"
  if [ "$ANY_DISK" -eq 0 ] && [ "$(lsblk -dno TRAN "$DEVICE")" != usb ]; then
    die "$DEVICE is not connected by USB. Check the name with --list (or use --any-disk if you are sure)"
  fi
  while IFS= read -r m; do
    case "$m" in
      ''|/media/*|/run/media/*|/mnt/*) ;;
      *) die "$DEVICE is in use by this computer (mounted at $m)" ;;
    esac
  done < <(lsblk -nro MOUNTPOINT "$DEVICE")
  [ "$(lsblk -bdno SIZE "$DEVICE")" -ge 4000000000 ] || die "$DEVICE is smaller than 4 GB"
  TARGET="$DEVICE"
else
  usage >&2; exit 2
fi
[ "$(uname -m)" = x86_64 ] || die "the stick has to be built on an x86-64 computer (this one is $(uname -m)). The analysis can run on any Linux computer."
{ have apt-get && have dpkg-deb; } || die "this needs a Debian or Ubuntu type system (apt)"

NEED=()
check_tool() { have "$1" || NEED+=("$2"); }
check_tool grub-mkimage grub-common; check_tool mcopy mtools;     check_tool mkfs.vfat dosfstools
check_tool sfdisk fdisk;             check_tool mke2fs e2fsprogs; check_tool depmod kmod
check_tool cpio cpio;                check_tool zstd zstd;        check_tool xz xz-utils
if [ "${#NEED[@]}" -gt 0 ]; then
  echo "Missing tools; packages to install: ${NEED[*]}" >&2
  a=n
  if [ "$AUTO_INSTALL" -eq 1 ]; then a=y; elif [ -t 0 ]; then read -r -p "Install them now? [y/N] " a; fi
  case "$a" in y|Y|yes) ;; *) die "install them first: sudo apt-get install ${NEED[*]}" ;; esac
  ROOT=(); [ "$(id -u)" -eq 0 ] || ROOT=(sudo)
  if ! "${ROOT[@]}" apt-get install -y "${NEED[@]}"; then
    DEBS="$(mktemp -d "${TMPDIR:-/tmp}/xgs_tools.XXXXXX")"
    trap 'rm -rf "$DEBS"' EXIT
    mapfile -t ALL < <(apt-get -qq --print-uris install "${NEED[@]}" 2>/dev/null | sed -n "s/^'[^']*' \([^_ ]*\)_.*/\1/p")
    [ "${#ALL[@]}" -eq 0 ] || from_kali "$DEBS" "${ALL[@]}"
    mkdir "$DEBS/partial"            # apt takes what is in this folder and has the right checksum
    "${ROOT[@]}" apt-get -o Dir::Cache::Archives="$DEBS" install -y "${NEED[@]}" || no_download "apt could not install: ${NEED[*]}"
    "${ROOT[@]}" rm -rf "$DEBS"
  fi
fi

if [ -n "$DEVICE" ] && [ "$YES" -eq 0 ]; then
  echo >&2
  lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL "$DEVICE" >&2
  echo >&2
  echo "EVERYTHING on $DEVICE will be erased." >&2
  [ -t 0 ] || die "not a terminal: add --yes to confirm"
  read -r -p "Type ${DEVICE##*/} to continue: " a
  [ "$a" = "${DEVICE##*/}" ] || die "not confirmed, nothing was changed"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/xgs_usb.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PKGS="${KEEP:-$WORK/packages}"
mkdir -p "$PKGS" "$WORK"/{x,root,boot,data}
PKGS="$(cd "$PKGS" && pwd)"
X="$WORK/x"; R="$WORK/root"

# ------------------------------------------------------------------ packages
KVER=""
for meta in linux-image-generic linux-image-amd64; do
  KVER="$(apt-cache depends "$meta" 2>/dev/null | sed -n 's/^ *Depends: linux-image-\([0-9][^ ]*\)$/\1/p' | head -n 1)"
  [ -z "$KVER" ] || break
done
[ -n "$KVER" ] || die "apt does not know a kernel package (linux-image-generic or linux-image-amd64). Run: sudo apt-get update"
# The kernel is one package or several: newer Kali and Debian versions keep the kernel file, the drivers
# and the lists of drivers in packages of their own, with the same version in the name.
mapfile -t PARTS < <(apt-cache depends "linux-image-$KVER" 2>/dev/null | sed -n 's/^ *Depends: \(linux-.*\)$/\1/p' | grep -F -- "-$KVER" | sort -u)
# every library package that dc3dd and zstd lead to; which ones differs from version to version
mapfile -t LIBS < <(apt-cache depends -i --recurse dc3dd zstd libc6 libgcc-s1 2>/dev/null | sed -n 's/^\(z*lib[^ :]*\)$/\1/p' | sort -u)
LIST_PKGS=("linux-image-$KVER" "${PARTS[@]}" busybox-static dc3dd zstd "${LIBS[@]}" grub-pc-bin grub-efi-amd64-bin)
OPTIONAL=("linux-modules-extra-$KVER" shim-signed shim-helpers-amd64-signed grub-efi-amd64-signed)
AVAILABLE="$(apt-cache show --no-all-versions "${LIST_PKGS[@]}" "${OPTIONAL[@]}" 2>/dev/null | sed -n 's/^Package: //p')" || true
known() { grep -qxF "$1" <<<"$AVAILABLE"; }
for p in "${LIST_PKGS[@]}"; do known "$p" || die "package not available: $p. On Ubuntu, the universe repository must be enabled"; done
for p in "${OPTIONAL[@]}"; do if known "$p"; then LIST_PKGS+=("$p"); fi; done
info "kernel $KVER"
TODO=()
for p in "${LIST_PKGS[@]}"; do
  found=("$PKGS/${p}"_*.deb)
  [ -f "${found[0]}" ] || TODO+=("$p")
done
if [ "${#TODO[@]}" -gt 0 ]; then
  info "downloading ${#TODO[@]} packages"
  (cd "$PKGS" && apt-get -q=2 download "${TODO[@]}") 2>&1 | grep -v 'unsandboxed as root' >&2 || true
  from_kali "$PKGS" "${TODO[@]}"
fi
# drivers that have nothing to do with disks, USB or keyboards are left out: it saves a lot of time
unpack() {
  dpkg-deb --fsys-tarfile "$1" | tar -x -C "$X" --keep-directory-symlink \
    --exclude='*/kernel/sound' --exclude='*/kernel/net' --exclude='*/kernel/zfs' \
    --exclude='*/kernel/drivers/gpu' --exclude='*/kernel/drivers/net' --exclude='*/kernel/drivers/media' \
    --exclude='*/kernel/drivers/infiniband' --exclude='*/kernel/drivers/iio' --exclude='*/kernel/drivers/staging'
}
JOBS=()
for p in "${LIST_PKGS[@]}"; do
  found=("$PKGS/${p}"_*.deb)
  [ -f "${found[0]}" ] || no_download "download failed: $p"
  unpack "${found[0]}" & JOBS+=("$!")
done
for j in "${JOBS[@]}"; do wait "$j" || die "a package cannot be unpacked. Delete the --packages folder, if you use one, and try again"; done

# ------------------------------------------------------------------ memory-only system
info "building the memory-only system"
mkdir -p "$R"/{bin,sbin,dev,proc,sys,run,data,tmp,etc,usr/bin,usr/sbin}
BB="$(find "$X" -type f -path '*bin/busybox' | head -n 1)"
[ -n "$BB" ] || die "BusyBox not found in its package"
install -m 755 "$BB" "$R/bin/busybox"
while IFS= read -r a; do [ "$a" = busybox ] || ln -sf busybox "$R/bin/$a"; done < <("$BB" --list)
ln -s ../bin/busybox "$R/sbin/modprobe"          # the kernel itself asks for drivers under this name
# a library from the downloaded packages. Absolute links are skipped: from here they lead to this
# computer's own files, which can be another version.
find_x() {
  local f
  while IFS= read -r f; do
    case "$(readlink "$f")" in /*) continue ;; esac
    if [ "$(head -c 4 "$f" 2>/dev/null | tail -c 3)" = ELF ]; then printf '%s\n' "$f"; return 0; fi
  done < <(find "$X" \( -type f -o -type l \) -name "$1")
}
for t in dc3dd zstd; do
  f="$(find "$X" -type f -path '*bin/*' -name "$t" | head -n 1)"
  [ -n "$f" ] || die "$t not found in its package"
  rm -f "$R/bin/$t"; install -m 755 "$f" "$R/bin/$t"
  # the libraries it needs, taken from the downloaded packages. libgcc_s is not listed by ldd: the C
  # library loads it when a thread ends.
  while IFS= read -r so; do
    l="$(find_x "${so##*/}")"
    [ -n "$l" ] || die "library ${so##*/} (needed by $t) is not in the downloaded packages"
    d="$R/lib/x86_64-linux-gnu"; case "$so" in */ld-linux*) d="$R/lib64" ;; esac
    mkdir -p "$d"; cp -Lf "$l" "$d/${so##*/}"; chmod 755 "$d/${so##*/}"
  done < <(ldd "$f" | awk '$1 !~ /^linux-vdso/ { print $1 }'; echo libgcc_s.so.1)
  # it has to run with nothing but these files
  L="$("$R/lib64/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$R/lib/x86_64-linux-gnu" --list "$R/bin/$t" 2>&1)" || die "$t does not run on the stick: $L"
  L="$(grep -F '=>' <<<"$L" | grep -vF "=> $R/")" || true
  [ -z "$L" ] || die "$t does not run on the stick, it lacks: $L"
done
install -m 755 "$HERE/usb/imager.sh" "$R/init"
install -m 755 "$HERE/xgs_collect.sh" "$R/xgs_collect.sh"

# storage, USB and keyboard drivers, with everything they depend on
[ -d "$X/lib/modules/$KVER" ] || { mkdir -p "$X/lib"; ln -s ../usr/lib/modules "$X/lib/modules"; }
[ -d "$X/lib/modules/$KVER/kernel" ] || die "no drivers found for kernel $KVER"
depmod -b "$X" "$KVER"
DRIVERS=(ahci ata_piix ata_generic nvme vmd mmc_block sdhci-pci sdhci-acpi rtsx_pci_sdmmc ufshcd-pci
         xhci-pci ehci-pci uhci-hcd ohci-pci usb-storage uas usbhid hid-generic
         sd_mod virtio_pci virtio_blk virtio_scsi megaraid_sas mpt3sas aacraid smartpqi hpsa
         ext4 crc32c_generic crc32c-intel crc32c-cryptoapi efivarfs pcspkr)
MD="$R/lib/modules/$KVER"; mkdir -p "$MD"
for m in "${DRIVERS[@]}"; do
  if ! deps="$(modprobe -d "$X" -S "$KVER" --show-depends "$m" 2>/dev/null)"; then
    case "$m" in ahci|nvme|mmc_block|sdhci-pci|ufshcd-pci|xhci-pci|usb-storage) die "driver $m is missing from the kernel packages" ;; esac
    continue
  fi
  while read -r what f _; do
    [ "$what" = insmod ] || continue
    rel="${f#*"/lib/modules/$KVER/"}"; dst="$MD/${rel%.zst}"; dst="${dst%.xz}"; dst="${dst%.gz}"
    [ ! -e "$dst" ] || continue
    mkdir -p "$(dirname "$dst")"
    case "$f" in *.zst) zstd -qdc "$f" >"$dst" ;; *.xz) xz -dc "$f" >"$dst" ;; *.gz) gzip -dc "$f" >"$dst" ;; *) cp "$f" "$dst" ;; esac
  done <<<"$deps"
done
cp "$X/lib/modules/$KVER"/modules.{builtin,order} "$MD/"
[ ! -f "$X/lib/modules/$KVER/modules.builtin.modinfo" ] || cp "$X/lib/modules/$KVER/modules.builtin.modinfo" "$MD/"
depmod -b "$R" "$KVER"
# every driver must have everything it depends on, either next to it or built into the kernel
MISSING="$(find "$MD" -name '*.ko' -exec modinfo -F depends {} + | tr ',' '\n' | sort -u | while IFS= read -r m; do
  [ -n "$m" ] || continue
  pat="/${m//_/[-_]}\.ko"
  grep -qE "$pat" "$MD/modules.builtin" "$MD/modules.dep" || echo "$m"
done)"
[ -z "$MISSING" ] || die "drivers missing from the memory-only system: $MISSING"

B="$WORK/boot"
mkdir -p "$B"/{xgs,boot/grub,EFI/BOOT}
(cd "$R" && find . -print0 | LC_ALL=C sort -z | cpio -0 --quiet -o -H newc -R 0:0) | gzip -9n >"$B/xgs/initrd.img"
KERNEL="$(find "$X" -type f \( -path "*/boot/vmlinuz-$KVER" -o -path "*/modules/$KVER/vmlinuz" \) | head -n 1)"
[ -n "$KERNEL" ] || die "the kernel itself is not in the downloaded packages"
cp "$KERNEL" "$B/xgs/vmlinuz"

# ------------------------------------------------------------------ boot loader
UUID="$(cat /proc/sys/kernel/random/uuid)"
cat >"$B/boot/grub/grub.cfg" <<EOF
set timeout=$((WAIT < 5 ? WAIT : 5))
set default=0
if serial --unit=0 --speed=$SPEED; then terminal_output console serial; fi
search --no-floppy --set=root --file /xgs/$UUID
menuentry "Copy this firewall's disks to the stick" {
  linux /xgs/vmlinuz console=tty0 console=ttyS0,$SPEED raid=noautodetect quiet loglevel=1 panic=0 xgs.data=$UUID xgs.wait=$WAIT
  initrd /xgs/initrd.img
}
menuentry "Shell only (copies nothing, internal disks stay read-only)" {
  linux /xgs/vmlinuz console=tty0 console=ttyS0,$SPEED raid=noautodetect quiet loglevel=1 panic=0 xgs.data=$UUID xgs.mode=shell
  initrd /xgs/initrd.img
}
menuentry "Power off" { halt }
EOF
: >"$B/xgs/$UUID"
for d in ubuntu debian; do mkdir -p "$B/EFI/$d"; cp "$B/boot/grub/grub.cfg" "$B/EFI/$d/grub.cfg"; done
pick() { local f; for f in "$@"; do [ -f "$f" ] && { printf '%s' "$f"; return 0; }; done; return 1; }
SIGNED=no
if SHIM="$(pick "$X"/usr/lib/shim/shimx64.efi.signed "$X"/usr/lib/shim/shimx64.efi.signed.latest)" \
  && GRUBEFI="$(pick "$X"/usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed "$X"/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed)"; then
  cp "$SHIM" "$B/EFI/BOOT/BOOTX64.EFI"; cp "$GRUBEFI" "$B/EFI/BOOT/grubx64.efi"
  if MM="$(pick "$X"/usr/lib/shim/mmx64.efi.signed "$X"/usr/lib/shim/mmx64.efi)"; then cp "$MM" "$B/EFI/BOOT/mmx64.efi"; fi
  SIGNED=yes
else
  grub-mkimage -d "$X/usr/lib/grub/x86_64-efi" -O x86_64-efi -o "$B/EFI/BOOT/BOOTX64.EFI" -p /boot/grub \
    part_msdos fat normal linux search search_fs_file serial terminal echo test configfile halt reboot all_video
fi
grub-mkimage -d "$X/usr/lib/grub/i386-pc" -O i386-pc -o "$WORK/core.img" -p '(,msdos1)/boot/grub' \
  biosdisk part_msdos fat normal linux search search_fs_file serial terminal echo test configfile halt reboot
[ "$(stat -c %s "$WORK/core.img")" -lt $(((START - 1) * 512)) ] || die "boot loader too large"
cat >"$B/README.txt" <<EOF
Sophos XGS disk copy stick, version $STICK_VERSION, built $(date -u +%Y-%m-%dT%H:%M:%SZ)
Boots a small Linux in memory, copies the internal disks to the partition XGSDATA and powers off.
Afterwards plug the stick into a Linux workstation and run, from the folder toolkit on XGSDATA:
  sudo bash xgs_forensic.sh --usb
EOF

# ------------------------------------------------------------------ data partition content
mkdir -p "$WORK/data/evidence" "$WORK/data/toolkit"
for f in README.md xgs_forensic.sh xgs_collect.sh xgs_unpack.py xgs_session.py xgs_disk.py xgs_analyzer.py xgs_make_usb.sh xfa rules iocs usb; do
  [ ! -e "$HERE/$f" ] || cp -r "$HERE/$f" "$WORK/data/toolkit/"
done
find "$WORK/data/toolkit" -name __pycache__ -type d -prune -exec rm -rf {} +
{
  echo "stick_version: $STICK_VERSION"
  echo "built_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $KVER"
  echo "data_uuid: $UUID"
  echo "signed_boot_files: $SIGNED"
  echo "sha256 of the boot files:"
  (cd "$B" && find . -type f ! -name "$UUID" -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
  echo "sha256 of the packages:"
  (cd "$PKGS" && for p in "${LIST_PKGS[@]}"; do sha256sum "$p"_*.deb; done)
} >"$WORK/data/stick_info.txt"

# ------------------------------------------------------------------ write
BOOT_SECTORS=$((BOOT_MIB * 2048))
DATA_START=$((START + BOOT_SECTORS))
mkfs.vfat -F 32 -n XGSBOOT -h "$START" -C "$WORK/boot.fat" $((BOOT_MIB * 1024)) >/dev/null
MTOOLS_SKIP_CHECK=1 mcopy -s -i "$WORK/boot.fat" "$B"/* ::/

if [ -n "$DEVICE" ]; then
  while read -r p m; do
    if [ -n "$m" ]; then umount -A "$p" || die "cannot unmount $p. Close what is using it; nothing was written"; fi
  done < <(lsblk -nrpo NAME,MOUNTPOINT "$DEVICE")
  # with this lock, a desktop does not open the new partitions before they are complete and checked
  exec 9<>"$DEVICE"
  flock -w 30 9 || die "another program is using $DEVICE. Nothing was written"
  info "writing $DEVICE"
  wipefs -aq "$DEVICE"
  TOTAL=$(($(blockdev --getsize64 "$DEVICE") / 512))
else
  info "writing $IMAGE"
  truncate -s "$SIZE" "$IMAGE" || die "bad --size"
  TOTAL=$(($(stat -c %s "$IMAGE") / 512))
fi
[ "$TOTAL" -gt $((DATA_START + 1048576)) ] || die "too small: at least 1 GiB is needed"
[ "$TOTAL" -le 4294967295 ] || TOTAL=4294967295     # limit of this partition table type: 2 TiB
sfdisk -q --no-reread --no-tell-kernel "$TARGET" <<EOF
label: dos
unit: sectors
start=$START, size=$BOOT_SECTORS, type=c, bootable
start=$DATA_START, size=$((TOTAL - DATA_START)), type=83
EOF
put() { dd if="$1" of="$TARGET" bs=512 seek="$2" conv=notrunc,fsync status=none; }
# GRUB for legacy BIOS: boot.img goes into the first 440 bytes (the partition table follows it),
# core.img right behind that sector, where boot.img looks for it by default
head -c 440 "$X/usr/lib/grub/i386-pc/boot.img" >"$WORK/mbr.img"
printf '\220\220' | dd of="$WORK/mbr.img" bs=1 seek=102 conv=notrunc status=none   # trust the BIOS only for hard disks
dd if="$WORK/mbr.img" of="$TARGET" bs=440 count=1 conv=notrunc,fsync status=none
put "$WORK/core.img" 1
put "$WORK/boot.fat" "$START"
FSOPT=(-q -F -t ext4 -L XGSDATA -U "$UUID" -m 0 -d "$WORK/data")
[ -z "${SUDO_UID:-}" ] || chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$WORK/data"
EXT="offset=$((DATA_START * 512)),nodiscard"
[ -z "${SUDO_UID:-}" ] || EXT="$EXT,root_owner=$SUDO_UID:${SUDO_GID:-$SUDO_UID}"
KIB=$(((TOTAL - DATA_START) / 2))
# newer mke2fs versions switch on features that older workstations cannot mount
mke2fs "${FSOPT[@]}" -O '^orphan_file,^metadata_csum_seed' -E "$EXT" "$TARGET" "${KIB}k" 2>/dev/null \
  || mke2fs "${FSOPT[@]}" -E "$EXT" "$TARGET" "${KIB}k"

# ------------------------------------------------------------------ read back
sync
[ -z "$DEVICE" ] || blockdev --flushbufs "$DEVICE"
dd if="$TARGET" bs=512 skip="$START" count="$BOOT_SECTORS" status=none | cmp -s - "$WORK/boot.fat" \
  || die "the boot partition does not read back correctly: the stick may be faulty"
if [ -n "$DEVICE" ]; then
  exec 9>&-
  blockdev --rereadpt "$DEVICE" 2>/dev/null || true
fi
echo "Done: $TARGET is ready ($((KIB / 1024)) MiB for disk copies; Secure Boot files: $SIGNED)." >&2
[ "$SIGNED" = yes ] || echo "This distribution has no signed boot files, so the stick starts only where Secure Boot is switched off." >&2
if [ -n "$DEVICE" ]; then
  echo "Next: eject the stick, shut the firewall down, plug the stick into it and switch it on." >&2
fi
