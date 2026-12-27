#!/usr/bin/env bash
# Scan a mounted Windows or Linux disk with THOR Lite, while that system is off.
# Malware on that disk is not running, so it cannot hide its files.
#
# 1. Find the partition:      lsblk -f
# 2. BitLocker disks only:    sudo cryptsetup open --type bitlk --readonly /dev/sdX3 win
#                             (asks for the recovery key; then use /dev/mapper/win)
# 3. Mount it read-only:      sudo mkdir -p /mnt/disk
#      Windows:               sudo mount -t ntfs-3g -o ro,nosuid,nodev,noexec /dev/sdX3 /mnt/disk
#      Linux:                 sudo mount -o ro,noload,nosuid,nodev,noexec /dev/sdX2 /mnt/disk    (ext4)
#      Encrypted Linux:       sudo cryptsetup open --readonly /dev/sdX3 disk, then mount /dev/mapper/...
# 4. Scan:                    ./scan-disk.sh /mnt/disk
# 5. Check it without THOR:   sudo python3 -I linux-triage.py --disk /mnt/disk
#
# Extra options go to THOR, for example: ./scan-disk.sh /mnt/disk --deep
# Exit codes: 0 finished, no alerts or warnings; 1 finished with some;
#             2 did not finish; 3 could not start.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
thor=${THOR_LINUX_DIR:-$here/thor-linux}/thor-lite-linux-64

die() { echo "ERROR: $*" >&2; exit 3; }
[ $# -ge 1 ] || { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 3; }
target=$(realpath -e -- "$1" 2>/dev/null) || die "folder not found: $1"
shift
[ -d "$target" ] || die "not a folder: $target"
[ -x "$thor" ] || die "THOR not found at $thor"

options=$(findmnt -n -o OPTIONS -T "$target") || die "cannot tell how $target is mounted"
if [[ ",$options," != *,ro,* ]]; then
    [ "${ALLOW_WRITABLE:-0}" = 1 ] || die "$target is writable. Mount it with -o ro to protect the evidence, or set ALLOW_WRITABLE=1."
    echo "WARNING: $target is writable" >&2
fi
if [ -d "$target/Windows/System32" ]; then os=Windows
elif [ -e "$target/etc/os-release" ] || [ -L "$target/etc/os-release" ]; then os=Linux
else
    os=${TARGET_OS:-}
    [ -z "$os" ] || [ "$os" = Windows ] || [ "$os" = Linux ] || die "TARGET_OS must be Windows or Linux"
    [ -n "$os" ] || die "no Windows or Linux system in $target. For a data disk, set TARGET_OS=Windows or TARGET_OS=Linux."
fi
[ "$os" = Linux ] && [ "$(id -u)" -ne 0 ] && echo "WARNING: not root, so private files on the Linux disk will be skipped. Use sudo." >&2

umask 077
out=$here/results/offline-$(date +%Y%m%d-%H%M%S)
mkdir -p "$out" || die "cannot create $out"
echo "Scanning $target ($os), results in $out"
# File scan only: the other modules would inspect this Linux machine instead.
"$thor" -a Filescan -p "$target" --target-os "$os" -e "$out" --no-tui --no-color "$@" 2>&1 | tee "$out/console.txt"
code=${PIPESTATUS[0]}

echo
if [ "$code" -ne 0 ] || ! grep -q 'Thor Scan finished' "$out/console.txt"; then
    exit 2
fi
summary=$(grep -o 'Assessments ALERTS: .*' "$out/console.txt" | tail -1)
echo "Finished. ${summary:-No summary line found}"
echo "Report: $(ls "$out"/*.html 2>/dev/null | head -1)"
[[ "$summary" =~ ALERTS:\ 0\ WARNINGS:\ 0\  ]] && exit 0
exit 1
