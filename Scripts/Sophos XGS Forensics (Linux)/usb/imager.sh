#!/bin/sh
# shellcheck shell=dash disable=SC3045,SC2013,SC2017,SC2094
#
# imager.sh - the program on the boot stick. It copies the firewall's internal disks to the stick,
# checks the copies and powers the firewall off. The analysis happens later, on a workstation.
#
# It runs as the first process of a small Linux system that lives entirely in memory (kernel,
# drivers, BusyBox, dc3dd, zstd; built by xgs_make_usb.sh). The firewall's own system never starts.
#
# What it does to the firewall's disks: each one is switched to read-only in the kernel, then read
# once from start to end. No partition on them is mounted, no RAID or LVM is started, and no swap
# is used. Everything is written to the stick's data partition, which is found by its UUID.
#
# It also saves what the disks do not hold: model and serial number, UEFI variables, ACPI and
# SMBIOS tables, the TPM's measurements, and the UEFI/BIOS firmware, read through the memory window
# the processor starts from. No command is sent to the flash chip.
#
# Messages go to the screen and to the serial port. The full log is saved with the evidence.

IMAGER_VERSION=1.0.1
PATH=/bin:/sbin:/usr/bin:/usr/sbin; export PATH
LC_ALL=C; export LC_ALL
LOG=/run/imager.log
STICK=            # name of the stick's disk, for example sdb
OUT=              # evidence folder on the stick
STATUS=incomplete
CONS=console      # terminals that get the messages

# ------------------------------------------------------------------ messages
say() {
  for s_c in $CONS; do printf '%s\n' "$*" >"/dev/$s_c" 2>/dev/null; done
  printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >>"$LOG"
}
# one status line, redrawn in place
status() { for s_c in $CONS; do printf '\r%-76s' "$*" >"/dev/$s_c" 2>/dev/null; done; }
status_end() { for s_c in $CONS; do printf '\n' >"/dev/$s_c" 2>/dev/null; done; }
arg() {   # value of NAME=VALUE on the kernel command line
  for a_i in $(cat /proc/cmdline); do case $a_i in "$1="*) printf '%s' "${a_i#*=}"; return 0 ;; esac; done
  return 1
}
rd() { [ -r "$1" ] && head -n 1 "$1" 2>/dev/null | tr -d '\r\n'; }
mib() { printf '%s' "$(($1 / 1048576))"; }
hms() { printf '%02d:%02d:%02d' "$(($1 / 3600))" "$(($1 % 3600 / 60))" "$(($1 % 60))"; }
now() { cut -d. -f1 /proc/uptime; }

# ------------------------------------------------------------------ hardware
load_drivers() {
  # drivers that match the hardware found, then a few that have to be asked for by name
  find /sys/devices -name modalias -type f 2>/dev/null | while IFS= read -r l_f; do cat "$l_f" 2>/dev/null; echo; done |
    sort -u | xargs -r -n 40 modprobe -a -b -q 2>/dev/null
  modprobe -a -q ahci nvme mmc_block sdhci-pci sdhci-acpi ufshcd-pci xhci-pci usb-storage uas usbhid hid-generic pcspkr 2>/dev/null
}
is_usb() { case $(readlink -f "/sys/block/$1") in */usb[0-9]*) return 0 ;; esac; return 1; }
disks() {   # every disk except the stick, internal ones only unless "all" is given
  for d_b in /sys/block/*; do
    d_n=${d_b##*/}
    case $d_n in loop* | ram* | zram* | sr* | fd* | nbd* | dm-* | md* | *rpmb) continue ;; esac
    [ "$d_n" != "$STICK" ] && [ -b "/dev/$d_n" ] || continue      # some paths to a disk have no device of their own
    [ "$(rd "$d_b/size")" -gt 0 ] 2>/dev/null || continue
    if [ "${1:-}" != all ] && is_usb "$d_n"; then continue; fi
    printf '%s\n' "$d_n"
  done
}
one_space() { tr -cd '\40-\176' | sed 's/  */ /g; s/^ //; s/ $//'; }
disk_model() {
  m_v=$(rd "/sys/block/$1/device/model"); [ -n "$m_v" ] || m_v=$(rd "/sys/block/$1/device/name")
  printf '%s' "${m_v:-model unknown}" | one_space
}
disk_serial() {
  m_v=$(rd "/sys/block/$1/device/serial"); [ -n "$m_v" ] || m_v=$(rd "/sys/block/$1/serial")
  # SATA and UFS disks: the serial number follows a header of 4 bytes
  [ -n "$m_v" ] || m_v=$(tail -c +5 "/sys/block/$1/device/vpd_pg80" 2>/dev/null)
  printf '%s' "${m_v:-unknown}" | one_space
}
# Switch disks to read-only in the kernel. Until the stick is known, USB disks are left alone.
protect() {
  if [ -n "$STICK" ]; then p_list=$(disks all); else p_list=$(disks); fi
  for p_d in $p_list; do
    for p_p in "/sys/block/$p_d" "/sys/block/$p_d/$p_d"*; do
      [ -e "$p_p/dev" ] && blockdev --setro "/dev/${p_p##*/}" 2>/dev/null
    done
  done
}
find_stick() {
  DATA=$(findfs "UUID=$1" 2>/dev/null) && [ -b "$DATA" ] || return 1
  STICK=$(readlink -f "/sys/class/block/${DATA#/dev/}/.."); STICK=${STICK##*/}
}

# ------------------------------------------------------------------ prompt
# Counts down, and lets someone at the screen or serial port choose. Unknown keys (such as noise on
# an unconnected serial line) are ignored, so the copy always starts on its own.
prompt() {   # prompt WHAT SECONDS ; sets CHOICE to go, shell or off
  rm -f /run/key
  for p_c in $CONS; do
    ( while [ ! -e /run/key ] && IFS= read -r -n 1 p_k; do
        case $p_k in '') echo "go $p_c" >/run/key ;; s | S) echo "shell $p_c" >/run/key ;; p | P) echo "off $p_c" >/run/key ;; esac
      done <"/dev/$p_c" ) 2>/dev/null &
    P_PIDS="$P_PIDS $!"
  done
  p_left=$2
  while [ "$p_left" -gt 0 ] && [ ! -s /run/key ]; do
    status "$1 in $p_left s.  Enter = now   s = shell (copies nothing)   p = power off"
    sleep 1; p_left=$((p_left - 1))
  done
  status_end
  # shellcheck disable=SC2086
  kill $P_PIDS 2>/dev/null
  P_PIDS=
  CHOICE=go; read -r CHOICE KEY_CONS 2>/dev/null </run/key
}
shell() {
  say "Shell. The internal disks are read-only. Type 'exit' to power off."
  s_c=${KEY_CONS:-${CONS##* }}
  [ "$s_c" != tty0 ] || s_c=tty1   # tty0 stands for the screen in use and cannot hold a session
  setsid sh -c "exec sh -i <>/dev/$s_c >&0 2>&1"
}
power_off() {
  sync
  umount /data 2>/dev/null
  say "Power off."
  sleep 1
  poweroff -f
  sleep 30
  say "The machine did not power off by itself. It is safe to switch it off and remove the stick now."
  while :; do sleep 3600; done
}

# ------------------------------------------------------------------ copying
# watch PID TOTAL LABEL : progress of a running reader, from the bytes it has read so far
watch() {
  w_t0=$(now)
  while [ -d "/proc/$1" ] && [ "$(awk '/^State:/ { print $2 }' "/proc/$1/status" 2>/dev/null)" != Z ]; do
    w_b=$(awk '/^rchar:/ { print $2 }' "/proc/$1/io" 2>/dev/null); w_b=${w_b:-0}
    [ "$w_b" -le "$2" ] || w_b=$2
    w_s=$(($(now) - w_t0))
    if [ "$w_s" -gt 0 ] && [ "$w_b" -gt 0 ]; then
      w_left=$((($2 - w_b) / 1024 * w_s / (w_b / 1024 + 1)))
      status "$3 $((w_b / 1024 * 100 / ($2 / 1024 + 1)))%  $(mib "$w_b") of $(mib "$2") MiB  $(mib $((w_b / w_s))) MiB/s  $(hms "$w_left") left"
    else
      status "$3 starting"
    fi
    sleep "$TICK"
  done
  status_end
}
drop_cache() { sync; echo 3 >/proc/sys/vm/drop_caches; }
# last message of a program, without its progress display
reason() { [ ! -s "$1" ] || tr '\r' '\n' <"$1" | grep -v -e ' copied (' -e '^ *$' -e ' completed at ' | tail -n 1; }
first_hash() { sed -n 's/^ *\([0-9a-f]\{64\}\) (sha256).*/\1/p' "$1" 2>/dev/null | head -n 1; }

# copy_disk NAME raw|zstd : copy one disk, then read the copy back from the stick and compare
copy_disk() {
  c_d=$1; c_fmt=$2
  c_size=$(($(rd "/sys/block/$c_d/size") * 512))
  c_file=$c_d.img; [ "$c_fmt" = raw ] || c_file=$c_d.img.zst
  c_img=$OUT/$c_file; c_log=$OUT/$c_d.dc3dd.log; c_hlog=/run/$c_d.hash
  c_model=$(disk_model "$c_d"); c_serial=$(disk_serial "$c_d")
  say "Copying $c_d ($(mib "$c_size") MiB, $c_model) to $c_file"
  c_begin=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
  if [ "$c_fmt" = raw ]; then
    dc3dd "if=/dev/$c_d" "of=$c_img" hash=sha256 "log=$c_log" "hlog=$c_hlog" >/dev/null 2>/run/dc3dd.err &
    c_pid=$!
    watch "$c_pid" "$c_size" "  copy  "
    wait "$c_pid"; c_rc=$?
  else
    rm -f /run/pipe /run/zstd.err; mkfifo /run/pipe
    zstd -q -T0 -1 -o "$c_img" </run/pipe 2>/run/zstd.err &
    c_zpid=$!
    dc3dd "if=/dev/$c_d" hash=sha256 "log=$c_log" "hlog=$c_hlog" >/run/pipe 2>/run/dc3dd.err &
    c_pid=$!
    watch "$c_pid" "$c_size" "  copy  "
    wait "$c_pid"; c_rc=$?
    wait "$c_zpid" || c_rc=1
  fi
  c_want=$(first_hash "$c_hlog")
  c_bad=$(sed -n 's/^ *\([0-9][0-9]*\) bad sectors.*/\1/p' "$c_log" 2>/dev/null | head -n 1)
  [ "$c_bad" != 0 ] || c_bad=
  c_ok=no; c_got=
  if [ "$c_rc" -ne 0 ] || [ -z "$c_want" ]; then
    say "  FAILED: the copy of $c_d stopped (code $c_rc). $(reason /run/dc3dd.err) $(reason /run/zstd.err)"
  else
    drop_cache   # so that the check reads the stick, not memory
    if [ "$c_fmt" = raw ]; then
      sha256sum <"$c_img" >/run/check & c_pid=$!
      watch "$c_pid" "$c_size" "  verify"
      wait "$c_pid"
    else
      zstd -q -dc "$c_img" 2>/dev/null | sha256sum >/run/check & c_pid=$!
      watch "$c_pid" "$c_size" "  verify"
      wait "$c_pid"
    fi
    c_got=$(cut -c1-64 /run/check)
    if [ "$c_got" = "$c_want" ]; then
      c_ok=yes
      # for a compressed copy the hash of the uncompressed content is in evidence.txt
      [ "$c_fmt" != raw ] || printf '%s  ./%s\n' "$c_want" "$c_file" >>"$OUT/SHA256SUMS"
      say "  verified: SHA-256 $c_want"
      [ -z "$c_bad" ] || say "  WARNING: $c_bad unreadable sectors were filled with zeros"
    else
      say "  FAILED: the copy on the stick does not match the disk. The stick may be faulty."
    fi
  fi
  printf 'disk: name=%s file=%s format=%s size=%s sha256=%s verified=%s bad_sectors=%s started=%s finished=%s model=%s serial=%s\n' \
    "$c_d" "$c_file" "$c_fmt" "$c_size" "${c_want:-none}" "$c_ok" "${c_bad:-0}" "$c_begin" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    "$(printf '%s' "$c_model" | tr ' ' '_')" "$(printf '%s' "$c_serial" | tr ' ' '_')" >>"$OUT/evidence.txt"
  [ "$c_ok" = yes ]
}

# Facts about the machine that a copy of its disks does not contain
describe_machine() {
  XC_NONCE=$(head -c 12 /dev/urandom | od -An -v -tx1 | tr -d ' \n') XC_MODE=hardware sh /xgs_collect.sh 2>/dev/null | cat >"$OUT/hardware.txt"
}
# Files the kernel makes up on reading: copied one by one, because their listed size can be wrong
grab() {   # grab FOLDER NAME
  [ -d "$1" ] || return 0
  find "$1" -type f 2>/dev/null | while IFS= read -r g_f; do
    g_t=$OUT/firmware/$2${g_f#"$1"}
    mkdir -p "${g_t%/*}"
    cat "$g_f" >"$g_t" 2>/dev/null || rm -f "$g_t"
  done
}
# Done after the disks: if a machine stops here, the copies are already safe on the stick
save_firmware() {
  say "Saving UEFI/BIOS details"
  mkdir -p "$OUT/firmware"
  grab /sys/firmware/acpi/tables acpi
  grab /sys/firmware/dmi/tables smbios
  grab /sys/firmware/efi/efivars efivars
  grab /sys/firmware/efi/esrt esrt
  f_t=/sys/kernel/security/tpm0/binary_bios_measurements
  [ ! -r "$f_t" ] || cat "$f_t" >"$OUT/firmware/tpm_event_log.bin" 2>/dev/null
  dmesg >"$OUT/stick_dmesg.txt"
  sync
  # 16 MiB ending at 4 GiB: the part of the flash chip the processor starts from
  f_b=$OUT/firmware/bios_region.bin
  if dd if=/dev/mem of="$f_b" bs=65536 skip=65280 count=256 2>/run/bios.err && [ "$(tr -d '\000\377' <"$f_b" | head -c 1 | wc -c)" = 1 ]; then
    say "  UEFI/BIOS firmware saved (16 MiB)"
    printf 'firmware: file=firmware/bios_region.bin base=0xff000000 size=%s\n' "$(stat -c %s "$f_b")" >>"$OUT/evidence.txt"
  else
    rm -f "$f_b"
    say "  UEFI/BIOS firmware not saved: this machine does not allow reading it"
    printf 'firmware: file=none\n' >>"$OUT/evidence.txt"
  fi
}

run() {
  mode=$(arg xgs.mode); uuid=$(arg xgs.data)
  say "Sophos XGS disk copy stick, version $IMAGER_VERSION"
  say "Looking for disks and the stick's data partition..."
  w=0
  while :; do
    load_drivers; protect
    find_stick "$uuid" && break
    w=$((w + 1))
    if [ "$w" -ge 40 ]; then
      say "FAILED: the stick's data partition was not found (UUID $uuid). Nothing was copied."
      prompt "Power off" 60; [ "$CHOICE" != shell ] || shell
      return 1
    fi
    sleep 1
  done
  sleep 3; load_drivers; protect   # slower disks can still appear

  vendor=$(rd /sys/class/dmi/id/sys_vendor); product=$(rd /sys/class/dmi/id/product_name)
  serial=$(rd /sys/class/dmi/id/product_serial)
  # smallest first: if the stick turns out to be too small, as few disks as possible are missing
  list=$(for i in $(disks); do printf '%s %s\n' "$(rd "/sys/block/$i/size")" "$i"; done | sort -n | cut -d' ' -f2); others=
  for i in $(disks all); do is_usb "$i" && others="$others $i"; done
  say "Machine: ${vendor:-unknown vendor} ${product:-unknown model}, serial ${serial:-unknown}"
  total=0
  for i in $list; do
    s=$(($(rd "/sys/block/$i/size") * 512)); total=$((total + s))
    say "Internal disk: $i, $(mib "$s") MiB, $(disk_model "$i"), read-only: $(blockdev --getro "/dev/$i")"
  done
  if [ -z "$list" ] && [ -n "$others" ]; then
    say "No internal disk found. Copying the other USB disk instead:$others"
    list=$others; others=
    for i in $list; do total=$((total + $(rd "/sys/block/$i/size") * 512)); done
  fi
  for i in $others; do say "Not copied (other USB disk): $i"; done

  if ! mount -t ext4 "$DATA" /data 2>/dev/null; then
    say "FAILED: the stick's data partition ($DATA) cannot be mounted. Nothing was copied."
    prompt "Power off" 60; [ "$CHOICE" != shell ] || shell
    return 1
  fi
  wait_s=$(arg xgs.wait); wait_s=${wait_s:-15}
  case $vendor$product in
    *[Ss][Oo][Pp][Hh][Oo][Ss]* | *XGS*) ;;
    *) say "This machine does not identify itself as a Sophos appliance."; [ "$wait_s" -lt 30 ] && [ "$wait_s" -gt 0 ] && wait_s=30 ;;
  esac
  if [ "$mode" = shell ]; then CHOICE=shell; else prompt "The copy starts" "$wait_s"; fi
  case $CHOICE in
    shell) shell; return 1 ;;
    off) say "Nothing was copied."; return 1 ;;
  esac

  n=$(printf '%s_%s' "${product:-unknown}" "${serial:-noserial}" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-80)
  OUT=/data/evidence/${n}_$(date -u '+%Y%m%dT%H%M%SZ')
  mkdir -p "$OUT" || { say "FAILED: cannot write to the stick."; return 1; }
  {
    printf 'imager_version: %s\n' "$IMAGER_VERSION"
    printf 'imager_sha256: %s\n' "$(sha256sum </init | cut -c1-64)"
    printf 'kernel: %s\n' "$(uname -r)"
    printf 'started_utc: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf "clock: times in this file come from the firewall's own clock\n"
    printf 'machine: %s %s\n' "$vendor" "$product"
    printf 'serial: %s\n' "$serial"
    printf 'boot: %s\n' "$([ -d /sys/firmware/efi ] && echo uefi || echo legacy)"
  } >"$OUT/evidence.txt"
  describe_machine
  for i in $others; do printf 'skipped: name=%s reason=usb_disk\n' "$i" >>"$OUT/evidence.txt"; done
  if [ -z "$list" ]; then
    save_firmware
    say "FAILED: no internal disk was found. The driver for this model's storage may be missing."
    return 1
  fi

  free=$(($(df -k /data | awk 'NR > 1 { v = $(NF - 2) } END { print v }') * 1024))
  fmt=raw
  if [ "$total" -gt "$((free - 268435456))" ]; then
    fmt=zstd
    say "The stick has $(mib "$free") MiB free for $(mib "$total") MiB of disks: the copies will be compressed."
  fi
  fallocate -l 67108864 "$OUT/.reserve" 2>/dev/null   # room for the firmware and the logs, even if a copy fills the stick
  bad=0
  for i in $list; do copy_disk "$i" "$fmt" || bad=1; sync; done
  rm -f "$OUT/.reserve"
  save_firmware
  if [ "$bad" = 0 ]; then STATUS=complete; return 0; fi
  return 1
}

# ------------------------------------------------------------------ start
mount -t devtmpfs dev /dev 2>/dev/null
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmpfs /run
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null
# built into Ubuntu's kernel, separate drivers in Debian's and Kali's
modprobe -a -q crc32c_generic crc32c-intel crc32c-cryptoapi ext4 efivarfs 2>/dev/null
[ ! -d /sys/firmware/efi ] || mount -t efivarfs -o ro efivarfs /sys/firmware/efi/efivars 2>/dev/null
dmesg -n 1
CONS=$(cat /sys/class/tty/console/active 2>/dev/null); CONS=${CONS:-console}
echo 67108864 >/proc/sys/vm/dirty_bytes   # keep the progress honest on slow sticks
TICK=2
P_PIDS=
KEY_CONS=

run; result=$?
if [ -n "$OUT" ]; then
  { printf 'finished_utc: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"; printf 'status: %s\n' "$STATUS"; } >>"$OUT/evidence.txt"
  if [ "$result" = 0 ]; then
    say "DONE. All copies are complete and verified."
    say "Next: plug this stick into a Linux workstation and run, from its toolkit folder:"
    say "  sudo bash xgs_forensic.sh --usb"
  else
    say "NOT COMPLETE. What was saved is in ${OUT#/data/} on the stick."
  fi
  cp "$LOG" "$OUT/imager.log"
  (cd "$OUT" && find . -type f ! -name SHA256SUMS ! -name '*.img' ! -name '*.img.zst' -exec sha256sum {} + >>SHA256SUMS)
  sync
  printf '\a' >/dev/tty0 2>/dev/null
fi
OFF_IN=$(arg xgs.wait); OFF_IN=${OFF_IN:-15}
status "The firewall powers off in $OFF_IN s. After that, remove the stick."
sleep "$OFF_IN"
status_end
power_off
