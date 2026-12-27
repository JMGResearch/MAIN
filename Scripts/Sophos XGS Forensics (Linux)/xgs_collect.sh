#!/bin/sh
#
# xgs_collect.sh - read-only collector for Sophos Firewall OS (XGS appliances)
#
# Runs in the firewall's advanced shell (main menu 5, then 3). It only reads: no files are
# created, no here-documents are used (some shells back those with temporary files), and output
# goes only to the session and to /dev/null. Reading files can update their access times.
#
# xgs_forensic.sh runs it for you and collects the result. To run it by hand, without saving it on
# the firewall and with the session recorded on the workstation:
#   workstation:  python3 -m http.server 8000          (in a folder holding only this file)
#   workstation:  script -q -c 'ssh admin@FIREWALL' xgs_output.txt
#   firewall:     curl -s http://WORKSTATION:8000/xgs_collect.sh | XC_MODE=quick sh
#                 (or: wget -qO- http://WORKSTATION:8000/xgs_collect.sh | XC_MODE=quick sh)
#   workstation:  python3 xgs_unpack.py xgs_output.txt case_folder
#
# On a drive mounted read-only (nothing runs on the firewall):
#   sudo XC_ROOT=/mnt/xgs sh xgs_collect.sh > xgs_output.txt
#
# Written for BusyBox ash; also runs in dash.
#
# Settings (environment):
#   XC_NONCE      marker used in the section headers
#   XC_ROOT       path prefix: empty on the firewall, the mount point for a mounted drive
#   XC_MODE       full | quick (meant for a serial console) | hardware (machine and disks only)
#   XC_LOGS       key | all | none
#   XC_LOG_KB     newest KiB taken from each log
#   XC_HASH_KB    largest file that is hashed
#   XC_GET_KB     largest piece of a single file that is copied
#   XC_MAX_FILES  most files listed
#   XC_LOOP       1 = after the collection, wait for request lines:
#                   AGAIN <section>          one section once more (it arrived damaged)
#                   GET <path>               one file (its details, then its content)
#                   RAW <disk> <skip> <count>  a piece of a disk, in MiB, straight from the device
#                   QUIT

XC_VER=1.1.3
XC_NONCE=${XC_NONCE:-local}
XC_ROOT=${XC_ROOT:-}; XC_ROOT=${XC_ROOT%/}
XC_MODE=${XC_MODE:-full}
XC_LOGS=${XC_LOGS:-key}
XC_LOG_KB=${XC_LOG_KB:-2048}
XC_HASH_KB=${XC_HASH_KB:-20480}
XC_GET_KB=${XC_GET_KB:-32768}
XC_MAX_FILES=${XC_MAX_FILES:-250000}
XC_ONLY=
LC_ALL=C; export LC_ALL
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:$PATH; export PATH
XC_TAB=$(printf '\t')
# On the live firewall every file system is walked on its own; on a mounted drive the walk
# follows the mounts below the mount point.
XC_XDEV=-xdev
[ -z "$XC_ROOT" ] || XC_XDEV=
XC_REAL=; XC_RE=
if [ -n "$XC_ROOT" ]; then
  XC_REAL=$(readlink -f "$XC_ROOT")
  XC_RE=$(printf '%s' "$XC_ROOT" | sed 's/[][\\.*^$|]/\\&/g')
fi

exec 3>&1
renice -n 19 -p $$ >/dev/null 2>&1

# ------------------------------------------------------------------ tools on this build
xc_have() { command -v "$1" >/dev/null 2>&1; }

XC_SUM=
for xc_i in sha256sum md5sum; do
  if xc_have "$xc_i"; then XC_SUM=$xc_i; break; fi
done
# With the output going to a regular file, reopening it would truncate it: skip the running hash.
if [ -f /proc/self/fd/3 ] || ! xc_have tee; then XC_LIVEHASH=0; else XC_LIVEHASH=1; fi

XC_ENC=none
if [ "$(printf ab | base64 2>/dev/null)" = 'YWI=' ]; then XC_ENC=b64
elif [ "$(printf ab | openssl base64 2>/dev/null)" = 'YWI=' ]; then XC_ENC=ossl
elif printf ab | uuencode -m x 2>/dev/null | grep -q '^YWI='; then XC_ENC=uu
elif [ "$(printf ab | hexdump -v -e '1/1 "%02x"' 2>/dev/null)" = 6162 ]; then XC_ENC=hex
fi

# timeout(1) takes its seconds differently in older BusyBox builds
if timeout 1 true >/dev/null 2>&1; then
  xc_to() { timeout "$@"; }
elif timeout -t 1 true >/dev/null 2>&1; then
  xc_to() { xc_s=$1; shift; timeout -t "$xc_s" "$@"; }
else
  xc_to() { shift; "$@"; }
fi

XC_STAT=0
[ "$(stat -c '%u' / 2>/dev/null)" = 0 ] && XC_STAT=1

# ------------------------------------------------------------------ output framing
# xc_emit NAME ENCODING CMD... : run CMD and send its output as one section. The hash at the end
# covers what was sent, so the receiving side can tell when a section was damaged on the way.
xc_emit() {
  [ -z "$XC_ONLY" ] || [ "$XC_ONLY" = "$1" ] || return 0
  xc_n=$1; xc_e=$2; shift 2
  printf '\n@@%s BEGIN %s %s\n' "$XC_NONCE" "$xc_n" "$xc_e"
  if [ "$XC_LIVEHASH" = 1 ] && [ -n "$XC_SUM" ]; then
    xc_h=$( { "$@" 2>&1; printf '\n@@rc=%s' "$?"; } </dev/null | tee /proc/self/fd/3 | $XC_SUM )
  else
    { "$@" 2>&1; printf '\n@@rc=%s' "$?"; } </dev/null
    xc_h=none
  fi
  printf '\n@@%s END %s %s\n' "$XC_NONCE" "$xc_n" "${xc_h%% *}"
}
xc_sec() { xc_sn=$1; shift; xc_emit "$xc_sn" raw "$@"; }
xc_encode() {
  case $XC_ENC in
    b64)  base64 ;;
    ossl) openssl base64 ;;
    uu)   uuencode -m x ;;
    hex)  hexdump -v -e '1/1 "%02x"' ;;
    *)    cat >/dev/null; return 1 ;;
  esac
}
xc_encrun() { "$@" 2>/dev/null | xc_encode; }
xc_bin() { xc_bn=$1; shift; xc_emit "$xc_bn" "$XC_ENC" xc_encrun "$@"; }
xc_read() { head -c "$((XC_GET_KB * 1024))" <"$1"; }

# ------------------------------------------------------------------ small helpers
# First line of a file. Uses head because the shell's own read takes one byte at a time, and files
# under /proc/sys return only their first byte that way.
xc_rd() { [ -r "$1" ] && head -n 1 <"$1" 2>/dev/null | tr -d '\n'; }
# On a mounted drive a link can lead to the workstation's own files. Only what is really on the
# drive counts.
xc_own() { [ -z "$XC_ROOT" ] || case $(readlink -f "$1") in "${XC_REAL%/}"/*) ;; *) return 1 ;; esac; }
# Paths are reported as they are on the firewall: these filters take the mount point off each line.
xc_path0() { if [ -z "$XC_ROOT" ]; then cat; else sed "s|^$XC_RE/|/|"; fi; }     # line starts with the path
xc_path() { if [ -z "$XC_ROOT" ]; then cat; else sed "s|$XC_RE/|/|"; fi; }       # path further on
# xc_show FILE... : print each file under a "==> path <==" header, 256 KiB at most
xc_show() {
  for xc_f in "$@"; do
    [ -f "$xc_f" ] && xc_own "$xc_f" || continue
    printf '==> %s <==\n' "${xc_f#"$XC_ROOT"}"
    head -c 262144 <"$xc_f"
    printf '\n'
  done
}
# Mount points worth walking, one per line
xc_roots() {
  if [ -n "$XC_ROOT" ]; then printf '%s\n' "$XC_ROOT"; return 0; fi
  echo /
  awk '$2 != "/" && $3 ~ /^(ext[234]|xfs|btrfs|squashfs|overlay|tmpfs|ramfs|rootfs|vfat|f2fs|jffs2|ubifs|reiserfs|iso9660)$/ &&
       $2 !~ /^\/(proc|sys)(\/|$)/ && !($2 in s) { s[$2] = 1; print $2 }' /proc/mounts
}

# xc_with PATTERN DIR... : names of the regular files in these folders that contain PATTERN. Not
# "grep -r": in BusyBox that follows links and waits forever at a named pipe.
# shellcheck disable=SC2086
xc_with() {
  xc_pat=$1; shift
  for xc_m in "$@"; do
    [ -d "$XC_ROOT/$xc_m" ] && xc_own "$XC_ROOT/$xc_m" || continue
    {
      find "$XC_ROOT/$xc_m/" $XC_XDEV -type f -print0
      # file systems mounted further down
      [ -n "$XC_ROOT" ] || xc_roots | grep "^/$xc_m/" | while IFS= read -r xc_r; do find "$xc_r" $XC_XDEV -type f -print0; done
    } 2>/dev/null | xc_to 60 xargs -0 -r grep -lE "$xc_pat" 2>/dev/null
  done
}
# Is it a compiled program? Text files are not told apart by zero bytes: a shell ignores those, so a
# script could hide behind one. For the same reason grep gets -a where it prints lines.
xc_elf() { [ "$(head -c 4 <"$1" | tr -d '\177')" = ELF ]; }

# ------------------------------------------------------------------ device
xc_when() { date -u '+%Y-%m-%dT%H:%M:%SZ'; date; cat /proc/uptime; }
xc_self() {
  printf 'collector=%s\nmode=%s\nlogs=%s\nhash=%s\nencoding=%s\nstat_format=%s\nuid=%s\n' \
    "$XC_VER" "$XC_MODE" "$XC_LOGS" "${XC_SUM:-none}" "$XC_ENC" "$XC_STAT" "$(id -u)"
  for xc_i in awk find xargs stat sha256sum md5sum sha1sum tee base64 openssl gzip timeout ps netstat ss ip lsmod psql service showfw iptables-save conntrack dmesg fdisk; do
    if xc_have "$xc_i"; then printf 'tool %s=%s\n' "$xc_i" "$(command -v "$xc_i")"; else printf 'tool %s=missing\n' "$xc_i"; fi
  done
  busybox 2>/dev/null | head -n 1
}
xc_uname() { uname -a; cat /proc/version /proc/cmdline; }
xc_hw() {
  grep -E '^(model name|microcode|flags)' /proc/cpuinfo | sort -u | head -n 8
  printf 'processors: %s\n' "$(grep -c '^processor' /proc/cpuinfo)"
  head -n 5 /proc/meminfo
  for xc_d in /sys/bus/pci/devices/*; do
    [ -f "$xc_d/vendor" ] || continue
    xc_l=$(readlink "$xc_d/driver" 2>/dev/null)
    printf 'pci %s id=%s:%s class=%s driver=%s\n' "${xc_d##*/}" "$(xc_rd "$xc_d/vendor")" "$(xc_rd "$xc_d/device")" "$(xc_rd "$xc_d/class")" "${xc_l##*/}"
  done
  for xc_f in /sys/class/tpm/tpm0/pcr-sha256/*; do
    [ -f "$xc_f" ] && printf 'tpm pcr=%s sha256=%s\n' "${xc_f##*/}" "$(xc_rd "$xc_f")"
  done
  return 0
}
xc_ident() { xc_show "$XC_ROOT/etc/version" "$XC_ROOT/etc/issue" "$XC_ROOT/etc/os-release" "$XC_ROOT/etc/hostname"; }

# ------------------------------------------------------------------ boot chain
xc_dmi() {
  for xc_f in /sys/class/dmi/id/*; do
    [ -f "$xc_f" ] || continue
    case $xc_f in */uevent | */modalias) continue ;; esac
    printf '%s=%s\n' "${xc_f##*/}" "$(xc_rd "$xc_f")"
  done
}
xc_efi() {
  if [ ! -d /sys/firmware/efi ]; then echo 'boot=legacy'; return 0; fi
  echo 'boot=uefi'
  for xc_f in /sys/firmware/efi/efivars/*; do
    [ -f "$xc_f" ] || continue
    case ${xc_f##*/} in
      Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-* | BootOrder-* | BootNext-* | BootCurrent-* | SecureBoot-* | SetupMode-*)
        printf 'var %s %s\n' "${xc_f##*/}" "$(head -c 1024 <"$xc_f" | od -An -v -tx1 | tr -d ' \n')" ;;
      *) printf 'name %s %s\n' "${xc_f##*/}" "$($XC_SUM <"$xc_f" 2>/dev/null | cut -d' ' -f1)" ;;
    esac
  done
}
xc_disks() {
  cat /proc/partitions
  for xc_d in /sys/block/*; do
    xc_b=${xc_d##*/}
    case $xc_b in loop* | ram* | zram*) continue ;; esac
    xc_link=$(readlink -f "$xc_d" 2>/dev/null)
    case $xc_link in */usb[0-9]*) xc_bus=usb ;; *) xc_bus=internal ;; esac
    printf 'disk name=%s sectors=%s lbs=%s removable=%s ro=%s bus=%s model=%s\n' "$xc_b" "$(xc_rd "$xc_d/size")" \
      "$(xc_rd "$xc_d/queue/logical_block_size")" "$(xc_rd "$xc_d/removable")" "$(xc_rd "$xc_d/ro")" "$xc_bus" "$(xc_rd "$xc_d/device/model")"
    for xc_p in "$xc_d/$xc_b"*; do
      [ -f "$xc_p/partition" ] || continue
      printf 'part disk=%s name=%s start=%s sectors=%s\n' "$xc_b" "${xc_p##*/}" "$(xc_rd "$xc_p/start")" "$(xc_rd "$xc_p/size")"
    done
    if [ -d "$xc_d/dm" ]; then
      xc_sl=
      for xc_p in "$xc_d"/slaves/*; do [ -e "$xc_p" ] && xc_sl="$xc_sl ${xc_p##*/}"; done
      printf 'dm name=%s label=%s uuid=%s on=%s\n' "$xc_b" "$(xc_rd "$xc_d/dm/name")" "$(xc_rd "$xc_d/dm/uuid")" "${xc_sl# }"
    fi
  done
}
xc_mounts() { cat /proc/mounts; echo '--- df'; df -k; }
xc_usb() {
  for xc_d in /sys/bus/usb/devices/*; do
    [ -f "$xc_d/idVendor" ] || continue
    xc_cls=
    for xc_p in "$xc_d"/*/bInterfaceClass; do [ -f "$xc_p" ] && xc_cls="$xc_cls$(xc_rd "$xc_p"),"; done
    printf 'usb port=%s id=%s:%s classes=%s maker=%s name=%s serial=%s\n' "${xc_d##*/}" "$(xc_rd "$xc_d/idVendor")" \
      "$(xc_rd "$xc_d/idProduct")" "${xc_cls%,}" "$(xc_rd "$xc_d/manufacturer")" "$(xc_rd "$xc_d/product")" "$(xc_rd "$xc_d/serial")"
  done
}
xc_bootcfg() {
  for xc_f in "$XC_ROOT"/boot/grub/*.cfg "$XC_ROOT"/boot/grub/*.conf "$XC_ROOT"/boot/grub/*.lst "$XC_ROOT"/boot/grub2/*.cfg \
    "$XC_ROOT"/boot/*.cfg "$XC_ROOT"/boot/*.conf "$XC_ROOT"/efi/EFI/*/*.cfg "$XC_ROOT"/boot/EFI/*/*.cfg "$XC_ROOT"/boot/efi/EFI/*/*.cfg; do xc_show "$xc_f"; done
}
xc_bootdisks() {
  for xc_d in /sys/block/*; do
    case ${xc_d##*/} in loop* | ram* | zram* | dm-* | md* | sr*) continue ;; esac
    [ "$(xc_rd "$xc_d/size")" -gt 4096 ] 2>/dev/null && [ -r "/dev/${xc_d##*/}" ] && printf '%s\n' "${xc_d##*/}"
  done
}
xc_first() { dd if="/dev/$1" bs=65536 count=16 2>/dev/null; }

# ------------------------------------------------------------------ kernel
xc_sysmods() {
  for xc_d in /sys/module/*; do
    [ -f "$xc_d/initstate" ] && printf '%s\t%s\t%s\n' "${xc_d##*/}" "$(xc_rd "$xc_d/initstate")" "$(xc_rd "$xc_d/taint")"
  done
}
xc_kparams() {
  for xc_i in tainted modules_disabled kptr_restrict dmesg_restrict randomize_va_space core_pattern modprobe hotplug pid_max; do
    [ -r "/proc/sys/kernel/$xc_i" ] && printf '%s=%s\n' "$xc_i" "$(xc_rd "/proc/sys/kernel/$xc_i")"
  done
  for xc_f in /proc/sys/fs/binfmt_misc/*; do
    case ${xc_f##*/} in register | status | '*') continue ;; esac
    printf 'binfmt %s: %s\n' "${xc_f##*/}" "$(tr '\n' ' ' <"$xc_f")"
  done
}
xc_kofiles() {
  xc_roots | while IFS= read -r xc_m; do
    # shellcheck disable=SC2086
    find "$xc_m" $XC_XDEV -type f \( -name '*.ko' -o -name '*.ko.gz' -o -name '*.ko.xz' -o -name '*.ko.zst' \) 2>/dev/null
  done | xc_path0
}

# ------------------------------------------------------------------ accounts and access
xc_shadow() {   # account state only: password hashes are not collected
  xc_own "$XC_ROOT/etc/shadow" || return 0
  awk -F: '{ s = "set"; if ($2 == "") s = "EMPTY"; else if ($2 ~ /^[!*]/) s = "locked"; print $1 "\t" s "\t" $3 }' "$XC_ROOT/etc/shadow"
}
xc_accounts() { xc_show "$XC_ROOT/etc/passwd" "$XC_ROOT/etc/group"; }
xc_sshconf() {
  xc_show "$XC_ROOT"/etc/ssh/sshd_config "$XC_ROOT"/etc/ssh/sshd_config.d/* "$XC_ROOT"/etc/sshd_config "$XC_ROOT"/conf/sshd_config "$XC_ROOT"/conf/ssh/sshd_config
  [ -z "$XC_ROOT" ] || return 0
  for xc_d in /proc/[0-9]*; do
    case $(xc_rd "$xc_d/comm") in
      sshd* | dropbear*)
        xc_c=$(tr '\000' '\n' 2>/dev/null <"$xc_d/cmdline" | sed -n '/^-f$/{n;p;}' | head -n 1)
        [ -n "$xc_c" ] && xc_show "$xc_c" ;;
    esac
  done
}
xc_keys() {
  {
    xc_roots | while IFS= read -r xc_m; do
      # shellcheck disable=SC2086
      find "$xc_m" $XC_XDEV -type f \( -name 'authorized_keys*' -o -name agent_keys -o -name new_keys \) 2>/dev/null
    done
    xc_with '^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp[0-9]+|sk-[a-z0-9@.-]+) AAAA' etc root home conf static scripts
  } | sort -u | head -n 200 | while IFS= read -r xc_f; do
    printf 'file %s\n' "$(ls -ln "$xc_f" | xc_path)"
    printf '==> %s <==\n' "${xc_f#"$XC_ROOT"}"
    grep -aE '(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp[0-9]+|sk-[a-z0-9@.-]+) AAAA' "$xc_f" | head -n 50 | cut -c1-2000
  done
}
xc_profiles() {
  xc_show "$XC_ROOT"/etc/profile "$XC_ROOT"/etc/profile.d/* "$XC_ROOT"/etc/bash.bashrc "$XC_ROOT"/root/.profile \
    "$XC_ROOT"/root/.bashrc "$XC_ROOT"/root/.ashrc "$XC_ROOT"/root/.bash_profile "$XC_ROOT"/.profile
}
xc_history() { xc_show "$XC_ROOT"/root/.ash_history "$XC_ROOT"/root/.bash_history "$XC_ROOT"/.ash_history "$XC_ROOT"/.bash_history "$XC_ROOT"/home/*/.*_history; }
xc_logins() { who; echo '--- last'; last 2>/dev/null | head -n 200; }

# ------------------------------------------------------------------ persistence
xc_cron() {
  if [ -z "$XC_ROOT" ]; then echo '--- crontab -l'; crontab -l; fi
  for xc_m in etc var/spool var/cron conf static scripts; do
    [ -d "$XC_ROOT/$xc_m" ] && find "$XC_ROOT/$xc_m" -type f -path '*cron*' -size -129k 2>/dev/null
  done | grep -v '\.log' | sort -u | head -n 150 | while IFS= read -r xc_f; do xc_show "$xc_f"; done
}
xc_init() {
  xc_show "$XC_ROOT"/etc/inittab "$XC_ROOT"/etc/rc.local "$XC_ROOT"/etc/rc "$XC_ROOT"/etc/rc.sysinit "$XC_ROOT"/etc/rc.d/rc.local \
    "$XC_ROOT"/etc/init.d/rcS "$XC_ROOT"/etc/init.d/rc.local
  echo '--- init.d'
  ls -lan "$XC_ROOT/etc/init.d" "$XC_ROOT/etc/rc.d" 2>/dev/null | xc_path0
}
xc_preload() {
  xc_show "$XC_ROOT"/etc/ld.so.preload "$XC_ROOT"/etc/ld.so.conf "$XC_ROOT"/etc/ld.so.conf.d/*
  echo '--- scripts that mention LD_PRELOAD'
  xc_with LD_PRELOAD etc scripts static conf bin sbin usr/bin usr/sbin usr/local lib/init root | while IFS= read -r xc_f; do
    xc_elf "$xc_f" || grep -aHn LD_PRELOAD "$xc_f" | head -n 20
  done | xc_path0 | tr -cd '\11\12\40-\176' | cut -c1-400 | head -n 300
}

# ------------------------------------------------------------------ processes
xc_proc1() {
  xc_ppid=; xc_uid=; xc_st=; xc_thr=; xc_comm=; xc_line=
  while IFS=$XC_TAB read -r xc_k xc_v _; do
    case $xc_k in
      Name:) xc_comm=$xc_v ;; State:) xc_st=${xc_v%% *} ;; PPid:) xc_ppid=$xc_v ;;
      Uid:) xc_uid=$xc_v ;; Threads:) xc_thr=$xc_v ;;
    esac
  done 2>/dev/null <"/proc/$1/status"
  [ -n "$xc_ppid" ] || return 0
  read -r xc_line 2>/dev/null <"/proc/$1/stat"
  xc_pid=$1
  # field 22 of /proc/PID/stat: start time in clock ticks since boot
  # shellcheck disable=SC2086
  set -- ${xc_line##*) }
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$xc_pid" "$xc_ppid" "$xc_uid" "$xc_st" "${20}" "$xc_thr" \
    "$(readlink "/proc/$xc_pid/exe" 2>/dev/null)" "$(readlink "/proc/$xc_pid/cwd" 2>/dev/null)" "$(readlink "/proc/$xc_pid/root" 2>/dev/null)" \
    "$xc_comm" "$(tr '\000\011\012\015' '    ' 2>/dev/null <"/proc/$xc_pid/cmdline" | cut -c1-2000)"
}
xc_procs() {
  printf 'pid\tppid\tuid\tstate\tstart\tthreads\texe\tcwd\troot\tcomm\tcmdline\n'
  for xc_d in /proc/[0-9]*; do xc_proc1 "${xc_d#/proc/}"; done
}
# Every PID is asked for directly. One that answers but is not in the directory listing is hidden.
xc_hidden() {
  xc_max=$(xc_rd /proc/sys/kernel/pid_max); xc_lim=$xc_max
  [ "$xc_lim" -le 131072 ] || xc_lim=131072
  printf '# pid_max=%s checked=%s\n' "$xc_max" "$xc_lim"
  xc_all=" "; for xc_d in /proc/[0-9]*; do xc_all="$xc_all${xc_d#/proc/} "; done
  xc_i=1
  while [ "$xc_i" -le "$xc_lim" ]; do
    if [ -d "/proc/$xc_i" ]; then
      case $xc_all in
        *" $xc_i "*) ;;
        *)
          xc_tg=
          while read -r xc_k xc_v; do
            if [ "$xc_k" = Tgid: ]; then xc_tg=$xc_v; break; fi
          done 2>/dev/null <"/proc/$xc_i/status"
          if [ "$xc_tg" = "$xc_i" ]; then
            # not a thread: list again, in case it only just started
            xc_all=" "; for xc_d in /proc/[0-9]*; do xc_all="$xc_all${xc_d#/proc/} "; done
            case $xc_all in *" $xc_i "*) ;; *) [ -d "/proc/$xc_i" ] && xc_proc1 "$xc_i" ;; esac
          fi ;;
      esac
    fi
    xc_i=$((xc_i + 1))
  done
}
xc_ps() { ps w 2>/dev/null || ps; }
xc_env() {
  for xc_d in /proc/[0-9]*; do
    tr '\000' '\n' 2>/dev/null <"$xc_d/environ" | grep '^LD_' | sed "s|^|${xc_d#/proc/}$XC_TAB|"
  done
}
# Executable mappings: one line per file with how many processes map it, then writable+executable
# anonymous memory per process (normal for Java and other just-in-time compilers)
xc_maps() {
  for xc_d in /proc/[0-9]*; do
    awk -v p="${xc_d#/proc/}" '
      $2 ~ /x/ && NF >= 6 { f = $6; for (i = 7; i <= NF; i++) f = f " " $i; if (!(f in s)) { s[f] = 1; print "F\t" f "\t" p } }
      $2 ~ /^.wx/ && NF < 6 { n++ }
      END { if (n) print "A\t" p "\t" n }' "$xc_d/maps" 2>/dev/null
  done | awk -F'\t' '
    $1 == "F" { c[$2]++; if (c[$2] <= 12) q[$2] = q[$2] (q[$2] == "" ? "" : ",") $3; next }
    { print }
    END { for (f in c) print "F\t" f "\t" c[f] "\t" q[f] }'
}
xc_sshmaps() {
  for xc_d in /proc/[0-9]*; do
    case $(xc_rd "$xc_d/comm") in
      sshd* | dropbear*) printf '==> %s <==\n' "$xc_d/maps"; cat "$xc_d/maps" 2>/dev/null ;;
    esac
  done
}
xc_fds() {
  for xc_d in /proc/[0-9]*; do
    # shellcheck disable=SC2012
    ls -l "$xc_d/fd" 2>/dev/null | sed -n "s|^.* \([0-9][0-9]*\) -> \(.*\)\$|${xc_d#/proc/}$XC_TAB\1$XC_TAB\2|p"
  done | grep -E "$XC_TAB(socket:|/memfd:|/tmp/|/var/tmp/|/dev/shm/|/dev/mem|/dev/kmem|/dev/sd|/dev/mmcblk|/dev/nvme)|\(deleted\)"
}

# ------------------------------------------------------------------ network
xc_procnet() {
  for xc_i in tcp tcp6 udp udp6 raw raw6 icmp icmp6 packet unix dev arp; do
    [ -r "/proc/net/$xc_i" ] && { printf '==> /proc/net/%s <==\n' "$xc_i"; cat "/proc/net/$xc_i"; }
  done
}
# shellcheck disable=SC2086
xc_ip() { for xc_i in 'addr' 'rule' 'route show table all' 'neigh'; do printf -- '--- ip %s\n' "$xc_i"; ip $xc_i 2>&1 | head -n 5000; done; }
xc_netstat() { netstat -anp 2>/dev/null || netstat -an; }
xc_resolv() { xc_show "$XC_ROOT/etc/resolv.conf" "$XC_ROOT/etc/hosts" "$XC_ROOT/etc/nsswitch.conf"; }
xc_fw() {
  for xc_i in iptables-save ip6tables-save; do printf -- '--- %s\n' "$xc_i"; xc_have "$xc_i" && xc_to 60 "$xc_i" | head -c 5242880; done
}
xc_conn() { if [ -r /proc/net/nf_conntrack ]; then head -n 50000 /proc/net/nf_conntrack; else xc_to 60 conntrack -L 2>/dev/null | head -n 50000; fi; }

# ------------------------------------------------------------------ Sophos specifics
xc_showfw() {
  echo '--- showfw'; xc_to 20 showfw
  echo '--- showfw -g'; xc_to 20 showfw -g
}
xc_hotfix() {
  for xc_f in /conf/nest_hotfix_status /static/up_mode_json_stamp; do
    if [ -e "$XC_ROOT$xc_f" ] && xc_own "$XC_ROOT$xc_f"; then printf 'present %s = %s\n' "$xc_f" "$(xc_rd "$XC_ROOT$xc_f")"; else printf 'absent %s\n' "$xc_f"; fi
  done
}
xc_services() { xc_to 30 service -S; }
# Read-only session, no password prompt
xc_sql() { xc_to 20 env PGOPTIONS='-c default_transaction_read_only=on' psql -X -w -U nobody -d corporate -tAc "$1"; }
xc_db() {
  xc_have psql || { echo 'psql not found'; return 127; }
  echo '--- telemetry post_MI';  xc_sql "select * from tbltelemetry where argument='post_MI'"
  echo '--- CCCAdminIP';         xc_sql "select servicevalue from tblclientservices where servicekey='CCCAdminIP'"
  echo '--- ha_aux_traffic';     xc_sql "select servicevalue from tblclientservices where servicekey='ha_aux_traffic'"
  echo '--- tables';             xc_sql "select tablename from pg_tables where schemaname='public' order by 1"
}
# Rows of account and hotfix tables. Columns whose name suggests a secret are left out.
xc_dbusers() {
  xc_have psql || { echo 'psql not found'; return 127; }
  xc_sql "select table_name from information_schema.tables where table_schema='public' and table_name ~ '(admin|^tbluser\$|hotfix|sshkey|authorized)' order by 1 limit 30" |
    while IFS= read -r xc_i; do
      case $xc_i in '' | *[!A-Za-z0-9_]*) continue ;; esac
      xc_c=$(xc_sql "select string_agg(quote_ident(column_name), ',' order by ordinal_position) from information_schema.columns where table_schema='public' and table_name='$xc_i' and column_name !~* '(pass|pwd|secret|hash|salt|key|token|otp|seed|cert|psk|pin)'" </dev/null)
      printf -- '--- %s (%s)\n' "$xc_i" "$xc_c"
      [ -z "$xc_c" ] || xc_sql "select $xc_c from $xc_i limit 2000" </dev/null
    done
}

# ------------------------------------------------------------------ files
xc_overview() {
  for xc_i in '' boot conf content static scripts sdisk var var/tmp tmp dev/shm run root home; do
    [ -d "$XC_ROOT/$xc_i" ] && { printf '==> /%s <==\n' "$xc_i"; ls -lan "$XC_ROOT/$xc_i" | head -n 400; }
  done
}
# Folders looked at in quick mode
xc_quickdirs() {
  for xc_i in bin sbin lib lib64 usr/bin usr/sbin usr/lib usr/lib64 usr/libexec usr/share/jetty scripts etc tmp var/tmp dev/shm run root boot; do
    [ -d "$XC_ROOT/$xc_i" ] && [ ! -L "$XC_ROOT/$xc_i" ] && printf '%s\n' "$XC_ROOT/$xc_i"
  done
}
xc_stat0() {   # reads NUL-separated names
  if [ "$XC_STAT" = 1 ]; then
    xargs -0 -r stat -c '%a|%u|%g|%s|%Y|%Z|%F|%n' 2>/dev/null
  else
    tr '\000' '\n' | sed 's/^/?|?|?|?|?|?|?|/'
  fi
}
# shellcheck disable=SC2086
xc_list() {
  if [ "$XC_MODE" = quick ]; then
    xc_quickdirs | while IFS= read -r xc_m; do find "$xc_m" $XC_XDEV ! -type d -print0 2>/dev/null | xc_stat0; done
    find "$XC_ROOT/var" $XC_XDEV -maxdepth 2 ! -type d -print0 2>/dev/null | xc_stat0
  else
    xc_roots | while IFS= read -r xc_m; do find "$xc_m" $XC_XDEV ! -type d -print0 2>/dev/null | xc_stat0; done
  fi | xc_path | head -n "$XC_MAX_FILES"
}
# shellcheck disable=SC2086
xc_links() {
  xc_roots | while IFS= read -r xc_m; do
    case $xc_m in "$XC_ROOT"/var | "$XC_ROOT"/var/*) continue ;; esac
    find "$xc_m" $XC_XDEV -type l -print0 2>/dev/null | QUOTING_STYLE=shell-escape-always xargs -0 -r stat -c '%N' 2>/dev/null
  done | xc_path | head -n 50000
}
# Files to hash, NUL-separated. /var also holds logs, reports and the database: large and
# constantly changing files there are left out (the listing still shows them).
# shellcheck disable=SC2086
xc_hashfind() {
  if [ "$XC_MODE" = quick ]; then
    xc_quickdirs | while IFS= read -r xc_m; do find "$xc_m" $XC_XDEV -type f -size "-${XC_HASH_KB}k" -print0 2>/dev/null; done
    return 0
  fi
  xc_roots | while IFS= read -r xc_m; do
    case $xc_m in
      "$XC_ROOT"/var | "$XC_ROOT"/var/*) ;;
      *) find "$xc_m" $XC_XDEV -path "$XC_ROOT/var" -prune -o -type f -size "-${XC_HASH_KB}k" -print0 2>/dev/null
         # /var is walked here only when it is not a file system of its own
         if [ "$xc_m" != "${XC_ROOT:-/}" ] || [ ! -d "$XC_ROOT/var" ] || xc_roots | grep -qx "$XC_ROOT/var"; then continue; fi
         xc_m=$XC_ROOT/var ;;
    esac
    find "$xc_m" $XC_XDEV -type f -size -4097k ! -name '*.log' ! -name '*.gz' ! -path '*/base/*' ! -path '*/pg_*' -print0 2>/dev/null
  done
}
xc_hash() { xc_have "$1" || { echo "$1 not found"; return 127; }; xc_hashfind | xargs -0 -r "$1" 2>/dev/null | xc_path | head -n "$XC_MAX_FILES"; }
# First bytes of every hashed file, reduced to a type: ELF, script (with interpreter), zip, class
xc_magic() {
  xc_hashfind | xargs -0 -r -n 100 head -c 60 /dev/null 2>/dev/null | awk '
    /^==> .* <==$/ { f = substr($0, 5, length($0) - 8); next }
    f != "" {
      if (index($0, "\177ELF") == 1) print "elf\t" f
      else if (substr($0, 1, 2) == "#!") print "script:" substr($0, 3) "\t" f
      else if (substr($0, 1, 4) == "PK\003\004") print "zip\t" f
      else if (substr($0, 1, 4) == "\312\376\272\276") print "class\t" f
      f = ""
    }' | xc_path | head -n "$XC_MAX_FILES"
}
# shellcheck disable=SC2086
xc_suid() {
  xc_roots | while IFS= read -r xc_m; do
    find "$xc_m" $XC_XDEV -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null | xc_stat0
  done | xc_path
}
# shellcheck disable=SC2086
xc_oddnames() {
  xc_roots | while IFS= read -r xc_m; do
    find "$xc_m" $XC_XDEV \( -name '* ' -o -name ' *' -o -name '...*' -o -name '.. *' \) 2>/dev/null
    find "$xc_m" $XC_XDEV -name "*[[:cntrl:]]*" -print0 2>/dev/null | tr '\n\000' '?\n'
  done | xc_path0
  [ -n "$XC_ROOT" ] || find /dev -xdev -type f 2>/dev/null
}

# ------------------------------------------------------------------ logs
xc_logdir() {
  for xc_i in "$XC_ROOT/log" "$XC_ROOT/var/tslog" "$XC_ROOT/var/log"; do
    if [ -d "$xc_i" ] && xc_own "$xc_i"; then printf '%s' "$xc_i"; return 0; fi
  done
}
xc_loglist() {
  xc_i=$(xc_logdir); [ -n "$xc_i" ] || return 0     # without this check, "/" of the examining machine would be listed
  printf '# %s\n' "${xc_i#"$XC_ROOT"}"; ls -lan "$xc_i/"
}
xc_logs() {
  xc_ld=$(xc_logdir); [ -n "$xc_ld" ] || return 0
  for xc_l in "$xc_ld"/*.log; do
    [ -s "$xc_l" ] && xc_own "$xc_l" || continue
    xc_b=${xc_l##*/}
    case $xc_b in *[!A-Za-z0-9._-]*) continue ;; esac
    if [ "$XC_LOGS" = key ]; then
      case $xc_b in
        sysinit* | syslog* | apache* | error_log* | tomcat* | jetty* | sshd* | applog* | csc* | postgres* | access_server* | validation* | u2d* | \
        licensing* | networkd* | dnsd* | centralmanagement* | sophos-central* | fwcm* | reverseproxy* | sslvpn* | strongswan* | charon* | oauth* | \
        smtpd_main* | smtpd_panic* | ha.log | ha_pair* | ha_tunnel* | red.log | awed* | hotspotd* | nsgenc* | hotfix*) ;;
        *) continue ;;
      esac
    fi
    xc_sec "logs/$xc_b" tail -c "$((XC_LOG_KB * 1024))" "$xc_l"
  done
  if [ "$XC_LOGS" = all ] && [ "$XC_ENC" != none ]; then
    for xc_l in "$xc_ld"/*.gz; do
      xc_b=${xc_l##*/}
      case $xc_b in *[!A-Za-z0-9._-]*) continue ;; esac
      [ -s "$xc_l" ] && xc_own "$xc_l" && xc_bin "logs/$xc_b" xc_read "$xc_l"
    done
  fi
}

# ------------------------------------------------------------------ requests after the collection
xc_getinfo() {
  printf 'path=%s\n' "$1"
  [ "$XC_STAT" = 0 ] || stat -L -c 'mode=%a uid=%u gid=%g size=%s mtime=%Y ctime=%Z type=%F' "$1"
  [ ! -L "$1" ] || printf 'link=%s\n' "$(readlink "$1")"
  [ -z "$XC_SUM" ] || printf '%s=%s\n' "$XC_SUM" "$($XC_SUM <"$1" | cut -d' ' -f1)"
}
xc_piece() {   # xc_piece DISK SKIP COUNT (MiB)
  if xc_have gzip; then dd if="/dev/$1" bs=1048576 skip="$2" count="$3" 2>/dev/null | gzip -1 -c
  else dd if="/dev/$1" bs=1048576 skip="$2" count="$3" 2>/dev/null; fi
}
xc_rawreq() {   # only whole disks and partitions the kernel lists, only plain numbers
  case $1$2$3 in *[!A-Za-z0-9]*) return 0 ;; esac
  case $2$3 in *[!0-9]*) return 0 ;; esac
  [ -n "$3" ] && [ -b "/dev/$1" ] && [ -e "/sys/class/block/$1" ] && xc_bin "raw/$1.$2" xc_piece "$1" "$2" "$3"
}
# shellcheck disable=SC2086
xc_serve() {
  xc_g=0
  while IFS= read -r xc_req; do
    case $xc_req in
      'GET '*)
        xc_g=$((xc_g + 1)); xc_req=${xc_req#GET }
        xc_sec "get/$xc_g.info" xc_getinfo "$xc_req"
        [ -f "$xc_req" ] && xc_bin "get/$xc_g.data" xc_read "$xc_req" ;;
      'RAW '*) xc_rawreq ${xc_req#RAW } ;;
      'AGAIN '*) XC_ONLY=${xc_req#AGAIN }; xc_all </dev/null; XC_ONLY= ;;
      QUIT) break ;;
    esac
    printf '\n@@%s READY\n' "$XC_NONCE"
  done
}

# ------------------------------------------------------------------ run
xc_all() {
  xc_sec device/collector xc_self
  if [ "$XC_MODE" = hardware ]; then
    xc_sec device/time_start xc_when
    xc_sec device/uname xc_uname
    xc_sec device/hardware xc_hw
    xc_sec boot/dmi xc_dmi
    xc_sec boot/efi xc_efi
    xc_sec boot/disks xc_disks
    xc_sec boot/usb xc_usb
    xc_sec boot/fdisk fdisk -l
    return 0
  fi
  if [ -z "$XC_ROOT" ]; then
    xc_sec device/time_start xc_when
    # what changes fastest first
    xc_sec proc/ps_before xc_ps
    xc_sec proc/processes xc_procs
    xc_sec proc/hidden xc_hidden
    xc_sec proc/ps_after xc_ps
    xc_sec net/proc_net xc_procnet
    xc_sec proc/fds xc_fds
    xc_sec net/netstat xc_netstat
    xc_sec proc/ld_env xc_env
    xc_sec proc/maps xc_maps
    xc_sec proc/ssh_maps xc_sshmaps
    xc_sec net/ip xc_ip
    [ "$XC_MODE" = quick ] || xc_sec net/conntrack xc_conn
    xc_sec device/uname xc_uname
    xc_sec device/hardware xc_hw
    xc_sec kernel/modules cat /proc/modules
    xc_sec kernel/sys_module xc_sysmods
    xc_sec kernel/params xc_kparams
    xc_sec kernel/dmesg dmesg
    xc_sec boot/dmi xc_dmi
    xc_sec boot/efi xc_efi
    xc_sec boot/disks xc_disks
    xc_sec boot/mounts xc_mounts
    xc_sec boot/usb xc_usb
    [ "$XC_MODE" = quick ] || xc_sec boot/fdisk fdisk -l
    if [ "$XC_ENC" != none ] && [ "$XC_MODE" != quick ]; then
      for xc_dk in $(xc_bootdisks); do xc_bin "boot/first_1MiB_$xc_dk" xc_first "$xc_dk"; done
    fi
    xc_sec access/logins xc_logins
    xc_sec sophos/showfw xc_showfw
    xc_sec sophos/services xc_services
    xc_sec sophos/db_checks xc_db
    xc_sec sophos/db_accounts xc_dbusers
    [ "$XC_MODE" = quick ] || xc_sec net/firewall xc_fw
  fi
  xc_sec device/identity xc_ident
  xc_sec sophos/hotfix_files xc_hotfix
  xc_sec boot/config xc_bootcfg
  xc_sec kernel/module_files xc_kofiles
  xc_sec access/accounts xc_accounts
  xc_sec access/password_state xc_shadow
  xc_sec access/ssh_config xc_sshconf
  xc_sec access/ssh_keys xc_keys
  xc_sec access/profiles xc_profiles
  xc_sec access/shell_history xc_history
  xc_sec persist/cron xc_cron
  xc_sec persist/init xc_init
  xc_sec persist/preload xc_preload
  xc_sec net/resolver xc_resolv
  xc_sec files/overview xc_overview
  xc_sec files/list xc_list
  xc_sec files/suid xc_suid
  xc_sec files/odd_names xc_oddnames
  xc_sec files/sha256 xc_hash sha256sum
  xc_sec files/types xc_magic
  if [ "$XC_MODE" != quick ]; then
    xc_sec files/links xc_links
    xc_sec files/md5 xc_hash md5sum
    xc_sec files/sha1 xc_hash sha1sum
  fi
  xc_sec logs/listing xc_loglist
  [ "$XC_LOGS" = none ] || xc_logs
  [ -n "$XC_ROOT" ] || xc_sec device/time_end xc_when
}

printf '\n@@%s START %s\n' "$XC_NONCE" "$XC_VER"
xc_all
printf '\n@@%s DONE\n' "$XC_NONCE"
if [ "${XC_LOOP:-0}" = 1 ]; then
  printf '\n@@%s READY\n' "$XC_NONCE"
  # when the script itself arrives through a pipe, the requests come from the terminal
  if [ -t 0 ]; then xc_serve; else xc_serve </dev/tty; fi
  printf '\n@@%s BYE\n' "$XC_NONCE"
fi
