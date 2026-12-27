#!/usr/bin/env bash
#
# xgs_forensic.sh - Sophos Firewall (XGS) acquisition + analysis orchestrator (Linux)
#
# Three ways to get at the evidence:
#   * the running firewall, over SSH or its serial console (xgs_session.py types the read-only
#     collector xgs_collect.sh into the firewall's advanced shell; nothing is saved there);
#   * a copy of its disks made with the boot stick (xgs_make_usb.sh builds the stick);
#   * a disk image, a mounted drive, or a recorded collector session you already have.
#
# Every output is written under one timestamped case folder. All commands are logged with UTC
# start/end + exit code, and the whole case is hashed (SHA256SUMS) at the end. xgs_analyzer.py
# (Python 3.8+, standard library only) then checks the case for hidden processes and modules,
# backdoors, persistence, changed files, known-bad indicators and missing security fixes, and
# writes analysis/ (report.html, findings.txt/json, timeline.csv).
#
# Requires Linux with GNU coreutils/findutils/grep. The disk modes need root for read-only mounts;
# they run in a mount namespace of their own, so nothing stays mounted afterwards.
#
set -uo pipefail
umask 077

SCRIPT_VERSION="1.0.0"

# ----------------------------------------------------------------- defaults
CASE_ID=""
EXAMINER="${SUDO_USER:-${USER:-unknown}}"
OUTROOT="$PWD/cases"
OUT_GIVEN=0
MODE=""                   # live | disk | root | import
HOST=""; CONSOLE=""; ROOTDIR=""; IMPORT=""; USB=0; USB_SRC=""
declare -a IMAGES=() SESSION_ARGS=() EXTRA_IOCS=() IOC_DIRS=() YARA_RULES=() FAILED=() PHASES=()
RAW_DISK=0
AUTO_INSTALL=0
SKIP_VERIFY=0
CARVE=1
CLAM=1
ARCHIVE=0
LOCK=1
USE_BUILTIN_YARA=1
SKIP_ANALYSIS=0
BUNDLED_IOCS=1
BASELINE=""
CASE_NOTE=""
WORKROOT=""
IN_NS=0
FINALIZED=0
RESULT=0
MAINLOG=/dev/null
CMDLOG=/dev/null
WORK=""
STICK_DEV=""
CLAM_PID=""
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
ANALYZER="$SCRIPT_DIR/xgs_analyzer.py"
SESSION="$SCRIPT_DIR/xgs_session.py"
DISK="$SCRIPT_DIR/xgs_disk.py"
UNPACK="$SCRIPT_DIR/xgs_unpack.py"
COLLECT="$SCRIPT_DIR/xgs_collect.sh"
BUILTIN_YARA="$SCRIPT_DIR/rules/xgs_threats.yar"
BUILTIN_IOCS="$SCRIPT_DIR/iocs/xgs_threats.stix2"

usage() {
  cat <<'EOF'
Usage: xgs_forensic.sh SOURCE [options]

Source (one of these):
      --host ADDRESS     The running firewall, over SSH. You log in as admin yourself
      --console DEVICE   The running firewall, over its serial console: a device such as
                         /dev/ttyUSB0, or a command in quotes that connects to it
      --usb [DEVICE|DIR] The boot stick after it has copied the disks (default: the stick that
                         is plugged in), or a copy of its evidence folder
      --image FILE       A disk image, raw or .zst (repeat for several disks of one firewall)
      --root DIR         A firewall drive that is already mounted
      --import FILE      Recorded output of xgs_collect.sh

Options for a running firewall:
      --user NAME        SSH user (default: admin)
      --port N           SSH port
      --identity FILE    SSH key file
      --ssh-option OPT   Extra ssh -o option (repeatable)
      --speed N          Serial speed (default 38400)
      --quick            Collect less; default over a console
      --full             Collect everything; default over SSH
      --logs MODE        key | all | none                      (default: key)
      --log-kb N         Newest KiB of each log                (default: 2048, console 64)
      --get PATH         Also copy this file (repeatable)
      --no-pull          Do not copy the files that look suspicious
      --pull-mb N        Most MiB of copied files              (default: 256, console 2)
      --raw-disk NAME    Also copy this disk while the firewall runs (all = every internal disk).
                         For firewalls that cannot be shut down: the boot stick is better evidence
      --manual-menu      Do not pick menu entries; you go to the advanced shell yourself

Options for a disk copy:
      --skip-verify      Do not compare the images with the hashes taken when they were made
      --no-carve         Do not recover deleted files from free space
      --work DIR         Folder for unpacked images (default: /var/tmp)

Case and analysis:
  -c, --case ID          Case ID (default: xgs_<UTC timestamp>)
  -e, --examiner NAME    Examiner name recorded in case_info.txt
  -o, --out DIR          Output root (default: asks interactively; ./cases if non-interactive)
  -i, --ioc FILE         Extra indicator file: STIX2, or text with one value per line (repeatable)
      --ioc-dir DIR      Load every *.stix2 directly inside DIR (repeatable)
  -y, --yara PATH        Extra YARA rules file or directory (repeatable)
      --no-builtin-yara  Do not use rules/xgs_threats.yar
      --no-bundled-iocs  Do not use iocs/xgs_threats.stix2
      --no-clamav        Do not run ClamAV
      --skip-analysis    Do not run xgs_analyzer.py at the end
      --baseline PATH    Earlier case of this firewall, or a case of a clean firewall with the same
                         version: the analysis lists the differences
      --note TEXT        Free-text note recorded in case_info.txt (authority, reason...)
      --archive          Create <case>.tar.gz + .sha256 next to the case folder
      --no-lock          Do not chmod -R a-w the case folder at the end
      --auto-install     Install missing tools without asking (apt packages)
  -h, --help             Show this help

Exit status: 0 complete, 3 partly complete, 1 failed, 2 wrong usage.
EOF
}

# ------------------------------------------------------------ arg parsing
ORIG_ARGS=("$@")
set_mode() { [ -z "$MODE" ] || [ "$MODE" = "$1" ] || { echo "choose one source, not both --$2 and another" >&2; exit 2; }; MODE="$1"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --host)               set_mode live host; HOST="${2:?}"; shift 2 ;;
    --console)            set_mode live console; CONSOLE="${2:?}"; shift 2 ;;
    --usb)                set_mode disk usb; USB=1; shift
                          case "${1:-}" in ''|-*) ;; *) USB_SRC="$1"; shift ;; esac ;;
    --image)              set_mode disk image; IMAGES+=("${2:?}"); shift 2 ;;
    --root)               set_mode root root; ROOTDIR="${2:?}"; shift 2 ;;
    --import)             set_mode import import; IMPORT="${2:?}"; shift 2 ;;
    --user|--port|--identity|--ssh-option|--speed|--logs|--log-kb|--get|--pull-mb)
                          SESSION_ARGS+=("$1" "${2:?}"); shift 2 ;;
    --raw-disk)           SESSION_ARGS+=("$1" "${2:?}"); RAW_DISK=1; shift 2 ;;
    --quick|--full)       SESSION_ARGS+=(--mode "${1#--}"); shift ;;
    --no-pull|--manual-menu) SESSION_ARGS+=("$1"); shift ;;
    --skip-verify)        SKIP_VERIFY=1; shift ;;
    --no-carve)           CARVE=0; shift ;;
    --work)               WORKROOT="${2:?}"; shift 2 ;;
    -c|--case)            CASE_ID="${2:?}"; shift 2 ;;
    -e|--examiner)        EXAMINER="${2:?}"; shift 2 ;;
    -o|--out)             OUTROOT="${2:?}"; OUT_GIVEN=1; shift 2 ;;
    -i|--ioc)             EXTRA_IOCS+=("${2:?}"); shift 2 ;;
    --ioc-dir)            IOC_DIRS+=("${2:?}"); shift 2 ;;
    -y|--yara)            YARA_RULES+=("${2:?}"); shift 2 ;;
    --no-builtin-yara)    USE_BUILTIN_YARA=0; shift ;;
    --no-bundled-iocs)    BUNDLED_IOCS=0; shift ;;
    --no-clamav)          CLAM=0; shift ;;
    --skip-analysis)      SKIP_ANALYSIS=1; shift ;;
    --baseline)           BASELINE="${2:?}"; shift 2 ;;
    --note)               CASE_NOTE="${2?}"; shift 2 ;;
    --archive)            ARCHIVE=1; shift ;;
    --no-lock)            LOCK=0; shift ;;
    --auto-install)       AUTO_INSTALL=1; shift ;;
    --in-namespace)       IN_NS=1; shift ;;      # set by the script itself
    -h|--help)            usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$MODE" ] || { echo "choose a source: --host, --console, --usb, --image, --root or --import" >&2; usage >&2; exit 2; }
[ -z "$HOST" ] || [ -z "$CONSOLE" ] || { echo "choose --host or --console, not both" >&2; exit 2; }
[ "$USB" -eq 0 ] || [ "${#IMAGES[@]}" -eq 0 ] || { echo "choose --usb or --image, not both" >&2; exit 2; }
[ "$MODE" = live ] || [ "${#SESSION_ARGS[@]}" -eq 0 ] || { echo "${SESSION_ARGS[0]} only applies to a running firewall (--host, --console)" >&2; exit 2; }
for f in ${IMAGES[@]+"${IMAGES[@]}"} ${IMPORT:+"$IMPORT"}; do
  [ -f "$f" ] || { echo "not found: $f" >&2; exit 2; }
done
[ -z "$ROOTDIR" ] || [ -d "$ROOTDIR" ] || { echo "--root: not a folder: $ROOTDIR" >&2; exit 2; }
[ -z "$ROOTDIR" ] || [ "$(readlink -f "$ROOTDIR")" != / ] || { echo "--root: this is the workstation's own system" >&2; exit 2; }
if [ -n "$BASELINE" ]; then
  [ -e "$BASELINE" ] || { echo "--baseline: not found: $BASELINE" >&2; exit 2; }
  BASELINE="$(readlink -f "$BASELINE")"
fi
case "$CASE_NOTE" in *[[:cntrl:]]*) echo "--note: control characters are not allowed" >&2; exit 2 ;; esac
for r in ${YARA_RULES[@]+"${YARA_RULES[@]}"}; do
  [ -e "$r" ] || { echo "--yara: not found: $r" >&2; exit 2; }
done
for d in ${IOC_DIRS[@]+"${IOC_DIRS[@]}"}; do
  [ -d "$d" ] || { echo "--ioc-dir: not a folder: $d" >&2; exit 2; }
  mapfile -t _found < <(find "$d" -maxdepth 1 -type f -name '*.stix2' 2>/dev/null | LC_ALL=C sort)
  [ "${#_found[@]}" -gt 0 ] || { echo "--ioc-dir: no .stix2 files directly inside: $d" >&2; exit 2; }
  EXTRA_IOCS+=("${_found[@]}")
done
for f in ${EXTRA_IOCS[@]+"${EXTRA_IOCS[@]}"}; do
  [ -f "$f" ] || { echo "--ioc: not found: $f" >&2; exit 2; }
done

# ---------------------------------------------------------------- helpers
ts()   { date -u +%Y-%m-%dT%H:%M:%SZ; }
have() { command -v "$1" >/dev/null 2>&1; }
log()  { local lvl="$1"; shift; printf '%s [%s] %s\n' "$(ts)" "$lvl" "$*" | tee -a "$MAINLOG" >&2; }
phase() { PHASES+=("$1"); log INFO "=== $1 ==="; }
fail() { log ERROR "$*"; RESULT=1; exit 1; }

# ------------------------------------------- disk modes: root, and mounts of their own
if [ "$MODE" = disk ] && [ "$IN_NS" -eq 0 ]; then
  if [ "$(id -u)" -ne 0 ]; then
    have sudo || { echo "The disk modes need root to mount the copy read-only." >&2; exit 1; }
    echo "The disk copy is mounted read-only, which needs root: continuing with sudo." >&2
    exec sudo -- bash "$SCRIPT_PATH" "${ORIG_ARGS[@]}"
  fi
  exec unshare -m --propagation private -- bash "$SCRIPT_PATH" "${ORIG_ARGS[@]}" --in-namespace
fi

INVOKER_HOME=""
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
  INVOKER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
fi

# logged LABEL CMD... : run a command on the terminal and log it with UTC times and exit code
logged() {
  local label="$1" start rc; shift
  start=$(ts)
  "$@"
  rc=$?
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  if [ "$rc" -ne 0 ]; then FAILED+=("$label (rc=$rc)"); log WARN "$label ended with status $rc"; fi
  return "$rc"
}
# logged_to LABEL OUTFILE CMD... : the same, with stdout saved to OUTFILE and shown
logged_to() {
  local label="$1" out="$2" start rc; shift 2
  start=$(ts)
  "$@" 2>&1 </dev/null | tee "$out"
  rc=${PIPESTATUS[0]}
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  if [ "$rc" -ne 0 ]; then FAILED+=("$label (rc=$rc)"); log WARN "$label ended with status $rc"; fi
  return "$rc"
}

# ------------------------------------------------- interactive install helpers
IS_TTY=0
[ -t 0 ] && [ -t 2 ] && IS_TTY=1
ask_yn() {
  local q="$1" a
  if [ "$AUTO_INSTALL" -eq 1 ]; then echo "$q [auto-yes]" >&2; return 0; fi
  [ "$IS_TTY" -eq 1 ] || return 1
  read -r -p "$q [y/N] " a
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}
run_priv() {
  echo "  -> $*" >&2
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}
apt_install() {
  have apt-get || { echo "Automatic install is only supported with apt-get. Install manually: $*" >&2; return 1; }
  run_priv apt-get install -y "$@" && return 0
  ask_yn "Install failed. Run 'apt-get update' and retry?" || return 1
  run_priv apt-get update && run_priv apt-get install -y "$@"
}
require_tool() {   # require_tool TOOL PACKAGE
  have "$1" && return 0
  ask_yn "'$1' is not installed. Install the package $2?" && apt_install "$2"
  have "$1" || { echo "ERROR: required tool not found: $1 (package $2)" >&2; exit 1; }
}

expand_path() {
  local p="$1" h="${INVOKER_HOME:-$HOME}"
  case "$p" in \~) p="$h" ;; \~/*) p="$h/${p#\~/}" ;; esac
  realpath -m -- "$p"
}
ensure_dir() {
  local d="$1" new="$1" parent
  if [ -e "$d" ]; then
    [ -d "$d" ] && [ -w "$d" ] && return 0
    echo "Not a writable directory: $d" >&2; return 1
  fi
  parent="$(dirname "$new")"
  while [ ! -e "$parent" ] && [ "$parent" != "/" ]; do new="$parent"; parent="$(dirname "$new")"; done
  mkdir -p "$d" 2>/dev/null || { echo "Cannot create directory: $d (check permissions)" >&2; return 1; }
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ]; then
    chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$new" 2>/dev/null
  fi
  [ -w "$d" ] || { echo "Directory not writable: $d" >&2; return 1; }
}
# The toolkit can be started from the boot stick, but nothing should be written to that evidence.
on_stick() {
  local p; p="$(expand_path "$1")"
  while [ ! -e "$p" ]; do p="$(dirname "$p")"; done
  [ "$(findmnt -nro LABEL -T "$p" 2>/dev/null)" = XGSDATA ]
}
choose_outroot() {
  local ans
  [ "$OUT_GIVEN" -eq 1 ] || ! on_stick "$OUTROOT" || OUTROOT="${INVOKER_HOME:-$HOME}/cases"
  if [ "$OUT_GIVEN" -eq 0 ] && [ "$IS_TTY" -eq 1 ]; then
    while :; do
      read -r -e -i "$OUTROOT" -p "Save location for case output (created if missing): " ans
      [ -n "$ans" ] || ans="$OUTROOT"
      if on_stick "$ans"; then echo "  That is on the boot stick. Choose a folder on this computer." >&2; continue; fi
      ans="$(expand_path "$ans")"
      if ensure_dir "$ans"; then OUTROOT="$ans"; break; fi
      echo "  Try another location." >&2
    done
  else
    OUTROOT="$(expand_path "$OUTROOT")"
    ! on_stick "$OUTROOT" || { echo "ERROR: $OUTROOT is on the boot stick. Choose a folder on this computer with --out" >&2; exit 1; }
    ensure_dir "$OUTROOT" || { echo "ERROR: cannot use output location: $OUTROOT" >&2; exit 1; }
  fi
}

# ------------------------------------------- requirements (no case folder yet)
require_tool python3 python3
python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo "ERROR: Python 3.8 or newer is needed" >&2; exit 1; }
for f in "$ANALYZER" "$SESSION" "$DISK" "$UNPACK" "$COLLECT"; do
  [ -f "$f" ] || { echo "ERROR: part of the toolkit is missing: $f" >&2; exit 1; }
done
[ -z "$HOST" ] || require_tool ssh openssh-client
if [ "$MODE" = disk ]; then
  for t in mount:mount dumpe2fs:e2fsprogs debugfs:e2fsprogs blkid:util-linux findmnt:util-linux; do require_tool "${t%%:*}" "${t#*:}"; done
fi
missing=()
{ have yara || [ "$USE_BUILTIN_YARA$((${#YARA_RULES[@]} > 0))" = 00 ]; } || missing+=(yara)
have clamscan || [ "$CLAM" -eq 0 ] || missing+=(clamav)
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Optional tools not installed: ${missing[*]}" >&2
  if ask_yn "Install them now?"; then apt_install "${missing[@]}" || echo "Install failed; continuing without them." >&2; fi
fi
choose_outroot

# --------------------------------------------------------------- the stick
stop() { echo "ERROR: $*" >&2; exit 1; }
EVIDENCE=""
if [ -n "$WORKROOT" ]; then ensure_dir "$(expand_path "$WORKROOT")" || exit 1; WORKROOT="$(expand_path "$WORKROOT")"; fi
WORK="$(mktemp -d "${WORKROOT:-/var/tmp}/xgs_work.XXXXXX")" || exit 1
# The mounts below $WORK are read-only and end with this script's mount namespace. They are taken
# off first all the same, so that nothing but empty folders and unpacked copies is left to delete.
clean_work() {
  [ -n "$WORK" ] && [ -d "$WORK" ] || return 0
  if [ "$IN_NS" -eq 1 ]; then
    findmnt -rno TARGET | grep -F -- "$WORK/" | LC_ALL=C sort -r | while IFS= read -r m; do umount -l -- "$m" 2>/dev/null; done
  fi
  rm -rf --one-file-system -- "$WORK" 2>/dev/null
  [ -z "$STICK_DEV" ] || blockdev --setrw "$STICK_DEV" 2>/dev/null     # as it was before
}
trap clean_work EXIT
if [ "$USB" -eq 1 ]; then
  if [ -z "$USB_SRC" ]; then
    mapfile -t sticks < <(blkid -c /dev/null -t LABEL=XGSDATA -o device)
    case "${#sticks[@]}" in
      0) stop "no boot stick found (no partition named XGSDATA). Plug it in, or give its device or folder: --usb /dev/sdX2" ;;
      1) USB_SRC="${sticks[0]}" ;;
      *) stop "more than one stick found: ${sticks[*]}. Choose one: --usb ${sticks[0]}" ;;
    esac
  fi
  if [ -b "$USB_SRC" ]; then
    if [ "$(lsblk -dno TYPE -- "$USB_SRC" 2>/dev/null)" = disk ]; then
      USB_SRC="$(lsblk -lnpo NAME,LABEL -- "$USB_SRC" | awk '$2 == "XGSDATA" { print $1 }')"
      [ -n "$USB_SRC" ] || stop "this disk has no partition named XGSDATA"
    fi
    at="$(findmnt -nlo TARGET -S "$USB_SRC" | head -n 1)"
    if [ -n "$at" ]; then
      echo "The stick is already mounted at $at, perhaps writable. It is only read from here on." >&2
      USB_SRC="$at"
    else
      [ "$(blockdev --getro "$USB_SRC" 2>/dev/null)" != 0 ] || { blockdev --setro "$USB_SRC" && STICK_DEV="$USB_SRC"; }
      mkdir "$WORK/stick"
      mount -t ext4 -o ro,noload,nosuid,nodev,noexec "$USB_SRC" "$WORK/stick" || stop "cannot mount $USB_SRC"
      USB_SRC="$WORK/stick"
    fi
  fi
  [ -d "$USB_SRC" ] || stop "not a device or folder: $USB_SRC"
  if [ -f "$USB_SRC/evidence.txt" ]; then
    EVIDENCE="$(readlink -f "$USB_SRC")"
  else
    mapfile -t found < <(find "$USB_SRC" -mindepth 2 -maxdepth 3 -name evidence.txt -printf '%T@ %h\n' 2>/dev/null | sort -rn | cut -d' ' -f2-)
    [ "${#found[@]}" -gt 0 ] || stop "no evidence on this stick: it has not copied a firewall yet"
    EVIDENCE="${found[0]}"
    if [ "${#found[@]}" -gt 1 ]; then
      echo "This stick holds ${#found[@]} copies:" >&2
      for i in "${!found[@]}"; do printf '  %d) %s\n' "$((i + 1))" "$(basename "${found[$i]}")" >&2; done
      n=1
      [ "$IS_TTY" -eq 0 ] || read -r -p "Which one? [1 = newest] " n
      case "$n" in ''|*[!0-9]*) n=1 ;; esac
      { [ "$n" -ge 1 ] && [ "$n" -le "${#found[@]}" ]; } || stop "no such entry"
      EVIDENCE="${found[$((n - 1))]}"
    fi
  fi
  while IFS= read -r f; do IMAGES+=("$f"); done < <(find "$EVIDENCE" -maxdepth 1 -type f \( -name '*.img' -o -name '*.img.zst' \) | LC_ALL=C sort)
  [ "${#IMAGES[@]}" -gt 0 ] || stop "no disk image in $EVIDENCE"
  echo "Evidence: $EVIDENCE" >&2
fi
for f in ${IMAGES[@]+"${IMAGES[@]}"}; do case "$f" in *.zst) require_tool zstd zstd ;; esac; done

# --------------------------------------------------------------- case dir
[ -n "$CASE_ID" ] || CASE_ID="xgs_$(date -u +%Y%m%dT%H%M%SZ)"
CASE_ID="${CASE_ID//[^A-Za-z0-9._-]/_}"
CASE="$OUTROOT/${CASE_ID}"
[ ! -e "$CASE" ] || { echo "case folder already exists: $CASE" >&2; exit 1; }
mkdir -p "$CASE"/{logs,raw,collected,iocs,scans} || { echo "cannot create $CASE" >&2; exit 1; }
CASE="$(cd "$CASE" && pwd)"
MAINLOG="$CASE/logs/main.log"
CMDLOG="$CASE/logs/commands.tsv"
printf 'start_utc\tend_utc\trc\tlabel\tcommand\n' >"$CMDLOG"

# ------------------------------------------------------------- finalizing
summarize_findings() {
  SKIP_ANALYSIS="$SKIP_ANALYSIS" python3 -I - "$CASE" >"$CASE/FINDINGS.txt" 2>&1 <<'PY'
import json, os, sys
case = sys.argv[1]
print("Analysis (analysis/report.html, analysis/findings.txt)")
print("-" * 60)
fj = os.path.join(case, "analysis", "findings.json")
if os.path.isfile(fj):
    res = json.load(open(fj, encoding="utf-8"))
    c = res.get("counts", {})
    print("VERDICT: %s" % res.get("verdict", "?"))
    print("counts:  " + " ".join("%s=%s" % (k, c.get(k, 0)) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")))
    for f in [f for f in res.get("findings", []) if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")][:80]:
        print("  [%s] %s" % (f.get("severity"), f.get("title")))
    gaps = [cv for cv in res.get("coverage", []) if cv.get("status") in ("missing", "partial")]
    if gaps:
        print("not or only partly examined: %d area(s), listed in analysis/findings.txt" % len(gaps))
    if res.get("errors"):
        print("ATTENTION\tthe analyzer hit %d internal error(s); those checks are incomplete" % len(res["errors"]))
elif os.environ.get("SKIP_ANALYSIS") == "1":
    print("not run (--skip-analysis); run later:  python3 xgs_analyzer.py analyze <case> --out <folder outside the case>")
else:
    print("ATTENTION\tanalysis/findings.json missing: the analyzer did not run or failed (see logs/analyzer.log)")
print()
scans = os.path.join(case, "scans")
for name in sorted(os.listdir(scans)) if os.path.isdir(scans) else []:
    p = os.path.join(scans, name)
    if name.endswith(".err"):
        print("ATTENTION\tscans/%s\tthe scanner wrote messages; it may not have read everything" % name)
    elif name.startswith("yara_"):
        lines = open(p, errors="replace").read().splitlines()
        print("scans/%s\t%d YARA match(es)" % (name, sum(1 for x in lines if x.strip() and not x.startswith("0x"))))
    elif name == "clamav.txt":
        print("scans/%s\t%d ClamAV detection(s)" % (name, sum(1 for x in open(p, errors="replace") if x.rstrip().endswith(" FOUND"))))
PY
}

write_report() {
  {
    echo "xgs_forensic.sh $SCRIPT_VERSION"
    echo "case:       $CASE_ID"
    echo "examiner:   $EXAMINER"
    echo "source:     $SOURCE_TEXT"
    echo "finished:   $(ts)"
    echo
    echo "Phases:"
    printf '  - %s\n' "${PHASES[@]}"
    echo
    echo "Failed/non-zero commands: ${#FAILED[@]}"
    [ "${#FAILED[@]}" -eq 0 ] || printf '  - %s\n' "${FAILED[@]:0:200}"
    echo
    echo "Findings summary: FINDINGS.txt"
    [ ! -f "$CASE/analysis/report.html" ] || echo "Analysis report:  analysis/report.html (also findings.txt, findings.json, timeline.csv)"
    echo "Command log:      logs/commands.tsv"
    echo "Verify integrity: (cd '$CASE' && sha256sum -c SHA256SUMS)"
    echo "                  or: python3 '$ANALYZER' verify '$CASE'   (also checks the manifest anchor)"
    echo "Manifest anchor:  $(basename "$CASE").manifest.sha256, saved next to the case folder (a copy of SHA256SUMS's own digest)"
  } >"$CASE/REPORT.txt"
}

# write_manifest : hash every file in the case folder into SHA256SUMS and check that no file was
# left out. Nothing may be written inside $CASE after this runs. The manifest's own digest is also
# saved next to the case folder: a copy kept outside is what lets a later reader tell whether
# SHA256SUMS itself was rewritten.
write_manifest() {
  local files listed
  ( set -o pipefail; cd "$CASE" && find . -type f ! -path ./SHA256SUMS -print0 \
      | xargs -0 -r -n 64 -P 4 sha256sum | LC_ALL=C sort -k2 >SHA256SUMS ) \
    || echo "WARNING: hashing reported errors; SHA256SUMS may be incomplete" >&2
  files="$(cd "$CASE" && find . -type f ! -path ./SHA256SUMS -print0 | tr -cd '\0' | wc -c)"
  listed="$(wc -l <"$CASE/SHA256SUMS")"
  if [ "$files" -eq "$listed" ]; then
    echo "manifest: $listed files hashed, none missing" >&2
  else
    echo "WARNING: SHA256SUMS lists $listed of $files files; it is incomplete" >&2
  fi
  printf '%s  %s\n' "$(sha256sum "$CASE/SHA256SUMS" | cut -d' ' -f1)" "$(basename "$CASE")/SHA256SUMS" \
    >"$CASE.manifest.sha256" 2>/dev/null || echo "WARNING: could not write $CASE.manifest.sha256" >&2
}

finalize() {
  [ "$FINALIZED" -eq 0 ] || return 0
  FINALIZED=1
  [ -z "$CLAM_PID" ] || kill "$CLAM_PID" 2>/dev/null
  if [ -d "$CASE" ]; then
    log INFO "finalizing: findings, report, manifest"
    summarize_findings
    write_report
    write_manifest
    # No writes inside $CASE after this point (manifest must stay valid).
    if [ "$ARCHIVE" -eq 1 ]; then
      tar -C "$(dirname "$CASE")" -czf "$CASE.tar.gz" "$(basename "$CASE")" \
        && ( cd "$(dirname "$CASE")" && sha256sum "$(basename "$CASE").tar.gz" >"$(basename "$CASE").tar.gz.sha256" ) \
        && echo "archive: $CASE.tar.gz" >&2
    fi
    if [ -n "${SUDO_UID:-}" ] && [ "$(id -u)" -eq 0 ]; then
      chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$CASE" "$CASE".tar.gz* "$CASE".manifest.sha256 2>/dev/null
    fi
    [ "$LOCK" -eq 0 ] || chmod -R a-w "$CASE" 2>/dev/null
    echo "done. case folder: $CASE" >&2
    echo "manifest sha256: $(sha256sum "$CASE/SHA256SUMS" | cut -d' ' -f1)" >&2
    echo "findings:        $CASE/FINDINGS.txt" >&2
    [ ! -f "$CASE/analysis/report.html" ] || echo "analysis report: $CASE/analysis/report.html" >&2
    if [ "$RAW_DISK" -eq 1 ] && [ -f "$CASE/disk/evidence.txt" ]; then
      echo "Next, analyze the disk copy:  sudo bash '$SCRIPT_PATH' --usb '$CASE/disk'" >&2
    fi
  fi
  clean_work
}
trap finalize EXIT
trap 'log WARN "signal received, finalizing"; RESULT=130; exit 130' INT TERM

# --------------------------------------------------------------- preflight
case "$MODE" in
  live)   SOURCE_TEXT="running firewall at ${HOST:-$CONSOLE}" ;;
  disk)   SOURCE_TEXT="disk copy: ${EVIDENCE:-${IMAGES[*]}}" ;;
  root)   ROOTDIR="$(readlink -f "$ROOTDIR")"; SOURCE_TEXT="mounted drive at $ROOTDIR" ;;
  import) SOURCE_TEXT="recorded session $(readlink -f "$IMPORT")" ;;
esac
phase "preflight"
have yara     || log INFO "optional: yara not installed"
have clamscan || log INFO "optional: clamscan not installed"
{
  echo "script_version: $SCRIPT_VERSION"
  echo "mode:           $MODE"
  echo "source:         $SOURCE_TEXT"
  echo "host_utc:       $(ts)"
  echo "host_tz:        $(date +%Z) ($(date +%z))"
  echo "host_uname:     $(uname -a)"
  echo "examiner:       $EXAMINER"
  echo "case:           $CASE_ID"
  if [ -n "$EVIDENCE" ]; then
    python3 -I "$DISK" info "$EVIDENCE" | sed -e 's/^started_utc:/acquired_utc:/' -e 's/^status:/copy_status:/' -e 's/^method:/copy_method:/'
  fi
  echo "yara:           $(have yara && yara --version 2>&1 | head -1 || echo none)"
  echo "clamscan:       $(have clamscan && clamscan --version 2>&1 | head -1 || echo none)"
  echo "options:        builtin_yara=$USE_BUILTIN_YARA clamav=$CLAM analysis=$((1 - SKIP_ANALYSIS)) bundled_iocs=$BUNDLED_IOCS carve=$CARVE verify=$((1 - SKIP_VERIFY))"
  echo "script_sha256:  $(sha256sum "$SCRIPT_PATH" | cut -d' ' -f1)"
  echo "collector_sha256: $(sha256sum "$COLLECT" | cut -d' ' -f1)"
  echo "analyzer:       $(python3 -I "$ANALYZER" version 2>&1 | head -1)"
  [ "$USE_BUILTIN_YARA" -eq 0 ] || echo "builtin_yara_sha256: $(sha256sum "$BUILTIN_YARA" | cut -d' ' -f1)"
  [ -z "$BASELINE" ] || echo "baseline:       $BASELINE"
  [ -z "$CASE_NOTE" ] || echo "note:           $CASE_NOTE"
} >"$CASE/case_info.txt"

declare -a IOCARGS=()
n=0
for f in ${EXTRA_IOCS[@]+"${EXTRA_IOCS[@]}"}; do      # copied, so the case shows what it was checked against
  n=$((n + 1)); b="$(basename "$f")"
  t="$CASE/iocs/$b"; [ ! -e "$t" ] || t="$CASE/iocs/${n}_$b"
  cp -- "$f" "$t" && IOCARGS+=(--ioc "$t")
done
[ "$BUNDLED_IOCS" -eq 0 ] || IOCARGS+=(--ioc "$BUILTIN_IOCS")

# ------------------------------------------------------------ getting the evidence
declare -a SCAN=()
TREE=""         # the firewall's file system as a folder on this machine
offline_collect() {   # offline_collect TREE [recording to add]
  local start rc nonce
  nonce="$(head -c 12 /dev/urandom | od -An -v -tx1 | tr -d ' \n')"
  log INFO "reading the firewall's files (list, hashes, accounts, start scripts, logs)"
  start=$(ts)
  XC_ROOT="$1" XC_MODE=full XC_LOGS=all XC_LOG_KB=65536 XC_MAX_FILES=2000000 XC_NONCE="$nonce" sh "$COLLECT" 2>/dev/null </dev/null >"$CASE/raw/disk_collect.txt"
  rc=$?
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" collect "XC_ROOT=$1 sh $COLLECT" >>"$CMDLOG"
  unpack_into_case ${2:+"$2"} "$CASE/raw/disk_collect.txt"
}
unpack_into_case() {   # recordings...
  python3 -I - "$SCRIPT_DIR" "$CASE/collected" "$@" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from xgs_unpack import unpack
store, finished = unpack(sys.argv[3:], sys.argv[2])
if finished is None:
    sys.exit("no collector output found")
print("  %d sections, %d damaged, %d incomplete%s" % (len(store.rows), store.count("DAMAGED"), store.count("incomplete"), "" if finished else ", ended early"), file=sys.stderr)
sys.exit(0 if finished else 3)
PY
}

case "$MODE" in
  live)
    phase "collection from the running firewall"
    if [ -n "$HOST" ]; then SARGS=(--host "$HOST"); else SARGS=(--console "$CONSOLE"); fi
    logged session python3 -I "$SESSION" --case "$CASE" "${SARGS[@]}" ${SESSION_ARGS[@]+"${SESSION_ARGS[@]}"} ${IOCARGS[@]+"${IOCARGS[@]}"}
    case $? in
      0) ;;
      3) RESULT=3; log WARN "the collection is not complete; continuing with what arrived" ;;
      *) fail "nothing was collected from the firewall" ;;
    esac
    SCAN+=("$CASE/pulled") ;;
  disk)
    phase "evidence check"
    mkdir -p "$CASE/disk"
    if [ -n "$EVIDENCE" ]; then
      cp -- "$EVIDENCE/evidence.txt" "$CASE/disk/evidence.txt"
      for f in imager.log SHA256SUMS stick_dmesg.txt; do [ ! -f "$EVIDENCE/$f" ] || cp -- "$EVIDENCE/$f" "$CASE/disk/stick_$f"; done
      for f in "$EVIDENCE"/*.dc3dd.log; do [ ! -f "$f" ] || cp -- "$f" "$CASE/disk/"; done
      [ ! -d "$EVIDENCE/firmware" ] || cp -r --no-preserve=mode,ownership -- "$EVIDENCE/firmware" "$CASE/firmware"
      grep -q '^status: complete' "$EVIDENCE/evidence.txt" || { RESULT=3; log WARN "the disk copy was not complete (see disk/evidence.txt)"; }
      if [ "$SKIP_VERIFY" -eq 0 ]; then
        logged_to verify_images "$CASE/disk/verify.txt" python3 -I "$DISK" verify "$EVIDENCE" || { RESULT=3; log WARN "an image does not match its hash: do not rely on this copy"; }
      fi
    else
      for f in "${IMAGES[@]}"; do
        [ "$SKIP_VERIFY" -eq 1 ] || { log INFO "hashing $f"; sha256sum -- "$(readlink -f "$f")" >>"$CASE/disk/image_sha256.txt"; }
      done
    fi
    phase "partitions"
    logged_to prepare "$CASE/logs/disk_prepare.log" python3 -I "$DISK" prepare --case "$CASE" --mnt "$WORK/mnt" --work "$WORK" \
      ${EVIDENCE:+--evidence "$EVIDENCE"} "${IMAGES[@]}"
    case $? in 0) ;; 3) RESULT=3 ;; *) fail "the disk copy could not be opened" ;; esac
    TREE="$WORK/mnt/root"
    phase "files on the disk"
    HW=""; if [ -n "$EVIDENCE" ] && [ -s "$EVIDENCE/hardware.txt" ]; then cp -- "$EVIDENCE/hardware.txt" "$CASE/raw/hardware.txt"; HW="$CASE/raw/hardware.txt"; fi
    offline_collect "$TREE" "$HW" || RESULT=3
    phase "free space and deleted files"
    CARGS=(); [ "$CARVE" -eq 1 ] || CARGS=(--no-carve)
    logged_to raw_search "$CASE/logs/disk_search.log" python3 -I "$DISK" search --case "$CASE" --work "$WORK" ${CARGS[@]+"${CARGS[@]}"} ${IOCARGS[@]+"${IOCARGS[@]}"} || RESULT=3
    logged_to pull "$CASE/logs/disk_pull.log" python3 -I "$DISK" pull --case "$CASE" --root "$TREE" ${IOCARGS[@]+"${IOCARGS[@]}"}
    SCAN+=("$TREE" "$CASE/carved") ;;
  root)
    phase "files on the mounted drive"
    [ "$(id -u)" -eq 0 ] || log WARN "not running as root: files only root can read are missing"
    TREE="$ROOTDIR"
    offline_collect "$TREE" || RESULT=3
    logged_to pull "$CASE/logs/disk_pull.log" python3 -I "$DISK" pull --case "$CASE" --root "$TREE" ${IOCARGS[@]+"${IOCARGS[@]}"}
    SCAN+=("$TREE") ;;
  import)
    phase "recorded session"
    cp -- "$IMPORT" "$CASE/raw/session_output.log" || fail "cannot copy $IMPORT"
    unpack_into_case "$CASE/raw/session_output.log"
    case $? in 0) ;; 3) RESULT=3 ;; *) fail "no collector output in $IMPORT" ;; esac ;;
esac

# --------------------------------------------------------------- scanning
SC="$CASE/scans"
# scanner output names files by their place on the firewall, or in the case
sed_quote() { printf '%s' "$1" | sed 's/[][\\.*^$|]/\\&/g'; }
RE_TREE="$(sed_quote "${TREE:-/nonexistent}")"; RE_CASE="$(sed_quote "$CASE")"
strip_paths() { sed -e "s|$RE_TREE/|/|g" -e "s|$RE_CASE/||g"; }
declare -a ALL_YARA=() TARGETS=()
for t in ${SCAN[@]+"${SCAN[@]}"}; do [ -d "$t" ] && [ -n "$(ls -A "$t")" ] && TARGETS+=("$t"); done
if [ "$USE_BUILTIN_YARA" -eq 1 ]; then
  if [ -f "$BUILTIN_YARA" ]; then ALL_YARA+=("$BUILTIN_YARA"); else log WARN "bundled YARA rules not found: $BUILTIN_YARA"; fi
fi
ALL_YARA+=(${YARA_RULES[@]+"${YARA_RULES[@]}"})
if [ "${#TARGETS[@]}" -gt 0 ]; then
  phase "malware scan"
  if [ "${#ALL_YARA[@]}" -gt 0 ] && have yara; then
    YOPT=(-w -r -s); yhelp="$(yara --help 2>&1)"
    case "$yhelp" in *--skip-larger*) YOPT+=(-z 104857600) ;; esac
    # links on the firewall's disk can lead to the workstation's own files
    case "$yhelp" in *--no-follow-symlinks*) YOPT+=(-N) ;; esac
    declare -A YARA_NAMES=()
    for r in "${ALL_YARA[@]}"; do
      name="$(basename "$r")"; name="${name//[^A-Za-z0-9._-]/_}"
      [ -z "${YARA_NAMES[$name]:-}" ] || name="${name}_${#YARA_NAMES[@]}"
      YARA_NAMES[$name]=1
      : >"$SC/yara_${name}.txt"
      mapfile -t RFILES < <( if [ -d "$r" ]; then find "$r" -type f \( -name '*.yar' -o -name '*.yara' \) | LC_ALL=C sort; else printf '%s\n' "$r"; fi )
      [ "${#RFILES[@]}" -gt 0 ] || echo "no *.yar/*.yara files in $r" >>"$SC/yara_${name}.err"
      for rf in ${RFILES[@]+"${RFILES[@]}"}; do
        for t in "${TARGETS[@]}"; do
          ystart="$(ts)"
          yara "${YOPT[@]}" "$rf" "$t" 2>>"$SC/yara_${name}.err" | strip_paths >>"$SC/yara_${name}.txt"; yrc=${PIPESTATUS[0]}
          printf '%s\t%s\trc=%s\t%s\t%s\n' "$ystart" "$(ts)" "$yrc" "yara:$name" "$(printf '%q ' yara "${YOPT[@]}" "$rf" "$t")" >>"$CMDLOG"
          [ "$yrc" -eq 0 ] || FAILED+=("yara:$name (rc=$yrc)")
        done
      done
      # files that are links to devices or lead nowhere give messages that do not matter
      [ ! -f "$SC/yara_${name}.err" ] || sed -i -e '/could not open file/d' -e '/^error scanning .*: could not open/d' "$SC/yara_${name}.err"
      [ -s "$SC/yara_${name}.err" ] || rm -f "$SC/yara_${name}.err"
      log INFO "yara $name: $(grep -vc '^0x' "$SC/yara_${name}.txt") match(es)$( [ ! -s "$SC/yara_${name}.err" ] || echo "; MESSAGES in scans/yara_${name}.err")"
    done
  elif [ "${#YARA_RULES[@]}" -gt 0 ]; then
    log WARN "--yara given but yara is not installed"
  fi
  if [ "$CLAM" -eq 1 ] && have clamscan; then
    log INFO "ClamAV is scanning (can take long on a whole disk; --no-clamav skips it)"
    cstart="$(ts)"
    clamscan -r --infected --no-summary --max-filesize=100M --max-scansize=400M --cross-fs=yes "${TARGETS[@]}" >"$WORK/clam.txt" 2>"$SC/clamav.err" &
    CLAM_PID=$!
    c=0
    while kill -0 "$CLAM_PID" 2>/dev/null; do sleep 1; c=$((c + 1)); [ $((c % 120)) -ne 0 ] || log INFO "  ClamAV still scanning ($((c / 60)) min)"; done
    wait "$CLAM_PID"; crc=$?; CLAM_PID=""
    printf '%s\t%s\trc=%s\t%s\t%s\n' "$cstart" "$(ts)" "$crc" clamscan "$(printf '%q ' clamscan -r "${TARGETS[@]}")" >>"$CMDLOG"
    if [ "$crc" -le 1 ]; then       # 1 means that something was found
      strip_paths <"$WORK/clam.txt" >"$SC/clamav.txt"
      log INFO "ClamAV: $(grep -c ' FOUND$' "$SC/clamav.txt") detection(s)"
    else
      FAILED+=("clamscan (rc=$crc)"); echo "clamscan ended with status $crc" >>"$SC/clamav.err"
      log WARN "ClamAV did not finish (see scans/clamav.err). If it has no signatures yet, run: sudo freshclam"
    fi
    [ -s "$SC/clamav.err" ] || rm -f "$SC/clamav.err"
  fi
fi

# --------------------------------------------------------------- analysis
if [ "$SKIP_ANALYSIS" -eq 0 ]; then
  phase "analysis"
  AARGS=(analyze "$CASE" --out "$CASE/analysis")
  [ -z "$BASELINE" ] || AARGS+=(--baseline "$BASELINE")
  [ "$BUNDLED_IOCS" -eq 1 ] || AARGS+=(--no-bundled-iocs)
  logged_to analyzer "$CASE/logs/analyzer.log" python3 -I "$ANALYZER" "${AARGS[@]}" || RESULT=3
fi

phase "complete"
exit "$RESULT"
