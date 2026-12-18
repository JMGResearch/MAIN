#!/usr/bin/env bash
#
# android_forensic.sh - Android acquisition + analysis orchestrator (Linux)
#
# Wraps: adb, androidqf, mvt-android (+ optional yara, clamscan, aapt/aapt2,
# apksigner). Every output is written under one timestamped case folder that is
# created automatically. All commands are logged with UTC start/end + exit code,
# and the whole case is hashed (SHA256SUMS) at the end.
#
# After acquisition, forensic_analyzer.py (next to this script, Python 3.8+
# standard library only) checks the case for backdoors, spyware, stalkerware,
# root/hooking tools and known-bad indicators and writes analysis/ (report.html,
# findings.txt/json, apps.csv, timeline.csv). The YARA rules bundled in
# rules/mobile_threats.yar are used whenever yara is installed.
#
# Only acquisition steps that read from the device are used. Nothing is
# installed on, rooted, or modified on the device. (androidqf and adb backup do
# push/start small helper activity on the device; see their docs.)
#
# Requires Linux with GNU coreutils/findutils/grep (find -print0, sort -z,
# stat -c, readlink -f, xargs -P). No install locations or usernames are
# assumed; tools come from PATH or explicit options.
#
# NOTE: MVT removed "check-adb" (this script was written against MVT 2026.11.30
# and androidqf 1.8.3). Analysis therefore goes through androidqf output,
# bugreport and adb backup, which mvt-android can check.
#
set -uo pipefail
umask 077

SCRIPT_VERSION="2.0.0"

# ----------------------------------------------------------------- defaults
CASE_ID=""
EXAMINER="${SUDO_USER:-${USER:-unknown}}"
SERIAL=""
OUTROOT="$PWD/cases"
APK_MODE="all"            # all | 3p | none
SDCARD_MODE="targeted"    # targeted | full | none
ANDROIDQF_BIN="${ANDROIDQF:-}"
QF_FAST=0
AUTO_INSTALL=0
OUT_GIVEN=0
TOOLS_DIR=""
VT=0
VT_DELAY=16
FORGET_VT=0
OFFLINE=0
SKIP_BUGREPORT=0
SKIP_BACKUP=0
SKIP_QF=0
ARCHIVE=0
LOCK=1
INTRUSION_LOGS=""
BACKUP_TIMEOUT="${BACKUP_TIMEOUT:-3600}"
KNOWN_INSTALLERS_RE="${KNOWN_INSTALLERS_RE:-com\.android\.vending|com\.sec\.android\.app\.samsungapps|com\.amazon\.venezia|com\.huawei\.appmarket|com\.xiaomi\.mipicks|com\.heytap\.market}"
declare -a EXTRA_IOCS=() IOC_DIRS=() YARA_RULES=() EXTRA_PULLS=() FAILED=() PHASES=()
QUIET_FAIL=0
FINALIZED=0
MAINLOG=/dev/null
CMDLOG=/dev/null
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
ANALYZER="$SCRIPT_DIR/forensic_analyzer.py"
BUILTIN_YARA="$SCRIPT_DIR/rules/mobile_threats.yar"
USE_BUILTIN_YARA=1
SKIP_ANALYSIS=0
BUNDLED_IOCS=1
BASELINE=""
CASE_NOTE=""

usage() {
  cat <<'EOF'
Usage: android_forensic.sh [options]

  -c, --case ID          Case ID (default: android_<UTC timestamp>)
  -e, --examiner NAME    Examiner name recorded in case_info.txt
  -s, --serial SERIAL    ADB serial (required if more than one device attached)
  -o, --out DIR          Output root (default: asks interactively; ./cases if non-interactive)
  -i, --ioc FILE         Extra STIX2 IOC file (repeatable)
      --ioc-dir DIR      Load every *.stix2 directly inside DIR as extra IOCs (repeatable)
  -y, --yara PATH        Extra YARA rules file or directory (repeatable). The bundled
                         rules/mobile_threats.yar (RATs, backdoors, hooking/root tools,
                         stalkerware tricks) are used too, unless --no-builtin-yara
      --no-builtin-yara  Do not use the bundled YARA rules
      --apks MODE        all | 3p | none           (default: all)
      --sdcard MODE      targeted | full | none    (default: targeted)
      --pull PATH        Extra remote path to pull (repeatable)
      --androidqf PATH   androidqf binary (default: $ANDROIDQF, then PATH)
      --qf-fast          androidqf fast mode (-fast)
      --vt               VirusTotal lookup of non-system APK file hashes via MVT
                         (SHA-256 only, no uploads). Asks for the API key at a hidden
                         prompt and offers to save it; or uses MVT_VT_API_KEY /
                         VT_API_KEY, or a key saved earlier. Without --vt you are
                         asked once when running in a terminal.
      --vt-delay SECS    Seconds between VirusTotal lookups (default 16; a free key
                         allows 4 per minute, use 0 for a premium key)
      --forget-vt-key    Delete the saved VirusTotal key and exit
      --offline          Do not run "mvt-android download-iocs"
      --intrusion-logs PATH   Also run mvt-android check-intrusion-logs on PATH
      --skip-bugreport   Skip adb bugreport
      --skip-backup      Skip adb backup
      --skip-androidqf   Skip androidqf
      --archive          Create <case>.tar.gz + .sha256 next to the case folder
      --no-lock          Do not chmod -R a-w the case folder at the end
      --skip-analysis    Do not run forensic_analyzer.py on the case at the end
      --baseline PATH    Earlier case (or its analysis/ folder) of the same device: the
                         analysis lists what is new since then (apps, findings, settings)
      --no-bundled-iocs  The analysis uses only the case's IOCs, not extra_iocs/*.stix2
      --note TEXT        Free-text note recorded in case_info.txt (authority, reason...)
      --auto-install     Install missing tools without asking (apt packages, pipx, androidqf)
      --tools-dir DIR    Where to install androidqf if it has to be downloaded
  -h, --help             Show this help

Environment:
  MVT_ANDROID_BACKUP_PASSWORD   password for an encrypted adb backup (MVT reads it)
  BACKUP_TIMEOUT                seconds to wait for adb backup (default 3600)
  ANDROIDQF                     path to the androidqf binary (same as --androidqf)
  UNPACK_MAX_MB, UNPACK_MAX_FILES   limits when unpacking APKs for YARA (default 2048 MiB,
                                50000 files); an APK over either limit is skipped and listed
  UNPACK_TOTAL_MB               total size allowed for all unpacked APKs together (default
                                8192 MiB); once it is used up, later APKs are skipped and listed
  KNOWN_INSTALLERS_RE           regex (ERE) of installer package names treated as app
                                stores when listing sideloaded apps; default covers
                                Play, Galaxy Store, Amazon, Huawei, Xiaomi, Heytap
EOF
}

# ------------------------------------------------------------ arg parsing
while [ $# -gt 0 ]; do
  case "$1" in
    -c|--case)            CASE_ID="${2:?}"; shift 2 ;;
    -e|--examiner)        EXAMINER="${2:?}"; shift 2 ;;
    -s|--serial)          SERIAL="${2:?}"; shift 2 ;;
    -o|--out)             OUTROOT="${2:?}"; OUT_GIVEN=1; shift 2 ;;
    -i|--ioc)             EXTRA_IOCS+=("${2:?}"); shift 2 ;;
    --ioc-dir)            IOC_DIRS+=("${2:?}"); shift 2 ;;
    -y|--yara)            YARA_RULES+=("${2:?}"); shift 2 ;;
    --no-builtin-yara)    USE_BUILTIN_YARA=0; shift ;;
    --skip-analysis)      SKIP_ANALYSIS=1; shift ;;
    --baseline)           BASELINE="${2:?}"; shift 2 ;;
    --no-bundled-iocs)    BUNDLED_IOCS=0; shift ;;
    --note)               CASE_NOTE="${2?}"; shift 2 ;;
    --apks)               APK_MODE="${2:?}"; shift 2 ;;
    --sdcard)             SDCARD_MODE="${2:?}"; shift 2 ;;
    --pull)               EXTRA_PULLS+=("${2:?}"); shift 2 ;;
    --androidqf)          ANDROIDQF_BIN="${2:?}"; shift 2 ;;
    --qf-fast)            QF_FAST=1; shift ;;
    --vt)                 VT=1; shift ;;
    --vt-delay)           VT_DELAY="${2:?}"; shift 2 ;;
    --forget-vt-key)      FORGET_VT=1; shift ;;
    --offline)            OFFLINE=1; shift ;;
    --intrusion-logs)     INTRUSION_LOGS="${2:?}"; shift 2 ;;
    --skip-bugreport)     SKIP_BUGREPORT=1; shift ;;
    --skip-backup)        SKIP_BACKUP=1; shift ;;
    --skip-androidqf)     SKIP_QF=1; shift ;;
    --archive)            ARCHIVE=1; shift ;;
    --no-lock)            LOCK=0; shift ;;
    --auto-install)       AUTO_INSTALL=1; shift ;;
    --tools-dir)          TOOLS_DIR="${2:?}"; shift 2 ;;
    -h|--help)            usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$APK_MODE" in all|3p|none) ;; *) echo "bad --apks" >&2; exit 2 ;; esac
case "$VT_DELAY" in ''|*[!0-9]*) echo "bad --vt-delay (whole seconds)" >&2; exit 2 ;; esac
case "$SDCARD_MODE" in targeted|full|none) ;; *) echo "bad --sdcard" >&2; exit 2 ;; esac
if [ -n "$BASELINE" ]; then
  [ -e "$BASELINE" ] || { echo "--baseline: not found: $BASELINE" >&2; exit 2; }
  BASELINE="$(readlink -f "$BASELINE")"
fi
case "$CASE_NOTE" in *[[:cntrl:]]*) echo "--note: control characters are not allowed" >&2; exit 2 ;; esac
for r in "${YARA_RULES[@]}"; do
  [ -e "$r" ] || { echo "--yara: not found: $r" >&2; exit 2; }
done
for d in "${IOC_DIRS[@]}"; do
  [ -d "$d" ] || { echo "--ioc-dir: not a folder: $d" >&2; exit 2; }
  mapfile -t _found < <(find "$d" -maxdepth 1 -type f -name '*.stix2' 2>/dev/null | LC_ALL=C sort)
  [ "${#_found[@]}" -gt 0 ] || { echo "--ioc-dir: no .stix2 files directly inside: $d" >&2; exit 2; }
  EXTRA_IOCS+=("${_found[@]}")
done

# ---------------------------------------------------------------- helpers
ts()   { date -u +%Y-%m-%dT%H:%M:%SZ; }
have() { command -v "$1" >/dev/null 2>&1; }
log()  { local lvl="$1"; shift; printf '%s [%s] %s\n' "$(ts)" "$lvl" "$*" | tee -a "$MAINLOG" >&2; }
die()  { log ERROR "$*"; exit 1; }
need() { have "$1" || die "missing required tool: $1"; }
phase() { PHASES+=("$1"); log INFO "=== $1 ==="; }

# Under sudo, PATH is reset and tools installed for the invoking user disappear.
# If a tool is missing and we are running via sudo, ask the invoking user's own
# login shell where it lives and prepend that directory to PATH. No install
# locations are assumed. (A PATH set only in an interactive rc file, such as
# .zshrc, is not visible this way; use: sudo env "PATH=$PATH" ./script ...)
INVOKER_HOME=""
INVOKER_SHELL=""
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
  INVOKER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  INVOKER_SHELL="$(getent passwd "$SUDO_USER" | cut -d: -f7)"
  [ -x "$INVOKER_SHELL" ] || INVOKER_SHELL="$(command -v bash)"
fi
resolve_tool() {
  local t="$1" p
  have "$t" && return 0
  [ -n "$INVOKER_HOME" ] || return 1
  p="$(sudo -u "$SUDO_USER" -H "$INVOKER_SHELL" -lc "command -v $t" 2>/dev/null | tail -n 1)"
  if [ -n "$p" ] && [ -x "$p" ]; then PATH="$(dirname "$p"):$PATH"; export PATH; return 0; fi
  return 1
}
# Ask MVT's own Python where it keeps indicators, so no path is assumed.
# (MVT honours MVT_DATA_FOLDER; this reports whatever it will actually use.)
mvt_indicators_dir() {
  local exe line sb=()
  exe="$(command -v "$1")" || return 1
  line="$(head -n 1 "$exe" 2>/dev/null)"
  case "$line" in '#!'*) ;; *) return 1 ;; esac
  read -r -a sb <<<"${line#\#!}"
  "${sb[@]}" -c 'from mvt.common.indicators import MVT_INDICATORS_FOLDER as d; print(d)' 2>/dev/null
}

need_tool() {
  resolve_tool "$1" && return 0
  echo "ERROR: required tool not found: $1" >&2
  if [ -n "$INVOKER_HOME" ]; then
    echo "  Running under sudo resets PATH. Either run without sudo (if adb sees the device as your user)," >&2
    echo "  or keep your PATH:  sudo env \"PATH=\$PATH\" $0 ..." >&2
  fi
  exit 1
}

# run LABEL OUTFILE CMD...  : capture stdout to OUTFILE, stderr to OUTFILE.stderr,
# log command + UTC times + rc to commands.tsv, never abort the script.
run() {
  local label="$1" out="$2" start rc; shift 2
  mkdir -p "$(dirname "$out")"
  start=$(ts)
  "$@" >"$out" 2>"$out.stderr" </dev/null
  rc=$?
  [ -s "$out.stderr" ] || rm -f "$out.stderr"
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  if [ "$rc" -ne 0 ]; then
    FAILED+=("$label (rc=$rc)")
    [ "$QUIET_FAIL" -eq 1 ] || log WARN "$label failed (rc=$rc)"
  fi
  return "$rc"
}

# ---------------------------------------------------------------- ClamAV progress
# clamscan has no progress output of its own. clamav_scan runs it with per-file
# output and, in the background, compares the files it has finished (read from
# that output) with a size list built beforehand. Status line: percent (by bytes,
# approximate: archives take longer than their size suggests), files, MiB,
# elapsed, seconds since the last file finished, and the file it has open now,
# so a long single file is distinguishable from a hang.
CLAM_MON=""
CLAM_SIZES=""
CLAM_TICK="${CLAM_TICK:-5}"
stop_clam_monitor() {
  if [ -n "$CLAM_MON" ]; then
    kill "$CLAM_MON" 2>/dev/null
    wait "$CLAM_MON" 2>/dev/null
    CLAM_MON=""
    [ "$IS_TTY" -eq 0 ] || printf '\r\033[K' >&2
  fi
  if [ -n "$CLAM_SIZES" ]; then rm -f "$CLAM_SIZES"; CLAM_SIZES=""; fi
}
# Runs in the background: clamav_progress OUTFILE SIZES TOTAL_FILES TOTAL_BYTES
clamav_progress() {
  local out="$1" sizes="$2" tf="$3" tb="$4"
  local t0 now el pid cur tgt fd cols line df=0 db=0 pct=0 lastf=-1 lastchg lastlog lastpct=-10 idle
  t0="$(date +%s)"; lastchg="$t0"; lastlog="$t0"
  while sleep "$CLAM_TICK"; do
    now="$(date +%s)"; el=$((now - t0))
    read -r df db < <(awk -F'\t' 'NR==FNR {sz[$2]=$1; next} {p=$0; sub(/: [^:]*$/, "", p); if (p in sz) {f++; b+=sz[p]}} END {print f+0, b+0}' "$sizes" "$out" 2>/dev/null) || true
    if [ "$tb" -gt 0 ]; then pct=$((db * 100 / tb)); elif [ "$tf" -gt 0 ]; then pct=$((df * 100 / tf)); else pct=0; fi
    [ "$pct" -le 99 ] || pct=99   # 100% is only reported when clamscan has exited
    if [ "$df" -ne "$lastf" ]; then lastf="$df"; lastchg="$now"; fi
    idle=$((now - lastchg))
    cur=""
    pid="$(pgrep -P "$$" -x clamscan 2>/dev/null | head -n 1)"
    if [ -n "$pid" ]; then
      for fd in /proc/"$pid"/fd/*; do
        tgt="$(readlink "$fd" 2>/dev/null)" || continue
        # ignore clamscan's own output, stderr and log files (under scans/ and logs/)
        if [ -f "$tgt" ]; then
          case "$tgt" in
            "$SC"/*|"$CASE"/logs/*) ;;
            "$CASE"/*) cur="${tgt#"$CASE"/}" ;;
          esac
        fi
      done
    fi
    [ "${#cur}" -le 50 ] || cur="...${cur: -47}"
    line="$(printf 'clamscan %d%% | %d/%d files | %d/%d MiB | %02d:%02d:%02d | last file %ds ago | %s' \
      "$pct" "$df" "$tf" "$((db / 1048576))" "$((tb / 1048576))" "$((el / 3600))" "$((el % 3600 / 60))" "$((el % 60))" "$idle" "$cur")"
    if [ "$IS_TTY" -eq 1 ]; then
      cols="$(stty size <&2 2>/dev/null | awk '{print $2}')"
      { [ -n "$cols" ] && [ "$cols" -gt 20 ]; } || cols=100
      printf '\r\033[K%s' "${line:0:$((cols - 1))}" >&2
    fi
    if [ $((pct - lastpct)) -ge 10 ] || [ $((now - lastlog)) -ge 300 ]; then
      printf '%s [INFO] %s\n' "$(ts)" "$line" >>"$MAINLOG"
      [ "$IS_TTY" -eq 1 ] || printf '%s [INFO] %s\n' "$(ts)" "$line" >&2
      lastpct="$pct"; lastlog="$now"
    fi
  done
}
# clamav_scan TARGET_DIR...  (output: $SC/clamav_output.txt, $SC/clamav_infected.txt)
clamav_scan() {
  local sb=() tf=0 tb=0 crc qf_prev
  CLAM_SIZES="$(mktemp "${TMPDIR:-/tmp}/clamsizes.XXXXXX" 2>/dev/null)" || CLAM_SIZES=""
  if [ -n "$CLAM_SIZES" ]; then
    find "$@" -type f -printf '%s\t%p\n' >"$CLAM_SIZES" 2>/dev/null
    tf="$(wc -l <"$CLAM_SIZES")"
    tb="$(awk -F'\t' '{s+=$1} END {print s+0}' "$CLAM_SIZES")"
    log INFO "clamscan: $tf files, $((tb / 1048576)) MiB to scan (percent is by bytes, approximate; first update after the signature database loads)"
  fi
  have stdbuf && sb=(stdbuf -oL)
  if [ -n "$CLAM_SIZES" ] && [ "$tf" -gt 0 ] && have pgrep; then
    clamav_progress "$SC/clamav_output.txt" "$CLAM_SIZES" "$tf" "$tb" &
    CLAM_MON=$!
  fi
  qf_prev="$QUIET_FAIL"; QUIET_FAIL=1
  run clamscan "$SC/clamav_output.txt" ${sb[@]+"${sb[@]}"} clamscan -r --log="$SC/clamav.log" "$@"
  crc=$?
  QUIET_FAIL="$qf_prev"
  if [ "$crc" -eq 1 ]; then
    # exit 1 means infected files were found: a finding, not a failed command
    [ "${#FAILED[@]}" -eq 0 ] || unset 'FAILED[${#FAILED[@]}-1]'
  elif [ "$crc" -ne 0 ]; then
    log WARN "clamscan failed (rc=$crc); see $SC/clamav_output.txt.stderr"
  fi
  stop_clam_monitor
  grep -E ': [^:]* FOUND$' "$SC/clamav_output.txt" >"$SC/clamav_infected.txt" 2>/dev/null
  log INFO "clamscan 100%: finished; infected files: $(wc -l <"$SC/clamav_infected.txt") (scans/clamav_infected.txt)"
}

# run_tee LABEL OUTFILE CMD... : like run, but stdin stays attached and output
# is shown live (for MVT/androidqf prompts such as backup passwords).
run_tee() {
  local label="$1" out="$2" start rc; shift 2
  mkdir -p "$(dirname "$out")"
  start=$(ts)
  PYTHONUNBUFFERED=1 "$@" 2>&1 | tee "$out"
  rc=${PIPESTATUS[0]}
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  if [ "$rc" -ne 0 ]; then FAILED+=("$label (rc=$rc)"); log WARN "$label failed (rc=$rc)"; fi
  return "$rc"
}

# run_tty LABEL CMD... : fully interactive (androidqf).
run_tty() {
  local label="$1" start rc; shift
  start=$(ts)
  "$@"
  rc=$?
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  if [ "$rc" -ne 0 ]; then FAILED+=("$label (rc=$rc)"); log WARN "$label failed (rc=$rc)"; fi
  return "$rc"
}

# ------------------------------------------------- interactive install helpers
IS_TTY=0
[ -t 0 ] && [ -t 2 ] && IS_TTY=1
PM=""
have apt-get && PM="apt-get"

# ask_yn QUESTION : yes/no prompt. Non-interactive runs answer "no" unless
# --auto-install was given.
ask_yn() {
  local q="$1" a
  if [ "$AUTO_INSTALL" -eq 1 ]; then echo "$q [auto-yes]" >&2; return 0; fi
  [ "$IS_TTY" -eq 1 ] || return 1
  read -r -p "$q [y/N] " a
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# run_priv CMD... : show the command, then run it as root (via sudo if needed).
run_priv() {
  echo "  -> $*" >&2
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

apt_install() {
  if [ -z "$PM" ]; then
    echo "Automatic OS-package install is only supported with apt-get (Debian/Ubuntu/Kali). Install manually: $*" >&2
    return 1
  fi
  run_priv apt-get install -y "$@" && return 0
  if ask_yn "Install failed. Run 'apt-get update' and retry?"; then
    run_priv apt-get update && run_priv apt-get install -y "$@"
  else
    return 1
  fi
}

# pipx runs as the invoking (non-root) user so tools land in that user's pipx home.
pipx_as_user() {
  if [ -n "$INVOKER_HOME" ]; then sudo -u "$SUDO_USER" -H env "PATH=$PATH" pipx "$@"; else pipx "$@"; fi
}
pipx_install() {   # pipx_install PYPI_NAME
  local bin
  if ! resolve_tool pipx; then
    ask_yn "pipx is needed to install $1. Install the OS package 'pipx' now?" && apt_install pipx || return 1
    resolve_tool pipx || { echo "pipx still not found" >&2; return 1; }
  fi
  echo "  -> pipx install $1  (from PyPI)" >&2
  pipx_as_user install "$1" || return 1
  bin="$(pipx_as_user environment --value PIPX_BIN_DIR 2>/dev/null | tail -n 1)"
  if [ -n "$bin" ] && [ -d "$bin" ]; then
    PATH="$bin:$PATH"; export PATH
  else
    echo "Installed, but pipx's bin directory could not be determined. Run 'pipx ensurepath', open a new shell and re-run." >&2
    return 1
  fi
}

# offer_install TOOL apt PKG...   |   offer_install TOOL pipx PYPI_NAME
offer_install() {
  local tool="$1" method="$2"; shift 2
  case "$method" in
    apt)  ask_yn "'$tool' is not installed. Install OS package(s): $*?" && apt_install "$@" ;;
    pipx) ask_yn "'$tool' is not installed. Install '$1' with pipx (from PyPI)?" && pipx_install "$1" ;;
  esac
  resolve_tool "$tool"
}
require_tool() {
  resolve_tool "$1" && return 0
  offer_install "$@" && return 0
  [ "$IS_TTY" -eq 1 ] || [ "$AUTO_INSTALL" -eq 1 ] \
    || echo "  ('$1' is missing: run in a terminal to be offered installation, or pass --auto-install)" >&2
  need_tool "$1"
}

# expand_path P : expand a leading ~ (invoking user's home under sudo) and
# make the path absolute without requiring it to exist.
expand_path() {
  local p="$1" h="${INVOKER_HOME:-$HOME}"
  case "$p" in \~) p="$h" ;; \~/*) p="$h/${p#\~/}" ;; esac
  realpath -m -- "$p"
}

# ensure_dir D : create D (and parents) if missing; under sudo, hand any newly
# created directories to the invoking user. Never errors just because D is new.
ensure_dir() {
  local d="$1" new="$1" parent
  if [ -e "$d" ]; then
    if [ -d "$d" ] && [ -w "$d" ]; then
      # Under sudo, a folder inside the invoking user's home that root owns (left by an
      # earlier sudo run) would lock that user out of their own case folders: hand it over.
      if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ -n "$INVOKER_HOME" ]; then
        case "$d" in
          "$INVOKER_HOME"/*)
            if [ "$(stat -c %u "$d")" = "0" ]; then
              chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$d" 2>/dev/null \
                && echo "Note: $d was owned by root; its owner is now $SUDO_USER so you can open your case folders." >&2
            fi ;;
        esac
      fi
      return 0
    fi
    echo "Not a writable directory: $d" >&2; return 1
  fi
  parent="$(dirname "$new")"
  while [ ! -e "$parent" ] && [ "$parent" != "/" ]; do new="$parent"; parent="$(dirname "$new")"; done
  mkdir -p "$d" 2>/dev/null || { echo "Cannot create directory: $d (check permissions)" >&2; return 1; }
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ]; then
    chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$new" 2>/dev/null
  fi
  [ -w "$d" ] || { echo "Directory not writable: $d" >&2; return 1; }
  return 0
}

# choose_outroot : prompt for the save location (unless --out was given or the
# run is non-interactive), create it if missing, and keep asking until usable.
choose_outroot() {
  local ans
  if [ "$OUT_GIVEN" -eq 0 ] && [ "$IS_TTY" -eq 1 ]; then
    while :; do
      read -r -e -i "$OUTROOT" -p "Save location for case output (created if missing): " ans
      [ -n "$ans" ] || ans="$OUTROOT"
      ans="$(expand_path "$ans")"
      if ensure_dir "$ans"; then OUTROOT="$ans"; break; fi
      echo "  Try another location." >&2
    done
  else
    OUTROOT="$(expand_path "$OUTROOT")"
    ensure_dir "$OUTROOT" || { echo "ERROR: cannot use output location: $OUTROOT" >&2; exit 1; }
  fi
}

# ---------------------------------------------------------------- VirusTotal key
# MVT (-V) looks up the SHA-256 of non-system package files on VirusTotal; no
# files are uploaded. The API key is never put on a command line (it would show
# in ps and in logs/commands.tsv) and is never written into the case folder.
# Sources, in order: MVT_VT_API_KEY or VT_API_KEY in the environment, a key saved
# earlier, or a hidden prompt. At the prompt you can save the key (file mode 600,
# in the invoking user's config folder) and later choose to reuse, replace or
# delete it.
VT_KEY=""
if [ -n "$INVOKER_HOME" ]; then
  VT_KEYFILE="$INVOKER_HOME/.config/mobile-forensics/vt_api_key"
else
  VT_KEYFILE="${XDG_CONFIG_HOME:-$HOME/.config}/mobile-forensics/vt_api_key"
fi
vt_tail() { printf '...%s' "${1: -4}"; }
vt_yn() {
  local a
  [ "$IS_TTY" -eq 1 ] || return 1
  read -r -p "$1 [y/N] " a
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}
# vt_check_key KEY: 0 accepted, 1 rejected or malformed, 2 could not verify.
# One request for the hash of an empty file; the key goes to curl on stdin (-K -),
# not on its command line.
vt_check_key() {
  local code
  have curl || return 2
  case "$1" in ''|*[!A-Za-z0-9._-]*) return 1 ;; esac
  code="$(printf 'header = "x-apikey: %s"\n' "$1" \
    | curl -sS -m 20 -o /dev/null -w '%{http_code}' -K - \
        'https://www.virustotal.com/api/v3/files/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' 2>/dev/null)"
  case "$code" in 200|404|429) return 0 ;; 401|403) return 1 ;; *) return 2 ;; esac
}
vt_save_key() {
  local dir old_umask rc
  dir="$(dirname "$VT_KEYFILE")"
  ensure_dir "$dir" >/dev/null 2>&1 || { echo "  could not create $dir" >&2; return 1; }
  chmod 700 "$dir" 2>/dev/null
  old_umask="$(umask)"; umask 077
  printf '%s\n' "$1" >"$VT_KEYFILE"; rc=$?
  umask "$old_umask"
  [ "$rc" -eq 0 ] || { echo "  could not write $VT_KEYFILE" >&2; return 1; }
  chmod 600 "$VT_KEYFILE" 2>/dev/null
  [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_UID:-}" ] || chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$VT_KEYFILE" "$dir" 2>/dev/null
  echo "  saved to $VT_KEYFILE (permissions 600)" >&2
}
# vt_prompt_new: hidden prompt, up to 3 tries; sets VT_KEY. Returns 1 if skipped.
vt_prompt_new() {
  local k n chk
  VT_KEY=""
  for n in 1 2 3; do
    read -r -s -p "VirusTotal API key (input hidden; Enter alone skips VirusTotal): " k; echo >&2
    k="$(printf '%s' "$k" | tr -d '[:space:]')"
    [ -n "$k" ] || return 1
    vt_check_key "$k"; chk=$?
    case "$chk" in
      0) VT_KEY="$k"; echo "  key accepted by VirusTotal" >&2; return 0 ;;
      2) VT_KEY="$k"; echo "  could not reach VirusTotal to verify the key; using it unverified" >&2; return 0 ;;
      *) echo "  VirusTotal rejected that key (or it has invalid characters); try again" >&2 ;;
    esac
  done
  return 1
}
vt_setup() {
  local saved="" src="" ans chk
  if [ "$VT" -eq 0 ]; then
    # No --vt: ask once when interactive. --auto-install never answers this one.
    { [ "$IS_TTY" -eq 1 ] && [ "$AUTO_INSTALL" -eq 0 ]; } || return 0
    vt_yn "Look up non-system APK file hashes on VirusTotal? (only SHA-256 hashes are sent, no files)" || return 0
    VT=1
  fi
  [ -r "$VT_KEYFILE" ] && saved="$(head -n 1 "$VT_KEYFILE" | tr -d '[:space:]')"
  if [ -n "${MVT_VT_API_KEY:-}" ]; then
    VT_KEY="$MVT_VT_API_KEY"; src="environment (MVT_VT_API_KEY)"
  elif [ -n "${VT_API_KEY:-}" ]; then
    VT_KEY="$VT_API_KEY"; src="environment (VT_API_KEY)"
  elif [ -n "$saved" ]; then
    if [ "$IS_TTY" -eq 1 ]; then
      while :; do
        read -r -p "A saved VirusTotal key ($(vt_tail "$saved")) was found. [U]se it, enter a [n]ew one, [d]elete it, or [s]kip VirusTotal? [U/n/d/s] " ans
        case "${ans:-u}" in
          u|U) VT_KEY="$saved"; src="saved key"; break ;;
          n|N) vt_prompt_new && src="typed at prompt"; break ;;
          d|D) rm -f "$VT_KEYFILE"; echo "  saved key deleted" >&2; saved=""
               vt_prompt_new && src="typed at prompt"; break ;;
          s|S) break ;;
          *) echo "  please answer u, n, d or s" >&2 ;;
        esac
      done
    else
      VT_KEY="$saved"; src="saved key"
    fi
  elif [ "$IS_TTY" -eq 1 ]; then
    vt_prompt_new && src="typed at prompt"
  fi
  # A key from the environment or the saved file is checked too; if VirusTotal
  # rejects it, offer to enter another one when interactive.
  if [ -n "$VT_KEY" ] && [ "$src" != "typed at prompt" ]; then
    vt_check_key "$VT_KEY"; chk=$?
    if [ "$chk" -eq 1 ]; then
      echo "VirusTotal rejected the key from $src." >&2
      VT_KEY=""
      if [ "$IS_TTY" -eq 1 ]; then vt_prompt_new && src="typed at prompt"; fi
    elif [ "$chk" -eq 2 ]; then
      log WARN "could not reach VirusTotal to verify the key; continuing with it"
    fi
  fi
  if [ -n "$VT_KEY" ] && [ "$src" = "typed at prompt" ] && [ "$IS_TTY" -eq 1 ]; then
    if [ -z "$saved" ]; then
      vt_yn "Save this key for future runs in $VT_KEYFILE (permissions 600, outside the case folder)?" && vt_save_key "$VT_KEY"
    elif [ "$saved" != "$VT_KEY" ]; then
      vt_yn "Replace the saved key ($(vt_tail "$saved")) with this one?" && vt_save_key "$VT_KEY"
    fi
  fi
  if [ -n "$VT_KEY" ]; then
    log INFO "VirusTotal lookups enabled (key $(vt_tail "$VT_KEY") from $src; ${VT_DELAY}s between lookups)"
  else
    VT=0
    log WARN "VirusTotal lookups skipped: no usable key (run in a terminal with --vt, or set MVT_VT_API_KEY)"
  fi
  return 0
}
if [ "$FORGET_VT" -eq 1 ]; then
  if [ -e "$VT_KEYFILE" ]; then rm -f "$VT_KEYFILE" && echo "deleted saved VirusTotal key: $VT_KEYFILE"; else echo "no saved VirusTotal key ($VT_KEYFILE)"; fi
  exit 0
fi

# install_androidqf : download the latest release binary for this CPU from the
# project's GitHub releases, verify it against that release's checksums.txt
# (this catches corruption; both files come from the same origin), and set
# ANDROIDQF_BIN. Asks where to put it unless --tools-dir was given.
install_androidqf() {
  local arch tag asset dest base
  if ! have curl; then
    ask_yn "'curl' is needed to download androidqf. Install OS package 'curl'?" && apt_install curl
    have curl || { echo "curl not available" >&2; return 1; }
  fi
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "No prebuilt androidqf for $(uname -m); build it from source." >&2; return 1 ;;
  esac
  tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/mvt-project/androidqf/releases/latest | sed 's#.*/tag/##')"
  case "$tag" in v[0-9]*) ;; *) echo "Could not determine the latest androidqf release." >&2; return 1 ;; esac
  asset="androidqf_linux_${arch}_${tag#v}"
  dest="$TOOLS_DIR"
  if [ -z "$dest" ] && [ "$IS_TTY" -eq 1 ]; then
    read -r -e -i "$PWD/tools" -p "Install androidqf into which directory (created if missing)? " dest
  fi
  [ -n "$dest" ] || { echo "No install directory given (use --tools-dir DIR)." >&2; return 1; }
  dest="$(expand_path "$dest")"
  ensure_dir "$dest" || return 1
  base="https://github.com/mvt-project/androidqf/releases/download/$tag"
  echo "  -> downloading $asset and checksums.txt from the mvt-project/androidqf $tag release" >&2
  curl -fsSL -o "$dest/$asset" "$base/$asset" || { echo "download failed" >&2; return 1; }
  curl -fsSL -o "$dest/checksums.txt" "$base/checksums.txt" || { echo "checksum download failed" >&2; return 1; }
  if ! ( cd "$dest" && sha256sum -c --ignore-missing checksums.txt 2>&1 | grep -F "$asset: OK" >/dev/null ); then
    echo "Checksum verification FAILED; removing the download." >&2
    rm -f "$dest/$asset"
    return 1
  fi
  chmod u+x "$dest/$asset"
  [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_UID:-}" ] || chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$dest/$asset" "$dest/checksums.txt" 2>/dev/null
  ANDROIDQF_BIN="$dest/$asset"
  echo "  androidqf $tag installed and verified: $ANDROIDQF_BIN" >&2
  remember_androidqf
}

# Record where androidqf was installed so the next run uses it instead of
# offering a second download. Best effort; failure here is never fatal.
if [ -n "$INVOKER_HOME" ]; then
  QF_STATE="$INVOKER_HOME/.config/mobile-forensics/androidqf_path"
else
  QF_STATE="${XDG_CONFIG_HOME:-$HOME/.config}/mobile-forensics/androidqf_path"
fi
qf_saved=""
remember_androidqf() {
  ensure_dir "$(dirname "$QF_STATE")" >/dev/null 2>&1 || return 0
  printf '%s\n' "$ANDROIDQF_BIN" >"$QF_STATE" 2>/dev/null || return 0
  [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_UID:-}" ] || chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$QF_STATE" 2>/dev/null
  echo "  path remembered in $QF_STATE (override with --androidqf or \$ANDROIDQF)" >&2
  return 0
}

# ---------------------------------------------------------------- androidqf
# Resolve the androidqf binary (hard requirement unless --skip-androidqf).
# Order: --androidqf PATH, $ANDROIDQF, PATH (including the invoking user's
# login PATH under sudo), then the path recorded by an earlier download made by
# this script (QF_STATE). No directories are searched or assumed.
# A release download has no exec bit, so an explicitly given non-executable file
# is accepted and chmod u+x is applied (and reported).
find_androidqf() {
  if [ -n "$ANDROIDQF_BIN" ]; then
    [ -f "$ANDROIDQF_BIN" ] || { echo "ERROR: androidqf path not found: $ANDROIDQF_BIN" >&2; return 1; }
  elif resolve_tool androidqf; then
    ANDROIDQF_BIN="$(command -v androidqf)"
  elif [ -r "$QF_STATE" ] && qf_saved="$(head -n 1 "$QF_STATE")" && [ -n "$qf_saved" ] && [ -f "$qf_saved" ]; then
    ANDROIDQF_BIN="$qf_saved"
    echo "using androidqf from an earlier install: $ANDROIDQF_BIN (remembered in $QF_STATE)" >&2
  elif ask_yn "androidqf was not found in PATH. Download the latest release from GitHub (checksum-verified) and install it?" && install_androidqf; then
    :
  else
    {
      echo "ERROR: androidqf not found in PATH."
      echo "  Fix: pass --androidqf /full/path/to/androidqf, set \$ANDROIDQF,"
      echo "       or run with --skip-androidqf to continue without it."
    } >&2
    return 1
  fi
  ANDROIDQF_BIN="$(readlink -f "$ANDROIDQF_BIN")"
  if [ ! -x "$ANDROIDQF_BIN" ]; then
    echo "note: $ANDROIDQF_BIN is not executable; applying chmod u+x" >&2
    chmod u+x "$ANDROIDQF_BIN" || { echo "ERROR: cannot chmod u+x $ANDROIDQF_BIN" >&2; return 1; }
  fi
  "$ANDROIDQF_BIN" -version >/dev/null 2>&1 </dev/null \
    || { echo "ERROR: $ANDROIDQF_BIN does not run (-version failed); wrong architecture or not an androidqf build?" >&2; return 1; }
  return 0
}

# ------------------------------------------- hard requirements (no case dir yet)
preflight_tools() {
  need_tool sha256sum
  require_tool python3 apt python3
  require_tool adb apt adb
  require_tool mvt-android pipx mvt
  local names=() pkgs=()
  opt() { resolve_tool "$1" || { names+=("$1"); pkgs+=("$2"); }; }
  opt yara yara; opt clamscan clamav; opt unzip unzip; opt file file; opt apksigner apksigner
  resolve_tool aapt || resolve_tool aapt2 || { names+=(aapt); pkgs+=(aapt); }
  if [ "${#names[@]}" -gt 0 ]; then
    echo "Optional tools not installed: ${names[*]}" >&2
    if ask_yn "Install them now (OS packages: ${pkgs[*]})?"; then
      apt_install "${pkgs[@]}" || echo "Optional install failed; continuing without them." >&2
    fi
  fi
}
preflight_tools
if [ "$SKIP_QF" -eq 0 ]; then find_androidqf || exit 1; fi
choose_outroot

# --------------------------------------------------------------- case dir
[ -n "$CASE_ID" ] || CASE_ID="android_$(date -u +%Y%m%dT%H%M%SZ)"
CASE_ID="${CASE_ID//[^A-Za-z0-9._-]/_}"
CASE="$OUTROOT/${CASE_ID}"
[ ! -e "$CASE" ] || { echo "case folder already exists: $CASE" >&2; exit 1; }
mkdir -p "$CASE"/{logs,iocs/extra,device,dumpsys,packages,apks,files,logcat,backup,bugreport,androidqf,mvt,scans} \
  || { echo "cannot create $CASE" >&2; exit 1; }
CASE="$(cd "$CASE" && pwd)"
MAINLOG="$CASE/logs/main.log"
CMDLOG="$CASE/logs/commands.tsv"
printf 'start_utc\tend_utc\trc\tlabel\tcommand\n' >"$CMDLOG"

# ------------------------------------------------------------- finalizing
summarize_findings() {
  local out="$CASE/FINDINGS.txt"
  have python3 || { echo "python3 missing; no findings summary" >"$out"; return; }
  YARA_RULES_GIVEN="${#YARA_RULES[@]}" YARA_BUILTIN="$USE_BUILTIN_YARA" SKIP_ANALYSIS="$SKIP_ANALYSIS" \
    python3 -I - "$CASE" >"$out" 2>&1 <<'PY'
import json, os, sys
case = sys.argv[1]
# Heuristic analysis (forensic_analyzer.py) first: it reads everything below and ranks it.
fj = os.path.join(case, "analysis", "findings.json")
print("Heuristic analysis (analysis/report.html, analysis/findings.txt)")
print("-" * 60)
if os.path.isfile(fj):
    try:
        res = json.load(open(fj, encoding="utf-8"))
        c = res.get("counts", {})
        print("VERDICT: %s" % res.get("verdict", "?"))
        print("counts:  " + " ".join("%s=%s" % (k, c.get(k, 0)) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")))
        shown = 0
        for f in res.get("findings", []):
            if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM") and shown < 60:
                print("  [%s] %s" % (f.get("severity"), f.get("title")))
                shown += 1
        gaps = [cv for cv in res.get("coverage", []) if cv.get("status") in ("missing", "partial")]
        if gaps:
            print("coverage gaps (checks that could not run fully): %d (see analysis/findings.txt)" % len(gaps))
        if res.get("errors"):
            print("ATTENTION\tthe analyzer hit %d internal error(s); those checks are incomplete (analysis/findings.txt)" % len(res["errors"]))
    except Exception as e:
        print("ATTENTION\tanalysis/findings.json unreadable (%s)" % e)
elif os.environ.get("SKIP_ANALYSIS") == "1":
    print("not run (--skip-analysis); run later:  python3 forensic_analyzer.py analyze <case> --out <folder outside the case>")
else:
    print("ATTENTION\tanalysis/findings.json missing: the analyzer did not run or failed (see logs/analyzer.log)")
print()
mvt = os.path.join(case, "mvt")
total = 0
print("MVT detections (non-empty *_detected.json) and alerts.json")
print("-" * 60)
for d, _, files in os.walk(mvt):
    for f in sorted(files):
        p = os.path.join(d, f)
        rel = os.path.relpath(p, case)
        if f.endswith("_detected.json"):
            try:
                n = len(json.load(open(p, encoding="utf-8")))
            except Exception as e:
                n = "unreadable (%s)" % e
            print("DETECTED\t%s\t%s" % (n, rel)); total += 1
        elif f == "alerts.json":
            try:
                data = json.load(open(p, encoding="utf-8"))
                levels = {}
                for a in data if isinstance(data, list) else []:
                    lv = str(a.get("level", "?")) if isinstance(a, dict) else "?"
                    levels[lv] = levels.get(lv, 0) + 1
                print("ALERTS\t%s\t%s" % (levels or len(data), rel))
            except Exception as e:
                print("ALERTS\tunreadable (%s)\t%s" % (e, rel))
print("-" * 60)
print("detected-files: %d" % total)
for name in ("scans/ioc_hash_hits.txt", "scans/clamav_infected.txt", "scans/flagged_executables.txt",
             "packages/packages_sideloaded.txt", "packages/risky_permissions.csv"):
    p = os.path.join(case, name)
    if os.path.isfile(p):
        n = sum(1 for _ in open(p, errors="replace"))
        print("%s\t%d lines" % (name, n))
    else:
        print("%s\tnot produced (the check did not run, or wrote no output)" % name)
# YARA writes one results file per rules file (scans/yara_<rules>.txt) and its errors next to it
# (.err). Both are listed so that a match, or a rules file that failed to load, cannot go unnoticed.
# With -s, yara prints each matched string on an extra line starting "0x"; the other lines are matches.
scans = os.path.join(case, "scans")
yara_seen = False
for f in (sorted(os.listdir(scans)) if os.path.isdir(scans) else []):
    p = os.path.join(scans, f)
    if f.startswith("yara_") and f.endswith(".txt"):
        yara_seen = True
        lines = open(p, errors="replace").read().splitlines()
        hits = sum(1 for l in lines if l.strip() and not l.startswith("0x"))
        print("scans/%s\t%d YARA matches (%d lines)" % (f, hits, len(lines)))
    elif f.startswith("yara_") and f.endswith(".err") and os.path.getsize(p) > 0:
        print("ATTENTION\tscans/%s\tyara wrote errors; a rules file may not have loaded, so 0 matches proves nothing" % f)
given = os.environ.get("YARA_RULES_GIVEN", "0")
if given.isdigit() and int(given) > 0 and not yara_seen:
    print("ATTENTION\tscans/yara_*.txt\t--yara was given but there is no YARA results file (yara missing, or nothing was scanned)")
elif os.environ.get("YARA_BUILTIN") == "1" and not yara_seen:
    print("note\tscans/yara_*.txt\tthe bundled YARA rules did not run (yara not installed, or nothing was scanned)")
# These exist only when something unusual happened, so they are listed when present.
for name, why in (("packages/rejected_package_names.txt",
                   "package names from the device that are not valid Android package names (possible hostile device)"),
                  ("scans/apk_unpack_skipped.txt", "APKs not unpacked for YARA (size limits or unreadable archive)")):
    p = os.path.join(case, name)
    if os.path.isfile(p):
        print("ATTENTION\t%s\t%d lines: %s" % (name, sum(1 for _ in open(p, errors="replace")), why))
# androidqf with a key.txt next to it writes only an age-encrypted archive, which MVT cannot read:
# its "0 detections" would cover the bugreport and backup only.
qf = os.path.join(case, "androidqf")
for f in (sorted(os.listdir(qf)) if os.path.isdir(qf) else []):
    if f.endswith(".zip.age"):
        print("ATTENTION\tandroidqf/%s\tencrypted androidqf acquisition; MVT did not check it (decrypt with age, then mvt-android check-androidqf)" % f)
PY
}

write_report() {
  {
    echo "android_forensic.sh $SCRIPT_VERSION"
    echo "case:       $CASE_ID"
    echo "examiner:   $EXAMINER"
    echo "device:     ${SERIAL:-none}"
    echo "finished:   $(ts)"
    echo
    echo "Phases:"
    printf '  - %s\n' "${PHASES[@]}"
    echo
    echo "Failed/non-zero commands: ${#FAILED[@]}"
    [ "${#FAILED[@]}" -eq 0 ] || printf '  - %s\n' "${FAILED[@]:0:200}"
    echo
    echo "Findings summary: FINDINGS.txt"
    [ ! -f "$CASE/analysis/report.html" ] || echo "Analysis report:  analysis/report.html (also findings.txt, findings.json, apps.csv, timeline.csv)"
    echo "Command log:      logs/commands.tsv"
    echo "Verify integrity: (cd '$CASE' && sha256sum -c SHA256SUMS)"
    echo "                  or: python3 '$ANALYZER' verify '$CASE'   (also checks the manifest anchor)"
    echo "Manifest anchor:  $(basename "$CASE").manifest.sha256, saved next to the case folder (a copy of SHA256SUMS's own digest)"
  } >"$CASE/REPORT.txt"
}

# write_manifest : hash every file in the case folder into SHA256SUMS and check that no file was
# left out. Only the manifest itself (./SHA256SUMS at the top) is skipped: a collected file that
# happens to be named SHA256SUMS in a subfolder is evidence and is hashed like any other. Nothing may be written inside $CASE after this runs (the manifest has to stay valid),
# so the result goes to the terminal only. The manifest's own digest is also saved next to the
# case folder as <case>.manifest.sha256: a copy kept outside the folder is what lets a later
# reader tell whether SHA256SUMS itself was rewritten.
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
  stop_clam_monitor
  [ -d "$CASE" ] || return 0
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
}
trap finalize EXIT
trap 'log WARN "signal received, finalizing"; exit 130' INT TERM

# --------------------------------------------------------------- preflight
vt_setup

phase "preflight"
have yara    || log INFO "optional: yara not installed"
have clamscan|| log INFO "optional: clamscan not installed"
have unzip   || log INFO "optional: unzip not installed (needed for YARA unpack / cert fallback)"

AAPT=""; for b in aapt aapt2; do have "$b" && { AAPT="$b"; break; }; done

{
  echo "script_version: $SCRIPT_VERSION"
  echo "host_utc:       $(ts)"
  echo "host_tz:        $(date +%Z) ($(date +%z))"
  echo "host_uname:     $(uname -a)"
  echo "examiner:       $EXAMINER"
  echo "case:           $CASE_ID"
  echo "adb:            $(adb version 2>&1 | tr '\n' ' ')"
  echo "mvt-android:    $(mvt-android version 2>&1 | grep -i 'version' | head -1 | sed 's/^ *//')"
  echo "androidqf_sha256: $( [ "$SKIP_QF" -eq 0 ] && sha256sum "$ANDROIDQF_BIN" | cut -d' ' -f1 || echo none )"
  echo "androidqf:      ${ANDROIDQF_BIN:-none} $( [ -n "${ANDROIDQF_BIN:-}" ] && "$ANDROIDQF_BIN" -version 2>&1 </dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -i version | head -1 )"
  echo "yara:           $(have yara && yara --version 2>&1 | head -1 || echo none)"
  echo "clamscan:       $(have clamscan && clamscan --version 2>&1 | head -1 || echo none)"
  echo "aapt:           ${AAPT:-none}"
  echo "apksigner:      $(have apksigner && echo present || echo none)"
  echo "options:        apks=$APK_MODE sdcard=$SDCARD_MODE vt=$VT offline=$OFFLINE qf_fast=$QF_FAST builtin_yara=$USE_BUILTIN_YARA analysis=$((1 - SKIP_ANALYSIS)) bundled_iocs=$BUNDLED_IOCS"
  echo "script_sha256:  $(sha256sum "$SCRIPT_PATH" | cut -d' ' -f1)"
  echo "analyzer:       $( [ -f "$ANALYZER" ] && python3 -I "$ANALYZER" version 2>&1 | head -1 || echo none)"
  echo "builtin_yara_sha256: $( [ "$USE_BUILTIN_YARA" -eq 1 ] && [ -f "$BUILTIN_YARA" ] && sha256sum "$BUILTIN_YARA" | cut -d' ' -f1 || echo none)"
  [ -z "$BASELINE" ] || echo "baseline:       $BASELINE"
  [ -z "$CASE_NOTE" ] || echo "note:           $CASE_NOTE"
} >"$CASE/case_info.txt"

# ------------------------------------------------------------------- IOCs
phase "indicators (IOCs)"
if [ "$OFFLINE" -eq 0 ]; then
  run_tee download_iocs "$CASE/logs/mvt_download_iocs.log" mvt-android download-iocs
else
  log INFO "offline mode: using already-downloaded indicators"
fi
IOC_DIR="$(mvt_indicators_dir mvt-android || true)"
[ -n "$IOC_DIR" ] || IOC_DIR="${MVT_DATA_FOLDER:+$MVT_DATA_FOLDER/indicators}"
if [ -n "$IOC_DIR" ] && [ -d "$IOC_DIR" ]; then
  find "$IOC_DIR" -maxdepth 1 -type f -name '*.stix2' -exec cp -p {} "$CASE/iocs/" \; 2>/dev/null
else
  if [ -n "$IOC_DIR" ]; then
    log WARN "MVT's indicator folder does not exist yet ($IOC_DIR); run once without --offline to download IOCs"
  else
    log WARN "could not locate MVT's indicator folder (IOC files not copied into the case; MVT still loads its own)"
  fi
fi
declare -a IOCARGS=()
for f in "${EXTRA_IOCS[@]}"; do
  if [ -f "$f" ]; then
    # Two IOC files can share a name (from different folders); keep both copies in the case.
    _dst="$CASE/iocs/extra/$(basename "$f")"
    [ ! -e "$_dst" ] || _dst="$CASE/iocs/extra/${#IOCARGS[@]}_$(basename "$f")"
    cp -p "$f" "$_dst"; IOCARGS+=(-i "$f")
  else
    log WARN "IOC file not found: $f"
  fi
done
HASH_IOCS="$CASE/iocs/ioc_sha256.txt"
: >"$HASH_IOCS"
for f in "$CASE"/iocs/*.stix2 "$CASE"/iocs/extra/*; do
  [ -f "$f" ] && grep -ohE '\b[0-9a-fA-F]{64}\b' "$f" >>"$HASH_IOCS"
done
tr 'A-F' 'a-f' <"$HASH_IOCS" | LC_ALL=C sort -u >"$HASH_IOCS.tmp" && mv "$HASH_IOCS.tmp" "$HASH_IOCS"
log INFO "sha256 IOCs loaded: $(wc -l <"$HASH_IOCS")"
# MD5 and SHA-1 indicators. Many published sets (for example the converted Zimperium
# lists) carry only MD5. MVT checks package files by SHA-256 only, so these are also
# matched against the APK hash table (apk_hashes.csv) further down.
HASH_IOCS_MD5="$CASE/iocs/ioc_md5.txt"
HASH_IOCS_SHA1="$CASE/iocs/ioc_sha1.txt"
: >"$HASH_IOCS_MD5"; : >"$HASH_IOCS_SHA1"
for f in "$CASE"/iocs/*.stix2 "$CASE"/iocs/extra/*; do
  [ -f "$f" ] || continue
  grep -ohiE "hashes\.'?md5'? *= *'[0-9a-f]{32}'" "$f" | grep -oE '[0-9a-fA-F]{32}' >>"$HASH_IOCS_MD5"
  grep -ohiE "hashes\.'?sha-?1'? *= *'[0-9a-f]{40}'" "$f" | grep -oE '[0-9a-fA-F]{40}' >>"$HASH_IOCS_SHA1"
done
for _h in "$HASH_IOCS_MD5" "$HASH_IOCS_SHA1"; do
  tr 'A-F' 'a-f' <"$_h" | LC_ALL=C sort -u >"$_h.tmp" && mv "$_h.tmp" "$_h"
done
log INFO "md5 IOCs loaded: $(wc -l <"$HASH_IOCS_MD5"); sha1 IOCs loaded: $(wc -l <"$HASH_IOCS_SHA1")"
# The output file is created by the redirection before find runs, so it is excluded by name.
( cd "$CASE/iocs" && find . -type f ! -name 'ioc_sha256.txt' ! -name 'ioc_md5.txt' ! -name 'ioc_sha1.txt' ! -name 'ioc_files.sha256' -print0 | xargs -0 -r sha256sum ) >"$CASE/iocs/ioc_files.sha256" 2>/dev/null

# ----------------------------------------------------------- device select
phase "device selection"
if [ "$SKIP_QF" -eq 0 ]; then
  # androidqf runs "adb kill-server" when it starts. If the adb server running now belongs to
  # another user (for example your own while this script runs under sudo), the server androidqf
  # starts uses a different adb key, and the phone asks to authorize it in the middle of the run;
  # androidqf then repeats "Unable to get device state ... Trying again in 5 seconds", which looks
  # like a hang. Restarting the server here moves any such prompt to this step.
  log INFO "restarting the adb server as $(id -un) (androidqf restarts it later anyway)"
  adb kill-server >/dev/null 2>&1
fi
adb start-server >/dev/null 2>&1
run adb_devices "$CASE/device/adb_devices.txt" adb devices -l
mapfile -t READY < <(adb devices 2>/dev/null | tr -d '\r' | awk 'NR>1 && $2=="device" {print $1}')
if [ -z "$SERIAL" ]; then
  case ${#READY[@]} in
    0) die "no authorized device. Enable USB debugging, accept the host key. adb devices -l: $(tr '\n' ' ' <"$CASE/device/adb_devices.txt")" ;;
    1) SERIAL="${READY[0]}" ;;
    *) die "multiple devices (${READY[*]}); pass --serial" ;;
  esac
else
  printf '%s\n' "${READY[@]}" | grep -xF -- "$SERIAL" >/dev/null || die "serial $SERIAL not in ready list: ${READY[*]:-none}"
fi
ADB=(adb -s "$SERIAL")
echo "device_serial:  $SERIAL" >>"$CASE/case_info.txt"
log INFO "target device: $SERIAL"

# clock drift: device epoch vs host epoch
H1=$(date -u +%s); D1=$("${ADB[@]}" shell date +%s </dev/null 2>/dev/null | tr -d '\r'); H2=$(date -u +%s)
printf 'host_epoch_before=%s\ndevice_epoch=%s\nhost_epoch_after=%s\n' "$H1" "${D1:-unknown}" "$H2" >"$CASE/device/clock.txt"
run screenshot "$CASE/device/screen_at_acquisition.png" "${ADB[@]}" exec-out screencap -p

# ------------------------------------------------------ device state (read-only)
phase "device state collection"
DV="$CASE/device"
run getprop        "$DV/getprop.txt"           "${ADB[@]}" shell getprop
run id             "$DV/id.txt"                "${ADB[@]}" shell 'id; echo; whoami'
run uname          "$DV/uname_proc_version.txt" "${ADB[@]}" shell 'uname -a; echo; cat /proc/version; echo; cat /proc/cmdline; echo; cat /proc/uptime'
run cpu_mem        "$DV/cpu_mem.txt"           "${ADB[@]}" shell 'cat /proc/cpuinfo; echo; cat /proc/meminfo'
run modules        "$DV/kernel_modules.txt"    "${ADB[@]}" shell 'cat /proc/modules; echo; lsmod'
run mounts         "$DV/mounts.txt"            "${ADB[@]}" shell 'cat /proc/mounts; echo; df -h'
run selinux        "$DV/selinux.txt"           "${ADB[@]}" shell 'getenforce; cat /sys/fs/selinux/enforce'
run root_artifacts "$DV/root_artifacts.txt"    "${ADB[@]}" shell 'which su; ls -l /system/bin/su /system/xbin/su /sbin/su /su/bin/su /vendor/bin/su /system/app/Superuser.apk /data/adb /data/adb/modules /data/local/tmp 2>&1; true'
run env            "$DV/environment.txt"       "${ADB[@]}" shell 'env; echo; echo $PATH'
run ps             "$DV/processes.txt"         "${ADB[@]}" shell 'ps -A -f 2>/dev/null || ps -ef 2>/dev/null || ps'
# SELinux label per process: an app process running in a privileged domain (or su/magisk) stands out.
run ps_selinux     "$DV/processes_selinux.txt" "${ADB[@]}" shell 'ps -A -Z 2>/dev/null || ps -Z'
run top            "$DV/top.txt"               "${ADB[@]}" shell 'top -b -n 1 2>/dev/null || top -n 1'
run net_ip         "$DV/net_ip.txt"            "${ADB[@]}" shell 'ip addr; echo; ip route; echo; ip rule; echo; ip neigh; echo; ip -s link'
run net_sockets    "$DV/net_sockets.txt"       "${ADB[@]}" shell 'ss -tunap 2>/dev/null || netstat -anp 2>/dev/null; echo; for f in tcp tcp6 udp udp6 raw raw6 unix arp dev route; do echo "== /proc/net/$f"; cat /proc/net/$f 2>&1; done'
run services_list  "$DV/service_list.txt"      "${ADB[@]}" shell 'service list; echo; cmd -l'
run settings_sys   "$DV/settings_system.txt"   "${ADB[@]}" shell settings list system
run settings_sec   "$DV/settings_secure.txt"   "${ADB[@]}" shell settings list secure
run settings_glob  "$DV/settings_global.txt"   "${ADB[@]}" shell settings list global
run security_opts  "$DV/security_relevant_settings.txt" "${ADB[@]}" shell \
  'for k in adb_enabled adb_wifi_enabled development_settings_enabled install_non_market_apps verifier_verify_adb_installs package_verifier_enable; do echo "global $k = $(settings get global $k)"; done; for k in enabled_accessibility_services accessibility_enabled enabled_notification_listeners enabled_input_methods default_input_method install_non_market_apps location_mode; do echo "secure $k = $(settings get secure $k)"; done'
run users          "$DV/users.txt"             "${ADB[@]}" shell 'pm list users; echo; cmd user list 2>&1'
# The ISO line carries the device's UTC offset, so device-local log times can be converted to UTC.
run date_tz        "$DV/device_date_tz.txt"    "${ADB[@]}" shell 'date; getprop persist.sys.timezone; date +%Y-%m-%dT%H:%M:%S%z'
# User-installed CA certificates (a user CA allows interception of apps' HTTPS traffic).
run user_ca        "$DV/user_ca_certs.txt"     "${ADB[@]}" shell 'ls -la /data/misc/user/*/cacerts-added 2>&1; true'
run logcat_all     "$CASE/logcat/logcat_all.txt"   "${ADB[@]}" logcat -d -b all -v threadtime
run logcat_crash   "$CASE/logcat/logcat_crash.txt" "${ADB[@]}" logcat -d -b crash -v threadtime

# ---------------------------------------------------------------- dumpsys
phase "dumpsys (per service)"
mapfile -t SERVICES < <("${ADB[@]}" shell dumpsys -l </dev/null 2>/dev/null | tr -d '\r' | awk 'NR>1 {gsub(/^[ \t]+/,""); if ($0!="") print}')
log INFO "dumpsys services found: ${#SERVICES[@]}"
QUIET_FAIL=1
declare -A DUMPSYS_SEEN=()
for s in "${SERVICES[@]}"; do
  # Service names come from the device and are passed to its shell: only plain names are used.
  if ! [[ "$s" =~ ^[A-Za-z0-9._:/-]{1,128}$ ]]; then
    log WARN "skipped a dumpsys service name that is not a plain name: $(printf '%q' "$s")"
    continue
  fi
  safe="${s//[^A-Za-z0-9._-]/_}"
  [ -z "${DUMPSYS_SEEN[$safe]:-}" ] || safe="${safe}_${#DUMPSYS_SEEN[@]}"
  DUMPSYS_SEEN[$safe]=1
  run "dumpsys:$s" "$CASE/dumpsys/$safe.txt" timeout 240 "${ADB[@]}" shell dumpsys "$s"
done
QUIET_FAIL=0

# --------------------------------------------------------------- packages
phase "package inventory"
PK="$CASE/packages"
run pm_full      "$PK/packages_full.txt"      "${ADB[@]}" shell pm list packages -f -i -U -u
run pm_3p        "$PK/packages_3p.txt"        "${ADB[@]}" shell pm list packages -f -3
run pm_system    "$PK/packages_system.txt"    "${ADB[@]}" shell pm list packages -f -s
run pm_enabled   "$PK/packages_enabled.txt"   "${ADB[@]}" shell pm list packages -e
run pm_disabled  "$PK/packages_disabled.txt"  "${ADB[@]}" shell pm list packages -d
run pm_installed "$PK/packages_installed_paths.txt" "${ADB[@]}" shell pm list packages -f
run pm_features  "$PK/features.txt"           "${ADB[@]}" shell pm list features
run pm_libs      "$PK/libraries.txt"          "${ADB[@]}" shell pm list libraries
run pm_instr     "$PK/instrumentation.txt"    "${ADB[@]}" shell pm list instrumentation
# Which components handle the intents that spyware, stalkerware and banking trojans rely on.
# "--components" (Android 10+) prints one component per line; older versions fall back to "--brief".
# Read-only queries of the package manager; nothing is started on the device.
pm_query() {   # pm_query LABEL OUTFILE activities|services|receivers "INTENT ARGS"...
  local label="$1" out="$2" kind="$3" i cmd=""; shift 3
  for i in "$@"; do
    cmd+="echo '== $i'; cmd package query-$kind --components $i 2>/dev/null || cmd package query-$kind --brief $i 2>&1; "
  done
  run "$label" "$out" "${ADB[@]}" shell "${cmd}true"
}
pm_query q_launcher  "$PK/launcher_activities.txt"         activities "-a android.intent.action.MAIN -c android.intent.category.LAUNCHER"
pm_query q_a11y      "$PK/query_accessibility.txt"         services   "-a android.accessibilityservice.AccessibilityService"
pm_query q_notif     "$PK/query_notification_listeners.txt" services  "-a android.service.notification.NotificationListenerService"
pm_query q_vpn       "$PK/query_vpn_services.txt"          services   "-a android.net.VpnService"
pm_query q_ime       "$PK/query_input_methods.txt"         services   "-a android.view.InputMethod"
pm_query q_autofill  "$PK/query_autofill.txt"              services   "-a android.service.autofill.AutofillService"
pm_query q_admin     "$PK/query_device_admin.txt"          receivers  "-a android.app.action.DEVICE_ADMIN_ENABLED"
pm_query q_boot      "$PK/query_boot_receivers.txt"        receivers  "-a android.intent.action.BOOT_COMPLETED" "-a android.intent.action.LOCKED_BOOT_COMPLETED"
pm_query q_sms       "$PK/query_sms_receivers.txt"         receivers  "-a android.provider.Telephony.SMS_RECEIVED" "-a android.provider.Telephony.SMS_DELIVER"
# Installer-source view: third-party apps not installed by a known store
tr -d '\r' <"$PK/packages_full.txt" | KNOWN_INSTALLERS_RE="$KNOWN_INSTALLERS_RE" awk '
  /\/data\/app\// && $0 !~ ("installer=(" ENVIRON["KNOWN_INSTALLERS_RE"] ")([[:space:]]|$)") {print}
' >"$PK/packages_sideloaded.txt"
log INFO "third-party apps with non-store installer: $(wc -l <"$PK/packages_sideloaded.txt")"

# ----------------------------------------------- device-supplied names in host paths
# Package names and device paths come from the device. A hostile device can return
# "../../x" or similar, so they are checked before they are used in a host path.
# valid_pkg NAME : true for a plausible Android package name (dot-separated segments of letters,
# digits and underscores; a few system packages such as "android" have no dot).
valid_pkg() { [[ "$1" =~ ^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$ ]] && [ "${#1}" -le 255 ]; }
# valid_remote_path P : absolute device path with no ".." component and no control characters.
valid_remote_path() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "/$1/" in */../*) return 1 ;; esac
  [[ "$1" != *[[:cntrl:]]* ]]
}
# reject_pkg RAW : a package name that is not valid is itself worth noting (a physical device does not
# return one), so it is logged, escaped so it cannot act on the terminal, and listed in FINDINGS.txt.
reject_pkg() {
  local raw; raw="$(printf '%q' "$1")"
  log WARN "package name from the device is not a valid Android package name, skipped: $raw"
  printf '%s\n' "$raw" >>"$PK/rejected_package_names.txt"
}
# unpack_apk APK DEST : unpack an APK for YARA with hard limits. APKs come from the device, so one
# can be a zip bomb or carry entry names such as "../x". Python's zipfile is used because it never
# creates symlinks, every entry is written below DEST only, and the bytes actually written are
# counted (the sizes a zip declares can be false). Limits: UNPACK_MAX_MB and UNPACK_MAX_FILES for one
# APK, UNPACK_TOTAL_MB for all unpacked APKs together (a device can hand over many APKs that each
# stay under the per-APK limits, so the total is checked against what is already on disk).
UNPACK_MAX_MB="${UNPACK_MAX_MB:-2048}";       [[ "$UNPACK_MAX_MB" =~ ^[0-9]+$ ]]    || UNPACK_MAX_MB=2048
UNPACK_MAX_FILES="${UNPACK_MAX_FILES:-50000}"; [[ "$UNPACK_MAX_FILES" =~ ^[0-9]+$ ]] || UNPACK_MAX_FILES=50000
UNPACK_TOTAL_MB="${UNPACK_TOTAL_MB:-8192}";   [[ "$UNPACK_TOTAL_MB" =~ ^[0-9]+$ ]]  || UNPACK_TOTAL_MB=8192
unpack_apk() {
  local apk="$1" dest="$2" why rc used left
  used="$(du -sb "${UNP:-$dest}" 2>/dev/null | cut -f1)"; used="${used:-0}"
  left=$((UNPACK_TOTAL_MB * 1048576 - used)); [ "$left" -gt 0 ] || left=0
  why="$(python3 -I - "$apk" "$dest" "$UNPACK_MAX_FILES" "$((UNPACK_MAX_MB * 1048576))" "$left" <<'PY' 2>&1
import os, stat, sys, zipfile
apk, dest, max_files, per_apk, left = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
max_bytes = min(per_apk, left)
try:
    zf = zipfile.ZipFile(apk)
    infos = zf.infolist()
    declared = sum(i.file_size for i in infos)
    if len(infos) > max_files or declared > max_bytes:
        print("declares %d entries and %d bytes (limits %d entries, %d bytes%s)" % (len(infos), declared, max_files, max_bytes,
              "; the total unpack budget has only %d bytes left" % left if left < per_apk else ""))
        sys.exit(3)
    root = os.path.realpath(dest)
    os.makedirs(root, exist_ok=True)
    written = 0
    for i in infos:
        if i.is_dir() or stat.S_ISLNK(i.external_attr >> 16):
            continue
        target = os.path.realpath(os.path.join(root, i.filename))
        if target == root or not target.startswith(root + os.sep):
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(i) as src, open(target, "wb") as out:
            while True:
                b = src.read(1 << 20)
                if not b:
                    break
                written += len(b)
                if written > max_bytes:
                    print("wrote more than %d bytes while unpacking" % max_bytes)
                    sys.exit(4)
                out.write(b)
except SystemExit:
    raise
except Exception as e:
    print("could not unpack: %s" % e)
    sys.exit(5)
PY
)"; rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -rf "$dest"
    log WARN "not unpacking $(basename "$apk") for YARA: $why"
    printf '%s\t%s\n' "$(basename "$(dirname "$apk")")/$(basename "$apk")" "$why" >>"$SC/apk_unpack_skipped.txt"
  fi
}

# ------------------------------------------------------------ APK pulling
APKDIR="$CASE/apks"
if [ "$APK_MODE" != "none" ]; then
  phase "APK pull ($APK_MODE)"
  if [ "$APK_MODE" = "all" ]; then SRC="$PK/packages_installed_paths.txt"; else SRC="$PK/packages_3p.txt"; fi
  mapfile -t PKGS < <(tr -d '\r' <"$SRC" | sed -n 's/^package:.*=\(.*\)$/\1/p' | LC_ALL=C sort -u)
  log INFO "packages to pull: ${#PKGS[@]}"
  PULLLOG="$CASE/logs/apk_pull.log"
  n=0
  for pkg in "${PKGS[@]}"; do
    n=$((n+1)); [ $((n % 25)) -eq 0 ] && log INFO "apk pull progress: $n/${#PKGS[@]}"
    if ! valid_pkg "$pkg"; then reject_pkg "$pkg"; continue; fi
    d="$APKDIR/$pkg"; mkdir -p "$d"
    "${ADB[@]}" shell pm path "$pkg" </dev/null 2>>"$PULLLOG" | tr -d '\r' | sed -n 's/^package://p' >"$d/remote_paths.txt"
    while IFS= read -r rp; do
      [ -n "$rp" ] || continue
      if ! valid_remote_path "$rp"; then
        log WARN "skipped an invalid device path for $pkg: $(printf '%q' "$rp")"
        FAILED+=("apk pull $pkg (invalid device path)"); continue
      fi
      if ! "${ADB[@]}" pull -a "$rp" "$d/" </dev/null >>"$PULLLOG" 2>&1; then
        FAILED+=("apk pull $pkg $rp")
      fi
    done <"$d/remote_paths.txt"
  done

  phase "APK hashing + analysis"
  HC="$PK/apk_hashes.csv"
  echo "sha256,sha1,md5,package,file,size" >"$HC"
  find "$APKDIR" -type f -name '*.apk' -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' f; do
    p="$(basename "$(dirname "$f")")"
    printf '%s,%s,%s,%s,%s,%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(sha1sum "$f" | cut -d' ' -f1)" \
      "$(md5sum "$f" | cut -d' ' -f1)" "$p" "${f#"$CASE"/}" "$(stat -c %s "$f")" >>"$HC"
  done
  log INFO "apks hashed: $(( $(wc -l <"$HC") - 1 ))"

  AA="$PK/apk_analysis"; mkdir -p "$AA"
  echo "package,file,signer_cert_sha256" >"$PK/apk_certs.csv"
  echo "package,permission" >"$PK/risky_permissions.csv"
  RISKY='BIND_ACCESSIBILITY_SERVICE|BIND_DEVICE_ADMIN|MANAGE_DEVICE_ADMINS|BIND_NOTIFICATION_LISTENER_SERVICE|BIND_VPN_SERVICE|REQUEST_INSTALL_PACKAGES|INSTALL_PACKAGES|DELETE_PACKAGES|SYSTEM_ALERT_WINDOW|READ_SMS|RECEIVE_SMS|SEND_SMS|READ_CALL_LOG|PROCESS_OUTGOING_CALLS|RECORD_AUDIO|CAPTURE_AUDIO_OUTPUT|ACCESS_BACKGROUND_LOCATION|READ_CONTACTS|MANAGE_EXTERNAL_STORAGE|QUERY_ALL_PACKAGES|WRITE_SECURE_SETTINGS|READ_LOGS|CHANGE_COMPONENT_ENABLED_STATE|READ_PRIVILEGED_PHONE_STATE|SET_DEBUG_APP|BIND_CARRIER_SERVICES'
  find "$APKDIR" -type f -name '*.apk' -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' f; do
    p="$(basename "$(dirname "$f")")"; b="$(basename "$f")"
    cert=""
    if have apksigner; then
      apksigner verify --print-certs "$f" >"$AA/$p.$b.sig.txt" 2>&1
      cert="$(grep -m1 -i 'certificate SHA-256 digest' "$AA/$p.$b.sig.txt" | awk '{print $NF}')"
    elif have unzip && have openssl; then
      cert="$(unzip -p "$f" 'META-INF/*.RSA' 'META-INF/*.DSA' 'META-INF/*.EC' 2>/dev/null \
        | openssl pkcs7 -inform DER -print_certs 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null \
        | head -1 | cut -d= -f2 | tr -d ':')"
    fi
    printf '%s,%s,%s\n' "$p" "$b" "${cert:-unknown}" >>"$PK/apk_certs.csv"
    if [ -n "$AAPT" ]; then
      "$AAPT" dump badging "$f" >"$AA/$p.$b.badging.txt" 2>&1
      sed -n "s/^uses-permission: name='\([^']*\)'.*/\1/p" "$AA/$p.$b.badging.txt" | grep -E "$RISKY" | sort -u \
        | while IFS= read -r perm; do printf '%s,%s\n' "$p" "$perm" >>"$PK/risky_permissions.csv"; done
    fi
  done
  [ -n "$AAPT" ] || log INFO "aapt/aapt2 not found: risky_permissions.csv will be empty (dumpsys package has full permission data)"
fi

# --------------------------------------------------------- files / sdcard
phase "file listings and pulls"
FL="$CASE/files"; PULL="$FL/pulled"; mkdir -p "$PULL"
run ls_sdcard    "$FL/ls_sdcard_recursive.txt"   timeout 1800 "${ADB[@]}" shell 'ls -laR /sdcard 2>&1'
run ls_tmp       "$FL/ls_data_local_tmp.txt"     "${ADB[@]}" shell 'ls -laR /data/local/tmp 2>&1'
run ls_android   "$FL/ls_sdcard_android.txt"     "${ADB[@]}" shell 'ls -la /sdcard/Android /sdcard/Android/data /sdcard/Android/media /sdcard/Android/obb 2>&1'
run ls_hidden    "$FL/find_hidden_sdcard.txt"    timeout 1800 "${ADB[@]}" shell "find /sdcard -name '.*' 2>/dev/null"
run ls_exec      "$FL/find_exec_like_sdcard.txt" timeout 1800 "${ADB[@]}" shell "find /sdcard \( -name '*.apk' -o -name '*.dex' -o -name '*.jar' -o -name '*.so' -o -name '*.sh' -o -name '*.elf' \) 2>/dev/null"

pull_one() {
  local remote="$1" dest name
  name="$(printf '%s' "$1" | sed 's#^/##; s#[^A-Za-z0-9._-]#_#g')"
  dest="$PULL/$name"
  mkdir -p "$dest"
  log INFO "pull $remote"
  # The adb log goes to logs/, not into files/pulled/: pulled_sha256.txt and the scans
  # below must cover device data only.
  run "pull:$remote" "$CASE/logs/pull_$name.log" "${ADB[@]}" pull -a "$remote" "$dest/"
}
case "$SDCARD_MODE" in
  full)     pull_one /sdcard ;;
  targeted) for r in /sdcard/Download /sdcard/Documents /sdcard/Android/media /data/local/tmp; do pull_one "$r"; done ;;
esac
for r in "${EXTRA_PULLS[@]}"; do pull_one "$r"; done
( cd "$PULL" && find . -type f -print0 | xargs -0 -r -n 64 sha256sum | LC_ALL=C sort -k2 ) >"$FL/pulled_sha256.txt" 2>/dev/null
log INFO "pulled files hashed: $(wc -l <"$FL/pulled_sha256.txt")"

# -------------------------------------------------------------- bugreport
if [ "$SKIP_BUGREPORT" -eq 0 ]; then
  phase "bugreport"
  run bugreport "$CASE/bugreport/bugreport_cmd.log" timeout 3600 "${ADB[@]}" bugreport "$CASE/bugreport/bugreport.zip"
fi

# ------------------------------------------------------------- adb backup
if [ "$SKIP_BACKUP" -eq 0 ]; then
  phase "adb backup"
  log INFO "UNLOCK THE DEVICE and confirm the backup prompt on screen (timeout ${BACKUP_TIMEOUT}s)."
  run adb_backup "$CASE/backup/adb_backup_cmd.log" timeout "$BACKUP_TIMEOUT" "${ADB[@]}" backup -apk -obb -shared -all -system -nocompress -f "$CASE/backup/backup.ab"
  if [ -f "$CASE/backup/backup.ab" ]; then
    log INFO "adb backup size: $(stat -c %s "$CASE/backup/backup.ab") bytes"
  fi
fi

# -------------------------------------------------------------- androidqf
# run_androidqf ARGS... : run androidqf and undo two side effects it has on the folder that holds
# its binary (checked against the androidqf 1.8.3 source):
#  - when it finishes it deletes the file named "adb" in that folder, assuming it unpacked it
#    there. An adb that was already there (androidqf kept next to platform-tools, say) is copied
#    first and put back.
#  - with a key.txt in that folder it writes an age-encrypted <uuid>.zip.age there instead of
#    into -o, and deletes the -o folder. The archive is moved into the case.
run_androidqf() {
  local qfdir keep="" rc f old
  local -a age_before=()
  qfdir="$(dirname "$ANDROIDQF_BIN")"
  if [ -e "$qfdir/adb" ] || [ -L "$qfdir/adb" ]; then
    keep="$(mktemp -d "${TMPDIR:-/tmp}/adbkeep.XXXXXX" 2>/dev/null)" && cp -a "$qfdir/adb" "$keep/adb" \
      || { log WARN "could not copy $qfdir/adb; androidqf will delete it when it finishes"; keep=""; }
  fi
  if [ -f "$qfdir/key.txt" ]; then
    log WARN "key.txt is next to androidqf: it writes an encrypted <uuid>.zip.age, which MVT cannot read until it is decrypted"
    mapfile -t age_before < <(find "$qfdir" -maxdepth 1 -name '*.zip.age' 2>/dev/null)
  fi
  run_tty androidqf "$ANDROIDQF_BIN" "$@"
  rc=$?
  if [ -n "$keep" ]; then
    if [ ! -e "$qfdir/adb" ] && [ ! -L "$qfdir/adb" ]; then
      cp -a "$keep/adb" "$qfdir/adb" && log INFO "put back $qfdir/adb (androidqf deletes the adb next to it when it finishes)"
    fi
    rm -f "$keep/adb"; rmdir "$keep" 2>/dev/null
  fi
  if [ -f "$qfdir/key.txt" ]; then
    mkdir -p "$CASE/androidqf"
    for f in "$qfdir"/*.zip.age; do
      [ -f "$f" ] || continue
      for old in "${age_before[@]}"; do [ "$old" != "$f" ] || continue 2; done
      mv "$f" "$CASE/androidqf/" && log INFO "moved androidqf's encrypted archive into the case: androidqf/$(basename "$f")"
    done
  fi
  return "$rc"
}

QF_TARGET=""
if [ "$SKIP_QF" -eq 0 ]; then
  phase "androidqf (interactive: answer its prompts)"
  log INFO "androidqf asks about a backup, intrusion logs and which APKs to download, and waits for Enter when it has finished."
  # "-fast", not "-f": in androidqf 1.8.3 "-f" is registered to verbose mode, so it never enabled fast mode.
  QFARGS=(-s "$SERIAL" -o "$CASE/androidqf" -v)
  [ "$QF_FAST" -eq 1 ] && QFARGS+=(-fast)
  run_androidqf "${QFARGS[@]}"
  # With -o, androidqf writes acquisition.json at the top of that folder. Deeper copies are not
  # used: its tmp/ module copies files from the device, which can carry any name.
  if [ -f "$CASE/androidqf/acquisition.json" ]; then
    QF_TARGET="$CASE/androidqf"
  else
    # a zipped acquisition, accepted only if it holds acquisition.json (bugreport.zip does not)
    QF_TARGET="$(find "$CASE/androidqf" -maxdepth 2 -name '*.zip' -print0 2>/dev/null | python3 -I -c '
import sys, zipfile
for p in sys.stdin.buffer.read().split(b"\0"):
    if not p:
        continue
    p = p.decode(errors="surrogateescape")
    try:
        if any(n.rsplit("/", 1)[-1] == "acquisition.json" for n in zipfile.ZipFile(p).namelist()):
            print(p)
            break
    except Exception:
        pass
')"
  fi
  if [ -n "$QF_TARGET" ]; then
    log INFO "androidqf output: $QF_TARGET"
  elif compgen -G "$CASE/androidqf/*.zip.age" >/dev/null; then
    log WARN "androidqf output is encrypted (androidqf/*.zip.age); MVT skipped it. Decrypt with: age -d -i <private key> -o acq.zip <file>.zip.age, then run mvt-android check-androidqf acq.zip"
  else
    log WARN "androidqf output not found under $CASE/androidqf"
  fi
fi

# -------------------------------------------------------------------- MVT
phase "MVT analysis"
MV="$CASE/mvt"
# --list-modules still requires an existing path argument in MVT 2026.11.30; "$MV" only has to exist.
mvt-android check-androidqf --list-modules "$MV" >"$MV/modules_androidqf.txt" 2>&1 </dev/null
mvt-android check-bugreport --list-modules "$MV" >"$MV/modules_bugreport.txt" 2>&1 </dev/null
mvt-android check-backup --list-modules "$MV"    >"$MV/modules_backup.txt"    2>&1 </dev/null

if [ -n "$QF_TARGET" ]; then
  QFV=(); [ "$VT" -eq 1 ] && QFV=(-V -d "$VT_DELAY")
  # The key reaches MVT through the environment of this one command (never argv/logs).
  MVT_VT_API_KEY="$VT_KEY" run_tee mvt_check_androidqf "$CASE/logs/mvt_check_androidqf.log" \
    mvt-android check-androidqf -o "$MV/androidqf" -H "${QFV[@]}" "${IOCARGS[@]}" "$QF_TARGET"
fi
if [ -f "$CASE/bugreport/bugreport.zip" ]; then
  run_tee mvt_check_bugreport "$CASE/logs/mvt_check_bugreport.log" \
    mvt-android check-bugreport -o "$MV/bugreport" "${IOCARGS[@]}" "$CASE/bugreport/bugreport.zip"
fi
if [ -f "$CASE/backup/backup.ab" ] && [ "$(stat -c %s "$CASE/backup/backup.ab")" -gt 1024 ]; then
  run_tee mvt_check_backup "$CASE/logs/mvt_check_backup.log" \
    mvt-android check-backup -o "$MV/backup" "${IOCARGS[@]}" "$CASE/backup/backup.ab"
elif [ -f "$CASE/backup/backup.ab" ]; then
  log WARN "adb backup is empty/too small (<=1 KiB); newer apps opt out of adb backup, or it was declined on the device"
fi
if [ -n "$INTRUSION_LOGS" ]; then
  run_tee mvt_check_intrusion "$CASE/logs/mvt_check_intrusion_logs.log" \
    mvt-android check-intrusion-logs -o "$MV/intrusion_logs" "${IOCARGS[@]}" "$INTRUSION_LOGS"
fi

# --------------------------------------------------------------- scanning
phase "scanning pulled material"
SC="$CASE/scans"

# 1) sha256 IOC match against APK hashes and pulled-file hashes
: >"$SC/ioc_hash_hits.txt"
if [ -s "$HASH_IOCS" ]; then
  for t in "$PK/apk_hashes.csv" "$FL/pulled_sha256.txt"; do
    [ -f "$t" ] && grep -i -F -f "$HASH_IOCS" "$t" >>"$SC/ioc_hash_hits.txt"
  done
fi
# MD5 / SHA-1 against the APK hash table (columns: sha256,sha1,md5,package,file,size).
# Exact column match, so a hash can not hit inside an unrelated field.
if [ -f "$PK/apk_hashes.csv" ] && { [ -s "$HASH_IOCS_SHA1" ] || [ -s "$HASH_IOCS_MD5" ]; }; then
  awk -F, -v s1="$HASH_IOCS_SHA1" -v m5="$HASH_IOCS_MD5" '
    BEGIN { while ((getline l < s1) > 0) a[l] = 1; while ((getline l < m5) > 0) b[l] = 1 }
    NR > 1 && (($2 in a) || ($3 in b)) { print }' "$PK/apk_hashes.csv" >>"$SC/ioc_hash_hits.txt"
fi
log INFO "hash IOC hits (sha256/sha1/md5 vs APKs and pulled files): $(wc -l <"$SC/ioc_hash_hits.txt")"

# 2) executable-looking content in pulled files (type vs extension)
if have file; then
  find "$PULL" -type f -print0 2>/dev/null | xargs -0 -r -n 200 file -- >"$SC/file_types.txt" 2>/dev/null
  grep -E 'ELF|Dalvik dex|Android package|PE32|Mach-O|shell script|Python script|Java archive' "$SC/file_types.txt" >"$SC/flagged_executables.txt" 2>/dev/null
  log INFO "executable-like pulled files: $(wc -l <"$SC/flagged_executables.txt")"
fi

# 3) YARA: the bundled rules/mobile_threats.yar (unless --no-builtin-yara) plus any --yara rules.
#    Third-party APKs are unpacked first so rules can see dex/resources, not only the
#    compressed container. yara takes one target per run, so each folder is scanned separately.
declare -a ALL_YARA=()
if [ "$USE_BUILTIN_YARA" -eq 1 ]; then
  if [ -f "$BUILTIN_YARA" ]; then ALL_YARA+=("$BUILTIN_YARA"); else log WARN "bundled YARA rules not found: $BUILTIN_YARA"; fi
fi
ALL_YARA+=(${YARA_RULES[@]+"${YARA_RULES[@]}"})
if [ "${#ALL_YARA[@]}" -gt 0 ]; then
  if have yara; then
    TARGETS=("$APKDIR" "$PULL")
    if [ "$APK_MODE" != "none" ] && have python3; then
      UNP="$CASE/scans/apk_unpacked"; mkdir -p "$UNP"
      tr -d '\r' <"$PK/packages_3p.txt" | sed -n 's/^package:.*=\(.*\)$/\1/p' | while IFS= read -r pkg; do
        valid_pkg "$pkg" || continue
        for a in "$APKDIR/$pkg"/*.apk; do
          [ -f "$a" ] && unpack_apk "$a" "$UNP/$pkg/$(basename "${a%.apk}")"
        done
      done
      TARGETS+=("$UNP")
    fi
    declare -A YARA_NAMES=()
    for r in "${ALL_YARA[@]}"; do
      name="$(basename "$r")"; name="${name//[^A-Za-z0-9._-]/_}"
      # two rule sets with the same name (from different folders) get separate results files
      [ -z "${YARA_NAMES[$name]:-}" ] || name="${name}_${#YARA_NAMES[@]}"
      YARA_NAMES[$name]=1
      : >"$SC/yara_${name}.txt"
      mapfile -t RFILES < <( if [ -d "$r" ]; then find "$r" -type f \( -name '*.yar' -o -name '*.yara' \) | LC_ALL=C sort; else printf '%s\n' "$r"; fi )
      [ "${#RFILES[@]}" -gt 0 ] || echo "no *.yar/*.yara files in $r" >>"$SC/yara_${name}.err"
      for rf in "${RFILES[@]}"; do
        for t in "${TARGETS[@]}"; do
          [ -d "$t" ] || continue
          ystart="$(ts)"
          yara -w -r -s "$rf" "$t" >>"$SC/yara_${name}.txt" 2>>"$SC/yara_${name}.err"; yrc=$?
          printf '%s\t%s\trc=%s\t%s\t%s\n' "$ystart" "$(ts)" "$yrc" "yara:$name" "$(printf '%q ' yara -w -r -s "$rf" "$t")" >>"$CMDLOG"
          [ "$yrc" -eq 0 ] || FAILED+=("yara:$name ${t#"$CASE"/} (rc=$yrc)")
        done
      done
      [ -s "$SC/yara_${name}.err" ] || rm -f "$SC/yara_${name}.err"
      log INFO "yara $name: $(grep -vc '^0x' "$SC/yara_${name}.txt") match(es)$( [ ! -s "$SC/yara_${name}.err" ] || echo "; ERRORS in scans/yara_${name}.err")"
    done
  else
    if [ "${#YARA_RULES[@]}" -gt 0 ]; then log WARN "--yara given but yara is not installed"; else log INFO "yara not installed: bundled YARA rules not run"; fi
  fi
fi

# 4) ClamAV (run freshclam beforehand for current signatures)
if have clamscan; then
  # clamscan exits 1 when something is found; that is a finding, not a failure
  clamav_scan "$APKDIR" "$PULL"
fi

# ------------------------------------------------------- heuristic analysis
# forensic_analyzer.py reads the whole case (device state, packages, APKs, logs, MVT and scanner
# output) and writes analysis/. It runs before the manifest, so its output is hashed with the case.
if [ "$SKIP_ANALYSIS" -eq 0 ]; then
  phase "heuristic analysis (backdoors, spyware, stalkerware, root/hooking, IOCs)"
  if [ ! -f "$ANALYZER" ]; then
    log WARN "forensic_analyzer.py not found next to this script ($ANALYZER); analysis skipped"
  elif ! python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
    log WARN "the analyzer needs Python 3.8 or newer ($(python3 -V 2>&1)); analysis skipped"
  else
    AARGS=(analyze "$CASE" --platform android --out "$CASE/analysis")
    [ -z "$BASELINE" ] || AARGS+=(--baseline "$BASELINE")
    [ "$BUNDLED_IOCS" -eq 1 ] || AARGS+=(--no-bundled-iocs)
    run_tee analyzer "$CASE/logs/analyzer.log" python3 -I "$ANALYZER" "${AARGS[@]}"
  fi
fi

phase "complete"
log INFO "acquisition + analysis steps finished; finalizing case"
exit 0
