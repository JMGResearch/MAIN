#!/usr/bin/env bash
#
# ios_forensic.sh - iOS acquisition + analysis orchestrator (Linux)
#
# Wraps: libimobiledevice tools (idevice_id, ideviceinfo, idevicepair,
# idevicebackup2, idevicecrashreport, idevicesyslog, idevicediagnostics,
# ideviceinstaller, ideviceprovision, idevicedate), mvt-ios, and optionally
# pymobiledevice3, yara, clamscan, python3 (stdlib only).
#
# Every output goes under one timestamped case folder created automatically.
# All commands are logged (UTC start/end + exit code); the whole case is hashed
# (SHA256SUMS) at the end.
#
# What this can and cannot get: without a jailbreak / full-filesystem tool, the
# reachable data is: lockdown/device info, installed apps, provisioning and
# configuration profiles, crash reports, live syslog, diagnostics, an iTunes-
# style backup (best encrypted), and a sysdiagnose you trigger by hand. MVT
# analyses the backup (check-backup). The sysdiagnose is kept and passed to
# check-sysdiagnose, which in MVT 2026.11.30 only records device details (no
# indicator matching); review the archive by hand.
# Full-filesystem dumps (mvt-ios check-fs) need a separate acquisition method.
#
# After acquisition, forensic_analyzer.py (next to this script, Python 3.8+
# standard library only) checks the case for spyware, stalkerware, MDM/profile
# abuse, jailbreak traces and known-bad indicators and writes analysis/
# (report.html, findings.txt/json, apps.csv, timeline.csv). The YARA rules
# bundled in rules/mobile_threats.yar are used whenever yara is installed.
#
# Requires Linux with GNU coreutils/findutils/grep (find -print0, stat, xargs -P).
# No install locations or usernames are assumed; tools come from PATH.
#
# Written against MVT 2026.11.30 and libimobiledevice 1.3.0 man pages;
# tested on physical iOS devices.
#
set -uo pipefail
umask 077

SCRIPT_VERSION="2.0.0"

# ----------------------------------------------------------------- defaults
CASE_ID=""
EXAMINER="${SUDO_USER:-${USER:-unknown}}"
UDID=""
OUTROOT="$PWD/cases"
SYSLOG_SECONDS=60
SYSDIAGNOSE=0
SKIP_BACKUP=0
ENCRYPT=0
FAST=0
AUTO_INSTALL=0
OUT_GIVEN=0
BACKUP_TOOL="idevicebackup2"
BACKUP_DEBUG=0
STALL_TIMEOUT=900
STALLED=0
STALL_N=0             # stall_diag_N.txt numbering, continued across backup attempts
DROPPED=0
OFFLINE=0
ARCHIVE=0
LOCK=1
declare -a EXTRA_IOCS=() IOC_DIRS=() YARA_RULES=() FAILED=() PHASES=()
QUIET_FAIL=0
OK_RC=0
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
Usage: ios_forensic.sh [options]

  -c, --case ID           Case ID (default: ios_<UTC timestamp>)
  -e, --examiner NAME     Examiner name recorded in case_info.txt
  -u, --udid UDID         Device UDID (required if more than one device attached)
  -o, --out DIR           Output root (default: asks interactively; ./cases if non-interactive)
  -i, --ioc FILE          Extra STIX2 IOC file (repeatable)
      --ioc-dir DIR       Load every *.stix2 directly inside DIR as extra IOCs (repeatable)
  -y, --yara PATH         Extra YARA rules file or directory (repeatable). The bundled
                          rules/mobile_threats.yar are used too, unless --no-builtin-yara
      --no-builtin-yara   Do not use the bundled YARA rules
      --syslog-seconds N  Live syslog capture length (default 60, 0 = skip)
      --sysdiagnose       Capture a sysdiagnose via pymobiledevice3 (you trigger it
                          on the device: Power + Vol Up + Vol Down briefly) and
                          run mvt-ios check-sysdiagnose on it (MVT 2026.11.30 only
                          records device details there; no indicator matching)
      --encrypt-backup    If the device backup is not encrypted, enable backup
                          encryption (interactive password) before backing up.
                          This changes a device setting until turned off again:
                          idevicebackup2 -u UDID encryption off
      --skip-backup       Skip the backup (and MVT backup analysis)
      --fast              mvt-ios check-backup --fast
      --offline           Do not run "mvt-ios download-iocs"
      --archive           Create <case>.tar.gz + .sha256 next to the case folder
      --no-lock           Do not chmod -R a-w the case folder at the end
      --skip-analysis     Do not run forensic_analyzer.py on the case at the end
      --baseline PATH     Earlier case (or its analysis/ folder) of the same device: the
                          analysis lists what is new since then (apps, profiles, findings)
      --no-bundled-iocs   The analysis uses only the case's IOCs, not extra_iocs/*.stix2
      --note TEXT         Free-text note recorded in case_info.txt (authority, reason...)
      --auto-install      Install missing tools without asking (apt packages, pipx)
      --backup-tool T     idevicebackup2 (default) or pymobiledevice3
      --backup-debug      Run idevicebackup2 with -d (protocol debug log in logs/)
      --stall-timeout N   Seconds without any new data in the backup folder before the
                          backup is treated as stalled (default 900, 0 = never)
  -h, --help              Show this help

Environment:
  MVT_IOS_BACKUP_PASSWORD   backup password for decrypt-backup (otherwise prompted;
                            never placed on a command line)
EOF
}

# ------------------------------------------------------------ arg parsing
while [ $# -gt 0 ]; do
  case "$1" in
    -c|--case)            CASE_ID="${2:?}"; shift 2 ;;
    -e|--examiner)        EXAMINER="${2:?}"; shift 2 ;;
    -u|--udid)            UDID="${2:?}"; shift 2 ;;
    -o|--out)             OUTROOT="${2:?}"; OUT_GIVEN=1; shift 2 ;;
    -i|--ioc)             EXTRA_IOCS+=("${2:?}"); shift 2 ;;
    --ioc-dir)            IOC_DIRS+=("${2:?}"); shift 2 ;;
    -y|--yara)            YARA_RULES+=("${2:?}"); shift 2 ;;
    --no-builtin-yara)    USE_BUILTIN_YARA=0; shift ;;
    --skip-analysis)      SKIP_ANALYSIS=1; shift ;;
    --baseline)           BASELINE="${2:?}"; shift 2 ;;
    --no-bundled-iocs)    BUNDLED_IOCS=0; shift ;;
    --note)               CASE_NOTE="${2?}"; shift 2 ;;
    --syslog-seconds)     SYSLOG_SECONDS="${2:?}"; shift 2 ;;
    --sysdiagnose)        SYSDIAGNOSE=1; shift ;;
    --encrypt-backup)     ENCRYPT=1; shift ;;
    --skip-backup)        SKIP_BACKUP=1; shift ;;
    --fast)               FAST=1; shift ;;
    --offline)            OFFLINE=1; shift ;;
    --archive)            ARCHIVE=1; shift ;;
    --no-lock)            LOCK=0; shift ;;
    --auto-install)       AUTO_INSTALL=1; shift ;;
    --backup-tool)        BACKUP_TOOL="${2:?}"; shift 2 ;;
    --backup-debug)       BACKUP_DEBUG=1; shift ;;
    --stall-timeout)      STALL_TIMEOUT="${2:?}"; shift 2 ;;
    -h|--help)            usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$BACKUP_TOOL" in idevicebackup2|pymobiledevice3) ;; *) echo "bad --backup-tool" >&2; exit 2 ;; esac
case "$STALL_TIMEOUT" in ''|*[!0-9]*) echo "bad --stall-timeout" >&2; exit 2 ;; esac
case "$SYSLOG_SECONDS" in ''|*[!0-9]*) echo "bad --syslog-seconds" >&2; exit 2 ;; esac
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
  if [ "$1" = "idevice_id" ] || [ "$1" = "ideviceinfo" ] || [ "$1" = "idevicepair" ] || [ "$1" = "idevicebackup2" ]; then
    echo "  Install the libimobiledevice command-line utilities and usbmuxd (package names vary by distro)." >&2
  fi
  if [ -n "$INVOKER_HOME" ]; then
    echo "  Running under sudo resets PATH. Either run without sudo, or keep your PATH:" >&2
    echo "    sudo env \"PATH=\$PATH\" $0 ..." >&2
  fi
  exit 1
}

# run LABEL OUTFILE CMD...  : capture stdout to OUTFILE, stderr to OUTFILE.stderr,
# log command + UTC times + rc to commands.tsv, never abort the script.
# OK_RC: one extra exit code treated as success (e.g. 124 for timeout).
run() {
  local label="$1" out="$2" start rc; shift 2
  mkdir -p "$(dirname "$out")"
  start=$(ts)
  # Started in the background and waited on: bash runs a trap only after a foreground
  # command ends, so a hung tool (for example one stuck on a dead USB link) would make
  # Ctrl-C do nothing. "wait" is interrupted by the signal and the trap kills the tool.
  "$@" >"$out" 2>"$out.stderr" </dev/null &
  wait "$!"
  rc=$?
  [ -s "$out.stderr" ] || rm -f "$out.stderr"
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  [ "$OK_RC" -ne 0 ] && [ "$rc" -eq "$OK_RC" ] && rc=0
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

# run_tee LABEL OUTFILE CMD... : stdin stays attached, output shown live.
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

# run_tty LABEL CMD... : fully interactive.
run_tty() {
  local label="$1" start rc; shift
  start=$(ts)
  "$@"
  rc=$?
  printf '%s\t%s\trc=%s\t%s\t%s\n' "$start" "$(ts)" "$rc" "$label" "$(printf '%q ' "$@")" >>"$CMDLOG"
  if [ "$rc" -ne 0 ]; then FAILED+=("$label (rc=$rc)"); log WARN "$label failed (rc=$rc)"; fi
  return "$rc"
}

# stall_diag N BDIR LOGFILE [HEADLINE] : snapshot written when a backup stops making progress
# or the phone drops off USB.
stall_diag() {
  local f="$BK/stall_diag_$1.txt"
  {
    echo "${4:-stall detected: $(ts)  (backup folder size unchanged for ${STALL_TIMEOUT}s)}"
    echo; echo "== host free space";            df -h "$BK" 2>&1
    echo; echo "== backup folder size, this attempt (bytes)"; backup_size "$2" 2>&1
    echo; echo "== 25 most recently written files (the path shows where it stopped)"
    find "$2" -type f -printf '%T+ %s %p\n' 2>/dev/null | sort -r | head -n 25
    echo; echo "== last 40 lines of the backup log"
    tr '\r' '\n' <"$3" | tail -n 40
    echo; echo "== device still reachable?"
    idevice_id -l 2>&1
    idevicepair -u "$UDID" validate 2>&1
    ideviceinfo -u "$UDID" -k ProductVersion 2>&1
    echo; echo "== usbmuxd";                    pgrep -a usbmuxd 2>&1
    echo; echo "== kernel log tail (USB resets / disconnects)"; { dmesg -T 2>/dev/null || dmesg 2>&1; } | tail -n 60
  } >"$f" 2>&1
  log WARN "stall diagnostics written: ${f#"$CASE"/}"
}

# wait_for_device SECONDS : poll until the target UDID is listed on USB again.
wait_for_device() {
  local limit="$1" waited=0 ids
  while [ "$waited" -lt "$limit" ]; do
    ids="$(timeout 8 idevice_id -l 2>/dev/null | tr -d '\r')"
    case $'\n'"$ids"$'\n' in *$'\n'"$UDID"$'\n'*) return 0 ;; esac
    sleep 5; waited=$((waited + 5))
  done
  return 1
}

# backup_size BDIR : bytes written by the current attempt. Earlier attempts kept as
# partial_attempt_N and the stall_diag_N.txt files are left out, so the status line shows
# this attempt only and writing diagnostics does not count as backup progress.
backup_size() { du -sb --exclude='partial_attempt_*' --exclude='stall_diag_*' "$1" | cut -f1; }

# backup_watched LABEL LOGFILE BDIR CMD... : run a backup in the background and
# watch the backup folder. If its size does not change for STALL_TIMEOUT seconds
# it is treated as stalled: diagnostics are saved and (after asking, if
# interactive) the process is stopped. Sets STALLED=1 in that case.
backup_watched() {
  local label="$1" out="$2" bdir="$3" start rc pid size last="" changed now ans gone=0 ids
  local t0 prev_size="" prev_t human rate pct el filebar
  shift 3
  start=$(ts); STALLED=0; DROPPED=0
  mkdir -p "$(dirname "$out")"
  # Bash starts background jobs with SIGINT ignored. The stall handling below stops the tool
  # with SIGINT first (a clean stop), so the default action is restored for this job; without
  # it a tool that keeps the default handler (pymobiledevice3) ignores the signal.
  ( trap - INT; export PYTHONUNBUFFERED=1; exec "$@" ) >"$out" 2>&1 </dev/null &
  pid=$!
  changed=$(date +%s); t0="$changed"; prev_t="$changed"
  while kill -0 "$pid" 2>/dev/null; do
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -0 "$pid" 2>/dev/null || break
    size="$(backup_size "$bdir" 2>/dev/null)"
    now=$(date +%s)
    # Status line. idevicebackup2 prints two kinds of bars: "NN% Finished" is the whole
    # backup; "NN% (x MB/y GB)" is only the file being transferred and can sit at 0%
    # for a long time while one multi-GB file arrives. The byte count and rate are the
    # reliable signs of progress.
    human="${size:-?}"
    if [[ "$size" =~ ^[0-9]+$ ]]; then human="$(numfmt --to=iec-i --suffix=B "$size" 2>/dev/null || echo "$size")"; fi
    rate="?"
    if [[ "$size" =~ ^[0-9]+$ ]] && [[ "$prev_size" =~ ^[0-9]+$ ]] && [ "$now" -gt "$prev_t" ]; then
      rate="$(( (size - prev_size) / (now - prev_t) / 1048576 ))"
    fi
    prev_size="$size"; prev_t="$now"
    el=$((now - t0))
    pct="$(tail -c 20000 "$out" 2>/dev/null | tr '\r' '\n' | grep -o '[0-9]\+% Finished' | tail -n 1 | cut -d' ' -f1)"
    filebar="$(tail -c 400 "$out" 2>/dev/null | tr '\r' '\n' | grep -o '[0-9]\+% ([^)]*)' | tail -n 1)"
    printf '\r%02d:%02d:%02d | %s in backup | %s MiB/s | overall %s | current file %s        ' \
      "$((el / 3600))" "$((el % 3600 / 60))" "$((el % 60))" "$human" "$rate" "${pct:--}" "${filebar:--}" >&2
    # The backup tool does not notice when the phone drops off USB; it just hangs. If the
    # phone is not listed for 3 checks in a row (about 30 s), stop and save diagnostics.
    ids="$(timeout 8 idevice_id -l 2>/dev/null | tr -d '\r')"
    case $'\n'"$ids"$'\n' in *$'\n'"$UDID"$'\n'*) gone=0 ;; *) gone=$((gone + 1)) ;; esac
    if [ "$gone" -ge 3 ]; then
      STALL_N=$((STALL_N + 1)); echo >&2
      DROPPED=1; STALLED=1
      log WARN "the phone has not been listed on USB for about 30 s (it dropped off the bus); stopping the backup"
      stall_diag "$STALL_N" "$bdir" "$out" "phone dropped off USB, detected: $(ts)"
      kill -TERM "$pid" 2>/dev/null; sleep 3
      kill -KILL "$pid" 2>/dev/null
      break
    fi
    if [ "$size" != "$last" ]; then last="$size"; changed=$now; fi
    if [ "$STALL_TIMEOUT" -gt 0 ] && [ $((now - changed)) -ge "$STALL_TIMEOUT" ]; then
      STALL_N=$((STALL_N + 1)); echo >&2
      stall_diag "$STALL_N" "$bdir" "$out"
      if [ "$IS_TTY" -eq 1 ]; then
        read -r -p "No new backup data for ${STALL_TIMEOUT}s. Keep waiting? [y/N] " ans
        case "$ans" in y|Y|yes|YES) changed=$(date +%s); continue ;; esac
      fi
      STALLED=1
      log WARN "backup stalled; stopping it"
      # up to 15 s for a clean stop, then 5 s after TERM; stop waiting once the tool is gone
      kill -INT "$pid" 2>/dev/null
      for _ in {1..15}; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
      kill -TERM "$pid" 2>/dev/null
      for _ in {1..5}; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
      kill -KILL "$pid" 2>/dev/null
      break
    fi
  done
  echo >&2
  wait "$pid" 2>/dev/null; rc=$?
  if [ "$DROPPED" -eq 1 ]; then rc=125; elif [ "$STALLED" -eq 1 ]; then rc=124; fi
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

# ------------------------------------------- hard requirements (no case dir yet)
preflight_tools() {
  need_tool sha256sum
  require_tool python3 apt python3
  local t
  for t in idevice_id ideviceinfo idevicepair idevicebackup2; do
    require_tool "$t" apt libimobiledevice-utils usbmuxd
  done
  require_tool mvt-ios pipx mvt
  if [ "$SYSDIAGNOSE" -eq 1 ] || [ "$BACKUP_TOOL" = "pymobiledevice3" ]; then
    require_tool pymobiledevice3 pipx pymobiledevice3
  fi
  local names=() pkgs=()
  opt() { resolve_tool "$1" || { names+=("$1"); pkgs+=("$2"); }; }
  opt ideviceinstaller ideviceinstaller; opt yara yara; opt clamscan clamav; opt file file
  if [ "${#names[@]}" -gt 0 ]; then
    echo "Optional tools not installed: ${names[*]}" >&2
    if ask_yn "Install them now (OS packages: ${pkgs[*]})?"; then
      apt_install "${pkgs[@]}" || echo "Optional install failed; continuing without them." >&2
    fi
  fi
  if ! resolve_tool pymobiledevice3; then
    echo "Optional: pymobiledevice3 adds configuration-profile listing, app list, crash pull and sysdiagnose." >&2
    ask_yn "Install pymobiledevice3 with pipx (from PyPI)?" && pipx_install pymobiledevice3
  fi
}
preflight_tools
choose_outroot

# --------------------------------------------------------------- case dir
[ -n "$CASE_ID" ] || CASE_ID="ios_$(date -u +%Y%m%dT%H%M%SZ)"
CASE_ID="${CASE_ID//[^A-Za-z0-9._-]/_}"
CASE="$OUTROOT/${CASE_ID}"
[ ! -e "$CASE" ] || { echo "case folder already exists: $CASE" >&2; exit 1; }
mkdir -p "$CASE"/{logs,iocs/extra,device,apps,profiles,crash,syslog,diagnostics,sysdiagnose,backup,mvt,scans} \
  || { echo "cannot create $CASE" >&2; exit 1; }
CASE="$(cd "$CASE" && pwd)"
MAINLOG="$CASE/logs/main.log"
CMDLOG="$CASE/logs/commands.tsv"
printf 'start_utc\tend_utc\trc\tlabel\tcommand\n' >"$CMDLOG"

# ------------------------------------------------------------- finalizing
summarize_findings() {
  local out="$CASE/FINDINGS.txt"
  YARA_RULES_GIVEN="${#YARA_RULES[@]}" YARA_BUILTIN="$USE_BUILTIN_YARA" SKIP_ANALYSIS="$SKIP_ANALYSIS" \
    python3 -I - "$CASE" >"$out" 2>&1 <<'PY'
import json, os, sys
case = sys.argv[1]
mvt = os.path.join(case, "mvt")
total = 0
# A backup that did not finish cleanly can still hold enough for MVT to run, but then the result
# covers only what was copied. This is printed first so that a "0 detections" line below it is
# not read as a clean device.
ci = os.path.join(case, "case_info.txt")
if os.path.isfile(ci):
    for line in open(ci, errors="replace"):
        if line.startswith("backup_last_exit_code:"):
            parts = line.split(":", 1)[1].split()
            rc = parts[0] if parts else "?"
            if rc != "0":
                print("ATTENTION\tBACKUP INCOMPLETE (exit code %s): a clean MVT result below does not clear the device" % rc)
                print("-" * 60)
# Heuristic analysis (forensic_analyzer.py): it reads everything below and ranks it.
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
print("MVT detections (*_detected.json) and alerts.json")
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
for name in ("scans/flagged_executables.txt", "scans/interesting_paths.txt",
             "profiles/config_profiles.txt", "profiles/provisioning_list.txt"):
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
if os.path.isfile(ci):
    for line in open(ci, errors="replace"):
        if line.startswith("backup_"):
            print("BACKUP\t" + line.rstrip())
PY
}

write_report() {
  {
    echo "ios_forensic.sh $SCRIPT_VERSION"
    echo "case:       $CASE_ID"
    echo "examiner:   $EXAMINER"
    echo "device:     ${UDID:-none}"
    echo "finished:   $(ts)"
    echo
    echo "Phases:"
    printf '  - %s\n' "${PHASES[@]}"
    echo
    echo "Failed/non-zero commands: ${#FAILED[@]}"
    [ "${#FAILED[@]}" -eq 0 ] || printf '  - %s\n' "${FAILED[@]:0:200}"
    echo
    if [ -n "${BACKUP_RC:-}" ] && [ "$BACKUP_RC" != 0 ]; then
      echo "ATTENTION: BACKUP INCOMPLETE (exit code $BACKUP_RC). The backup did not finish cleanly; a clean MVT result does not clear the device."
      echo
    fi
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
  unset MVT_IOS_BACKUP_PASSWORD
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
# reap_children : stop every background job this script started (and their children)
# after Ctrl-C or SIGTERM. Only processes started here are touched.
reap_children() {
  local p k all=""
  for p in $(jobs -p 2>/dev/null); do
    all="$all $p $(pgrep -P "$p" 2>/dev/null | tr '\n' ' ')"
  done
  [ -n "${all// /}" ] || return 0
  for p in $all; do kill -TERM "$p" 2>/dev/null; done
  sleep 2
  for k in $all; do kill -0 "$k" 2>/dev/null && kill -KILL "$k" 2>/dev/null; done
  return 0
}
trap finalize EXIT
trap 'log WARN "signal received, stopping running tools and finalizing"; reap_children; exit 130' INT TERM

# --------------------------------------------------------------- preflight
phase "preflight"
for t in idevicecrashreport idevicesyslog idevicediagnostics ideviceinstaller ideviceprovision idevicedate pymobiledevice3 yara clamscan file; do
  resolve_tool "$t" || log INFO "optional: $t not installed"
done
if ! pgrep -x usbmuxd >/dev/null 2>&1; then
  log WARN "usbmuxd does not appear to be running; start its service for your init system"
fi
{
  echo "script_version: $SCRIPT_VERSION"
  echo "host_utc:       $(ts)"
  echo "host_tz:        $(date +%Z) ($(date +%z))"
  echo "host_uname:     $(uname -a)"
  echo "examiner:       $EXAMINER"
  echo "case:           $CASE_ID"
  echo "idevicebackup2: $(idevicebackup2 --version 2>&1 | head -1)"
  echo "ideviceinfo:    $(ideviceinfo --version 2>&1 | head -1)"
  echo "mvt-ios:        $(mvt-ios version 2>&1 | grep -i 'version' | head -1 | sed 's/^ *//')"
  echo "pymobiledevice3: $(have pymobiledevice3 && command -v pymobiledevice3 || echo none)"
  echo "yara:           $(have yara && yara --version 2>&1 | head -1 || echo none)"
  echo "clamscan:       $(have clamscan && clamscan --version 2>&1 | head -1 || echo none)"
  echo "options:        syslog=${SYSLOG_SECONDS}s sysdiagnose=$SYSDIAGNOSE encrypt_backup=$ENCRYPT fast=$FAST offline=$OFFLINE skip_backup=$SKIP_BACKUP builtin_yara=$USE_BUILTIN_YARA analysis=$((1 - SKIP_ANALYSIS)) bundled_iocs=$BUNDLED_IOCS"
  echo "script_sha256:  $(sha256sum "$SCRIPT_PATH" | cut -d' ' -f1)"
  echo "analyzer:       $( [ -f "$ANALYZER" ] && python3 -I "$ANALYZER" version 2>&1 | head -1 || echo none)"
  echo "builtin_yara_sha256: $( [ "$USE_BUILTIN_YARA" -eq 1 ] && [ -f "$BUILTIN_YARA" ] && sha256sum "$BUILTIN_YARA" | cut -d' ' -f1 || echo none)"
  [ -z "$BASELINE" ] || echo "baseline:       $BASELINE"
  [ -z "$CASE_NOTE" ] || echo "note:           $CASE_NOTE"
} >"$CASE/case_info.txt"

# ------------------------------------------------------------------- IOCs
phase "indicators (IOCs)"
if [ "$OFFLINE" -eq 0 ]; then
  run_tee download_iocs "$CASE/logs/mvt_download_iocs.log" mvt-ios download-iocs
else
  log INFO "offline mode: using already-downloaded indicators"
fi
IOC_DIR="$(mvt_indicators_dir mvt-ios || true)"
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
( cd "$CASE/iocs" && find . -type f -print0 | xargs -0 -r sha256sum ) >"$CASE/logs/ioc_files.sha256" 2>/dev/null
log INFO "IOC files recorded: $(wc -l <"$CASE/logs/ioc_files.sha256")"

# ----------------------------------------------------------- device select
phase "device selection and pairing"
run idevice_id_list "$CASE/device/idevice_id.txt" idevice_id -l
mapfile -t READY < <(tr -d '\r' <"$CASE/device/idevice_id.txt" | sed '/^$/d')
# The id comes from the USB device and is used in host paths below. A real UDID is hex (with a
# dash on newer phones); anything else is dropped here and reported.
_ok=()
for _u in "${READY[@]}"; do
  if [[ "$_u" =~ ^[0-9A-Fa-f-]{8,64}$ ]]; then _ok+=("$_u"); else log WARN "ignoring a device id that is not a valid UDID: $(printf '%q' "$_u")"; fi
done
READY=(); [ "${#_ok[@]}" -eq 0 ] || READY=("${_ok[@]}")
if [ -z "$UDID" ]; then
  case ${#READY[@]} in
    0) die "no iOS device found over USB. Unlock it, tap Trust, check cable, check usbmuxd." ;;
    1) UDID="${READY[0]}" ;;
    *) die "multiple devices (${READY[*]}); pass --udid" ;;
  esac
else
  printf '%s\n' "${READY[@]}" | grep -xF -- "$UDID" >/dev/null || die "UDID $UDID not found over USB: ${READY[*]:-none}"
fi
echo "device_udid:    $UDID" >>"$CASE/case_info.txt"
export PYMOBILEDEVICE3_UDID="$UDID"
log INFO "target device: $UDID"

QUIET_FAIL=1
if ! run pair_validate "$CASE/device/pair_validate.txt" idevicepair -u "$UDID" validate; then
  QUIET_FAIL=0
  log INFO "not paired yet: UNLOCK the device and tap Trust (enter passcode if asked)"
  run pair "$CASE/device/pair.txt" idevicepair -u "$UDID" pair
  run pair_validate2 "$CASE/device/pair_validate_after.txt" idevicepair -u "$UDID" validate \
    || die "pairing failed; see $CASE/device/pair*.txt"
fi
QUIET_FAIL=0

# ------------------------------------------------------- device information
phase "device information (lockdown)"
DV="$CASE/device"
run ideviceinfo_txt "$DV/ideviceinfo.txt"   ideviceinfo -u "$UDID"
run ideviceinfo_xml "$DV/ideviceinfo.xml"   ideviceinfo -u "$UDID" -x
for dom in com.apple.disk_usage com.apple.mobile.battery com.apple.mobile.backup com.apple.mobile.iTunes \
           com.apple.mobile.data_sync com.apple.mobile.wireless_lockdown com.apple.mobile.restriction \
           com.apple.international com.apple.mobile.software_behavior com.apple.mobile.internal; do
  run "ideviceinfo_domain:$dom" "$DV/domain_${dom}.txt" ideviceinfo -u "$UDID" -q "$dom"
done
if have idevicedate; then
  H1=$(date -u +%s); run idevicedate "$DV/device_date.txt" idevicedate -u "$UDID"; H2=$(date -u +%s)
  printf 'host_epoch_before=%s\nhost_epoch_after=%s\n' "$H1" "$H2" >"$DV/clock_host.txt"
fi
for k in ProductType ProductVersion BuildVersion DeviceName SerialNumber ModelNumber HardwareModel \
         CPUArchitecture TimeZone ActivationState PasswordProtected BasebandVersion; do
  v="$(grep -m1 "^$k:" "$DV/ideviceinfo.txt" 2>/dev/null | cut -d: -f2- | sed 's/^ *//')"
  [ -n "$v" ] && echo "device_$k: $v" >>"$CASE/case_info.txt"
done
if have idevicediagnostics; then
  DG="$CASE/diagnostics"
  for t in All WiFi GasGauge NAND; do
    run "diagnostics:$t" "$DG/diagnostics_$t.txt" idevicediagnostics -u "$UDID" diagnostics "$t"
  done
  run ioreg       "$DG/ioreg.txt"        idevicediagnostics -u "$UDID" ioreg
  run mobilegestalt "$DG/mobilegestalt.txt" idevicediagnostics -u "$UDID" mobilegestalt ProductVersion BuildVersion ProductType DeviceName
fi
# Developer Mode (iOS 16+) allows development-signed apps and debugging; sideloading tools need it.
QUIET_FAIL=1
if have pymobiledevice3; then
  run developer_mode "$DV/developer_mode.txt" pymobiledevice3 amfi developer-mode-status
else
  run developer_mode "$DV/developer_mode.txt" ideviceinfo -u "$UDID" -q com.apple.security.mac.amfi -k DeveloperModeStatus
fi
QUIET_FAIL=0

# ----------------------------------------------------- apps and profiles
phase "installed apps and profiles"
AP="$CASE/apps"; PR="$CASE/profiles"
if have ideviceinstaller; then
  QUIET_FAIL=1
  # ideviceinstaller 1.1.x takes "-l -o OPTION"; 1.2.0 replaced that with subcommands
  # ("list --all|--user [--xml]", "list-archives"). The first call decides the form for all four.
  if run apps_all "$AP/apps_all.txt" ideviceinstaller -u "$UDID" -l -o list_all; then
    run apps_all_xml  "$AP/apps_all.xml"      ideviceinstaller -u "$UDID" -l -o list_all -o xml
    run apps_user     "$AP/apps_user.txt"     ideviceinstaller -u "$UDID" -l -o list_user
    run apps_archived "$AP/apps_archived.txt" ideviceinstaller -u "$UDID" --list-archives
  else
    unset 'FAILED[${#FAILED[@]}-1]' 2>/dev/null
    run apps_all_alt  "$AP/apps_all.txt"      ideviceinstaller -u "$UDID" list --all
    run apps_all_xml  "$AP/apps_all.xml"      ideviceinstaller -u "$UDID" list --all --xml
    run apps_user     "$AP/apps_user.txt"     ideviceinstaller -u "$UDID" list --user
    run apps_archived "$AP/apps_archived.txt" ideviceinstaller -u "$UDID" list-archives
  fi
  QUIET_FAIL=0
fi
have pymobiledevice3 && run apps_pmd3 "$AP/apps_pymobiledevice3.txt" pymobiledevice3 apps list
if have ideviceprovision; then
  run prov_list "$PR/provisioning_list.txt" ideviceprovision -u "$UDID" list
  mkdir -p "$PR/mobileprovision"
  # "copy PATH" retrieves every profile into PATH as UUID.mobileprovision ("dump FILE" only
  # prints a local file, so it cannot collect anything from the device).
  run prov_copy "$PR/provisioning_copy.log" ideviceprovision -u "$UDID" copy "$PR/mobileprovision"
fi
have pymobiledevice3 && run cfg_profiles "$PR/config_profiles.txt" pymobiledevice3 profile list
# Supervision / MDM enrollment state (supervised, organization, whether MDM can be removed).
have pymobiledevice3 && run cloud_config "$PR/cloud_configuration.txt" pymobiledevice3 profile cloud-configuration

# -------------------------------------------------------------- crash reports
phase "crash reports"
if have idevicecrashreport; then
  mkdir -p "$CASE/crash/idevicecrashreport"
  run crashreport "$CASE/logs/idevicecrashreport.log" idevicecrashreport -u "$UDID" -e -k "$CASE/crash/idevicecrashreport"
fi
if have pymobiledevice3; then
  mkdir -p "$CASE/crash/pymobiledevice3"
  run crash_pmd3 "$CASE/logs/pmd3_crash_pull.log" pymobiledevice3 crash pull "$CASE/crash/pymobiledevice3"
fi

# --------------------------------------------------------------------- syslog
if [ "$SYSLOG_SECONDS" -gt 0 ] && have idevicesyslog; then
  phase "live syslog (${SYSLOG_SECONDS}s)"
  OK_RC=124
  run syslog "$CASE/syslog/syslog_live.txt" timeout -k 5 "$SYSLOG_SECONDS" idevicesyslog -u "$UDID"
  OK_RC=0
fi

# ---------------------------------------------------------------- sysdiagnose
SD_ARCHIVE=""
if [ "$SYSDIAGNOSE" -eq 1 ]; then
  phase "sysdiagnose (manual trigger)"
  log INFO "Press Power + Volume Up + Volume Down together briefly on the device, then wait (up to 15 min)."
  run_tee sysdiagnose "$CASE/logs/pmd3_sysdiagnose.log" pymobiledevice3 crash sysdiagnose "$CASE/sysdiagnose/sysdiagnose.tar.gz" -t 900
  SD_ARCHIVE="$(find "$CASE/sysdiagnose" -type f \( -name '*.tar.gz' -o -name '*.tgz' \) -print -quit 2>/dev/null)"
  [ -n "$SD_ARCHIVE" ] && log INFO "sysdiagnose archive: $SD_ARCHIVE" || log WARN "no sysdiagnose archive was produced"
fi

# --------------------------------------------------------------------- backup
BK="$CASE/backup"
BKDIR=""
CHECK_TARGET=""
if [ "$SKIP_BACKUP" -eq 0 ]; then
  phase "backup ($BACKUP_TOOL)"
  WILL_ENCRYPT="$(ideviceinfo -u "$UDID" -q com.apple.mobile.backup -k WillEncrypt 2>/dev/null | tr -d '\r' | head -1)"
  echo "backup_will_encrypt: ${WILL_ENCRYPT:-unknown}" >>"$CASE/case_info.txt"
  if ! printf '%s' "$WILL_ENCRYPT" | grep -i '^true' >/dev/null; then
    DO_ENC=$ENCRYPT
    if [ "$DO_ENC" -eq 0 ] && [ -t 0 ]; then
      echo "Device backup is NOT encrypted. MVT docs recommend encrypted backups (more artifacts)." >&2
      echo "Enabling encryption changes a device setting until you run: idevicebackup2 -u $UDID encryption off" >&2
      read -r -p "Enable backup encryption now? [y/N] " ans
      case "$ans" in y|Y|yes|YES) DO_ENC=1 ;; esac
    fi
    if [ "$DO_ENC" -eq 1 ]; then
      log INFO "enabling backup encryption (enter the new password when asked; you may also need to confirm on the device)"
      run_tty enable_encryption idevicebackup2 -i -u "$UDID" encryption on \
        || log WARN "could not enable encryption; continuing with an unencrypted backup"
    else
      log WARN "proceeding with an unencrypted backup"
    fi
  fi
  # Storage sanity checks (parsed from lockdown; skipped if the fields are missing)
  CAP="$(grep -m1 '^TotalDataCapacity:' "$DV/domain_com.apple.disk_usage.txt" 2>/dev/null | awk '{print $2}')"
  AVL="$(grep -m1 '^TotalDataAvailable:' "$DV/domain_com.apple.disk_usage.txt" 2>/dev/null | awk '{print $2}')"
  if [[ "$CAP" =~ ^[0-9]+$ ]] && [[ "$AVL" =~ ^[0-9]+$ ]] && [ "$CAP" -gt 0 ]; then
    HOSTFREE="$(df -PB1 "$BK" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [[ "$HOSTFREE" =~ ^[0-9]+$ ]] && [ "$HOSTFREE" -lt $(( (CAP - AVL) * 11 / 10 )) ]; then
      log WARN "host free space ($HOSTFREE bytes) is less than the device's used data (~$((CAP - AVL)) bytes); the backup may not fit"
    fi
    if [ $(( AVL * 100 / CAP )) -lt 7 ]; then
      log WARN "device has under 7% free storage; backups can be very slow or fail in that state"
    fi
  fi
  log INFO "A full backup can take an hour or more. The status line shows total size, rate and overall percent; the per-file percent can stay at 0% during a multi-GB file."
  log INFO "Tips: keep the device unlocked and awake (set Auto-Lock to Never), use a direct USB port and a known-good cable, and avoid using the device during the backup."
  STALLED=0; BACKUP_ATTEMPT=0; BACKUP_RC=0
  while :; do
    BACKUP_ATTEMPT=$((BACKUP_ATTEMPT + 1))
    if [ "$BACKUP_TOOL" = "pymobiledevice3" ]; then
      BKCMD=(pymobiledevice3 backup2 backup --full "$BK")
    else
      BKCMD=(idevicebackup2)
      [ "$BACKUP_DEBUG" -eq 1 ] && BKCMD+=(-d)
      BKCMD+=(-u "$UDID" backup --full "$BK")
    fi
    log INFO "backup attempt $BACKUP_ATTEMPT: ${BKCMD[*]}"
    backup_watched "backup_attempt_$BACKUP_ATTEMPT" "$CASE/logs/backup_attempt_$BACKUP_ATTEMPT.log" "$BK" "${BKCMD[@]}"
    BACKUP_RC=$?
    if [ "$STALLED" -eq 1 ] && [ "$IS_TTY" -eq 1 ] && [ "$BACKUP_ATTEMPT" -lt 3 ]; then
      if [ "$DROPPED" -eq 1 ]; then
        log WARN "waiting up to 3 minutes for the phone to be listed on USB again"
        if wait_for_device 180; then
          log INFO "the phone is listed again"
          idevicepair -u "$UDID" validate >/dev/null 2>&1 || log WARN "the phone is back but not validated as paired; unlock it and tap Trust if asked"
          read -r -p "The phone dropped off USB during the backup. Retry? It starts over; the partial data is kept as partial_attempt_$BACKUP_ATTEMPT [y/N] " ans
        else
          log WARN "the phone did not come back; not retrying"; ans=n
        fi
      else
        read -r -p "Backup stalled. Retry with debug logging? (the partial data is kept as partial_attempt_$BACKUP_ATTEMPT) [y/N] " ans
      fi
      case "$ans" in
        y|Y|yes|YES)
          mv "$BK/$UDID" "$BK/partial_attempt_$BACKUP_ATTEMPT" 2>/dev/null
          BACKUP_DEBUG=1; STALLED=0; continue ;;
      esac
    fi
    break
  done
  echo "backup_last_exit_code: $BACKUP_RC (attempts: $BACKUP_ATTEMPT)" >>"$CASE/case_info.txt"
  [ "$BACKUP_RC" -eq 0 ] || log WARN "the last backup attempt ended with rc=$BACKUP_RC; the backup may be incomplete, and the MVT results cover only what was copied"
  BKDIR="$BK/$UDID"
  if [ ! -f "$BKDIR/Manifest.plist" ]; then
    # fall back to any single UDID-like subfolder containing a Manifest.plist, but never an
    # abandoned earlier attempt (partial_attempt_N): that is not the backup this run made
    alt="$(find "$BK" -maxdepth 2 -name Manifest.plist ! -path "$BK/partial_attempt_*" -print -quit 2>/dev/null)"
    [ -n "$alt" ] && BKDIR="$(dirname "$alt")"
  fi
  if [ "$STALLED" -eq 0 ] && [ -f "$BKDIR/Manifest.plist" ]; then
    log INFO "backup folder: $BKDIR"
    run backup_info "$BK/backup_info.txt" idevicebackup2 -u "$UDID" info "$BK"
    IS_ENC="$(python3 - "$BKDIR/Manifest.plist" <<'PY' 2>/dev/null
import plistlib, sys
print(bool(plistlib.load(open(sys.argv[1], "rb")).get("IsEncrypted", False)))
PY
)"
    echo "backup_is_encrypted: ${IS_ENC:-unknown}" >>"$CASE/case_info.txt"
    if [ "$IS_ENC" = "True" ]; then
      if [ -z "${MVT_IOS_BACKUP_PASSWORD:-}" ]; then
        if [ -t 0 ]; then
          read -r -s -p "Backup password (for mvt-ios decrypt-backup): " MVT_IOS_BACKUP_PASSWORD; echo >&2
          export MVT_IOS_BACKUP_PASSWORD
        else
          log WARN "backup is encrypted and no password available (set MVT_IOS_BACKUP_PASSWORD or run interactively)"
        fi
      fi
      if [ -n "${MVT_IOS_BACKUP_PASSWORD:-}" ]; then
        DEC="$CASE/backup_decrypted"
        run_tee decrypt_backup "$CASE/logs/mvt_decrypt_backup.log" mvt-ios decrypt-backup -d "$DEC" -H "$BKDIR"
        [ -f "$DEC/Manifest.db" ] && CHECK_TARGET="$DEC"
        unset MVT_IOS_BACKUP_PASSWORD
      fi
    else
      CHECK_TARGET="$BKDIR"
    fi
  else
    log WARN "no complete backup under $BK (failed, cancelled or stalled); MVT backup analysis skipped"
  fi
fi

# ------------------------------------------------------------------------ MVT
phase "MVT analysis"
MV="$CASE/mvt"
# --list-modules still requires an existing path argument in MVT 2026.11.30; "$MV" only has to exist.
mvt-ios check-backup --list-modules "$MV"      >"$MV/modules_backup.txt"       2>&1 </dev/null
mvt-ios check-sysdiagnose --list-modules "$MV" >"$MV/modules_sysdiagnose.txt"  2>&1 </dev/null
if [ -n "$CHECK_TARGET" ]; then
  FASTARG=(); [ "$FAST" -eq 1 ] && FASTARG=(--fast)
  run_tee mvt_check_backup "$CASE/logs/mvt_check_backup.log" \
    mvt-ios check-backup -o "$MV/backup" -H "${FASTARG[@]}" "${IOCARGS[@]}" "$CHECK_TARGET"
else
  [ "$SKIP_BACKUP" -eq 1 ] || log WARN "no usable backup for MVT (encrypted without password, or backup failed)"
fi
if [ -n "$SD_ARCHIVE" ]; then
  run_tee mvt_check_sysdiagnose "$CASE/logs/mvt_check_sysdiagnose.log" \
    mvt-ios check-sysdiagnose -o "$MV/sysdiagnose" -H "${IOCARGS[@]}" "$SD_ARCHIVE"
  log INFO "check-sysdiagnose ran only the modules listed in mvt/modules_sysdiagnose.txt; review $SD_ARCHIVE by hand"
fi

# ------------------------------------------------------------ scanning
phase "scanning acquired material"
SC="$CASE/scans"
declare -a TARGETS=()
for d in "$CASE/crash" "$CASE/profiles" "$CASE/apps"; do [ -d "$d" ] && TARGETS+=("$d"); done
[ -n "$CHECK_TARGET" ] && TARGETS+=("$CHECK_TARGET")

# 1) backup file inventory from Manifest.db (read-only) + heuristic path hits
if [ -n "$CHECK_TARGET" ] && [ -f "$CHECK_TARGET/Manifest.db" ]; then
  python3 - "$CHECK_TARGET/Manifest.db" "$SC/backup_manifest_inventory.csv" "$SC/backup_domain_counts.txt" <<'PY' 2>"$SC/backup_inventory.stderr"
import csv, sqlite3, sys, collections, pathlib
db, out, dom_out = sys.argv[1:4]
uri = pathlib.Path(db).resolve().as_uri() + "?mode=ro"
con = sqlite3.connect(uri, uri=True)
counts = collections.Counter()
with open(out, "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["fileID", "domain", "relativePath", "flags"])
    for row in con.execute("SELECT fileID, domain, relativePath, flags FROM Files ORDER BY domain, relativePath"):
        w.writerow(row); counts[row[1]] += 1
with open(dom_out, "w", encoding="utf-8") as fh:
    for d, n in sorted(counts.items()):
        fh.write("%7d  %s\n" % (n, d))
PY
  [ -s "$SC/backup_inventory.stderr" ] || rm -f "$SC/backup_inventory.stderr"
  # heuristic only: configuration profiles, provisioning, jailbreak/sideload tooling names
  grep -iE 'ConfigurationProfiles|ProvisioningProfiles|\.mobileconfig|cydia|sileo|zebra|substrate|libhooker|frida|trollstore|palera1n|checkra1n|unc0ver|/var/jb' \
    "$SC/backup_manifest_inventory.csv" >"$SC/interesting_paths.txt" 2>/dev/null
  log INFO "backup files inventoried: $(( $(wc -l <"$SC/backup_manifest_inventory.csv") - 1 )); heuristic path hits: $(wc -l <"$SC/interesting_paths.txt")"
fi

# 2) executable-like content in backup / crash / profiles
if have file && [ "${#TARGETS[@]}" -gt 0 ]; then
  # one process at a time: parallel file(1) runs writing to one file splice each other's lines
  find "${TARGETS[@]}" -type f ! -name 'Manifest.db*' -print0 2>/dev/null | xargs -0 -r -n 500 file -- >"$SC/file_types.txt" 2>/dev/null
  grep -E 'Mach-O|ELF|shell script|Python script|PE32|Java archive|Dalvik' "$SC/file_types.txt" >"$SC/flagged_executables.txt" 2>/dev/null
  log INFO "executable-like files: $(wc -l <"$SC/flagged_executables.txt")"
fi

# 3) YARA: the bundled rules/mobile_threats.yar (unless --no-builtin-yara) plus any --yara rules.
#    yara takes one target per run, so each folder is scanned separately.
declare -a ALL_YARA=()
if [ "$USE_BUILTIN_YARA" -eq 1 ]; then
  if [ -f "$BUILTIN_YARA" ]; then ALL_YARA+=("$BUILTIN_YARA"); else log WARN "bundled YARA rules not found: $BUILTIN_YARA"; fi
fi
ALL_YARA+=(${YARA_RULES[@]+"${YARA_RULES[@]}"})
if [ "${#ALL_YARA[@]}" -gt 0 ] && [ "${#TARGETS[@]}" -gt 0 ]; then
  if have yara; then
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
if have clamscan && [ "${#TARGETS[@]}" -gt 0 ]; then
  clamav_scan "${TARGETS[@]}"
fi

# ------------------------------------------------------- heuristic analysis
# forensic_analyzer.py reads the whole case (device info, apps, profiles, crash logs, backup,
# MVT and scanner output) and writes analysis/. It runs before the manifest, so its output is
# hashed with the case.
if [ "$SKIP_ANALYSIS" -eq 0 ]; then
  phase "heuristic analysis (spyware, stalkerware, MDM/profiles, jailbreak, IOCs)"
  if [ ! -f "$ANALYZER" ]; then
    log WARN "forensic_analyzer.py not found next to this script ($ANALYZER); analysis skipped"
  elif ! python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
    log WARN "the analyzer needs Python 3.8 or newer ($(python3 -V 2>&1)); analysis skipped"
  else
    AARGS=(analyze "$CASE" --platform ios --out "$CASE/analysis")
    [ -z "$BASELINE" ] || AARGS+=(--baseline "$BASELINE")
    [ "$BUNDLED_IOCS" -eq 1 ] || AARGS+=(--no-bundled-iocs)
    run_tee analyzer "$CASE/logs/analyzer.log" python3 -I "$ANALYZER" "${AARGS[@]}"
  fi
fi

phase "complete"
log INFO "acquisition + analysis steps finished; finalizing case"
exit 0
