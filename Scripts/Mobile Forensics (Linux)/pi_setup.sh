#!/usr/bin/env bash
#
# pi_setup.sh - one-time setup of a 64-bit Raspberry Pi (built for the Pi Zero 2 W)
# as a portable unit for android_forensic.sh and ios_forensic.sh.
#
# Run it as your normal user (not root); it uses sudo only where needed.
# Run it while the Pi has network access. Afterwards the forensic scripts can run
# fully offline with --offline (indicators refresh only when you re-run this step).
#
# What it does (each step asks first, unless --yes):
#   1. OS packages (apt): adb, libimobiledevice utilities, usbmuxd, pipx, yara, ...
#   2. Compressed swap in RAM (zram-tools): the Zero 2 W has only 512 MB of RAM
#   3. NTP on: the Pi has no battery-backed clock, so log timestamps need NTP
#   4. Adds your user to plugdev (adb udev rules grant access through that group)
#   5. mvt (provides mvt-android / mvt-ios) via pipx, prebuilt packages only
#   6. Optional: pymobiledevice3 via pipx
#   7. androidqf arm64 release, verified against that release's checksums.txt
#   8. MVT indicator (IOC) download for offline use
#
# ClamAV is deliberately NOT installed: its signature database typically needs far
# more memory than a 512 MB board has. The forensic scripts run ClamAV only if present.
#
# Requires a 64-bit OS (aarch64). The androidqf release has no 32-bit ARM build.
# Written against Debian-family package names; not run on real Pi hardware by the author.
#
set -uo pipefail

SCRIPT_VERSION="1.0.0"
ASSUME_YES=0
TOOLS_DIR="$HOME/forensic-tools"
WITH_PMD3=""
SKIP_IOCS=0
ZRAM_CONF="${ZRAM_CONF:-/etc/default/zramswap}"        # overridable for testing
ZRAMSWAP_BIN="${ZRAMSWAP_BIN:-/usr/sbin/zramswap}"     # overridable for testing
APT_PKGS=(adb android-sdk-platform-tools-common libimobiledevice-utils usbmuxd
          ideviceinstaller pipx python3-venv curl file unzip yara zram-tools)
declare -a DONE=() SKIPPED=() FAILED=()

usage() {
  cat <<'EOF'
Usage: pi_setup.sh [options]

  -y, --yes                 Answer yes to every question (needs sudo to work unattended)
      --tools-dir DIR       Where to keep androidqf (default: ~/forensic-tools)
      --with-pymobiledevice3  Install pymobiledevice3 without asking
      --skip-iocs           Do not download MVT indicators
  -h, --help                Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes)               ASSUME_YES=1; shift ;;
    --tools-dir)            TOOLS_DIR="${2:?}"; shift 2 ;;
    --with-pymobiledevice3) WITH_PMD3=1; shift ;;
    --skip-iocs)            SKIP_IOCS=1; shift ;;
    -h|--help)              usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------- helpers
have() { command -v "$1" >/dev/null 2>&1; }
log()  { printf '%s\n' "$*" >&2; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
IS_TTY=0; [ -t 0 ] && [ -t 2 ] && IS_TTY=1

# ask_yn QUESTION [y|n]: default answer shown in caps. Non-interactive without
# --yes answers "no".
ask_yn() {
  local q="$1" def="${2:-y}" a hint="[Y/n]"
  [ "$def" = "n" ] && hint="[y/N]"
  if [ "$ASSUME_YES" -eq 1 ]; then log "$q $hint -> yes (--yes)"; return 0; fi
  if [ "$IS_TTY" -ne 1 ]; then log "$q -> skipped (non-interactive; use --yes)"; return 1; fi
  read -r -p "$q $hint " a
  [ -n "$a" ] || a="$def"
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# show_run CMD...: print the command, then run it.
show_run() { log "  -> $*"; "$@"; }
run_priv() { if [ "$(id -u)" -eq 0 ]; then show_run "$@"; else log "  -> sudo $*"; sudo "$@"; fi; }

add_bin_dir_to_path() { case ":$PATH:" in *":$1:"*) ;; *) PATH="$1:$PATH"; export PATH ;; esac; }

# ------------------------------------------------------------- preflight
preflight() {
  [ "$(id -u)" -ne 0 ] || die "Run as your normal user, not root. Tools are installed for that user; sudo is used where needed."
  case "$(uname -m)" in
    aarch64|arm64) ;;
    *) die "This system reports $(uname -m). A 64-bit ARM (aarch64) OS is required because the androidqf release has no 32-bit ARM build. Reflash with 64-bit Raspberry Pi OS Lite." ;;
  esac
  [ "$(getconf LONG_BIT 2>/dev/null)" = "64" ] || die "The OS userland is not 64-bit. Reflash with 64-bit Raspberry Pi OS Lite."
  have apt-get || die "apt-get not found. This script supports Debian-family systems (Raspberry Pi OS, Debian, Ubuntu, Kali)."
  have sudo    || die "sudo not found."
  local model mem
  model=""; [ -r /proc/device-tree/model ] && model="$(tr -d '\0' </proc/device-tree/model)"
  mem="$(awk '/^MemTotal:/ {printf "%d MB", $2/1024}' /proc/meminfo 2>/dev/null)"
  log "pi_setup.sh $SCRIPT_VERSION"
  log "board:   ${model:-unknown}"
  log "memory:  ${mem:-unknown}"
  log "python:  $(python3 --version 2>&1)"
  log "disk:    $(df -h "$HOME" 2>/dev/null | awk 'NR==2 {print $4 " free on " $6}')"
  if ! curl -fsSI --max-time 10 -o /dev/null https://github.com 2>/dev/null; then
    warn "no network reachable (github.com). apt, pipx and downloads will fail until the Pi is online."
  fi
  log ""
}

# ------------------------------------------------------------- 1. apt
step_apt() {
  ask_yn "Install OS packages: ${APT_PKGS[*]}?" || { SKIPPED+=("apt packages"); return 0; }
  run_priv apt-get update || warn "apt-get update failed; continuing with the existing package lists"
  local avail=() missing=() p
  for p in "${APT_PKGS[@]}"; do
    if apt-cache show "$p" >/dev/null 2>&1; then avail+=("$p"); else missing+=("$p"); fi
  done
  [ "${#missing[@]}" -eq 0 ] || warn "not available on this OS release, skipped: ${missing[*]}"
  if run_priv apt-get install -y "${avail[@]}"; then DONE+=("apt packages"); else FAILED+=("apt packages"); fi
}

# ------------------------------------------------------------- 2. zram
step_zram() {
  ask_yn "Set up compressed swap in RAM (zram, lz4, 100% of RAM)? Recommended for 512 MB boards." \
    || { SKIPPED+=("zram swap"); return 0; }
  if [ ! -x "$ZRAMSWAP_BIN" ]; then
    warn "zram-tools is not installed; skipping zram"; FAILED+=("zram swap (zram-tools missing)"); return 0
  fi
  if swapon --show=NAME --noheadings 2>/dev/null | grep '^/dev/zram' >/dev/null; then
    log "zram swap is already active; leaving it as it is"; DONE+=("zram swap (already active)"); return 0
  fi
  if [ -f "$ZRAM_CONF" ] && [ ! -f "$ZRAM_CONF.orig" ]; then run_priv cp -p "$ZRAM_CONF" "$ZRAM_CONF.orig"; fi
  log "  -> writing $ZRAM_CONF"
  if printf '# managed by pi_setup.sh\nALGO=lz4\nPERCENT=100\nPRIORITY=100\n' | run_priv tee "$ZRAM_CONF" >/dev/null \
     && run_priv systemctl enable zramswap.service && run_priv systemctl restart zramswap.service; then
    DONE+=("zram swap")
  else
    FAILED+=("zram swap")
  fi
}

# ------------------------------------------------------------- 3. clock
step_clock() {
  ask_yn "Turn on network time sync (NTP)? The Pi has no battery-backed clock." \
    || { SKIPPED+=("NTP"); return 0; }
  if have timedatectl && run_priv timedatectl set-ntp true; then DONE+=("NTP"); else FAILED+=("NTP"); fi
}

# ------------------------------------------------------------- 4. groups
step_groups() {
  local u; u="$(id -un)"
  if ! getent group plugdev >/dev/null 2>&1; then warn "group plugdev does not exist; skipping"; SKIPPED+=("plugdev"); return 0; fi
  if id -nG "$u" | tr ' ' '\n' | grep -x plugdev >/dev/null; then log "$u is already in plugdev"; DONE+=("plugdev (already)"); return 0; fi
  ask_yn "Add $u to the plugdev group (needed for adb access to phones without sudo)?" \
    || { SKIPPED+=("plugdev"); return 0; }
  if run_priv usermod -aG plugdev "$u"; then
    run_priv udevadm control --reload-rules; run_priv udevadm trigger
    DONE+=("plugdev (log out and back in to apply)")
  else FAILED+=("plugdev"); fi
}

# ------------------------------------------------------------- 5/6. pipx
pipx_ready() {
  have pipx || { warn "pipx not found (install the 'pipx' package first)"; return 1; }
  local b; b="$(pipx environment --value PIPX_BIN_DIR 2>/dev/null | tail -n 1)"
  [ -z "$b" ] || add_bin_dir_to_path "$b"
  return 0
}
pipx_install_wheels_only() {  # name
  if pipx list --short 2>/dev/null | grep "^$1 " >/dev/null; then log "$1 is already installed (pipx)"; DONE+=("$1 (already)"); return 0; fi
  log "  -> pipx install $1 (prebuilt packages only; nothing is compiled)"
  if pipx install --pip-args="--only-binary=:all:" "$1"; then
    DONE+=("$1")
  else
    warn "$1 failed. If pip reported no matching distribution, there is no prebuilt package for this Python/CPU;"
    warn "compiling on this board would be slow and may run out of memory, so source builds are not attempted."
    FAILED+=("$1")
  fi
}
step_mvt() {
  ask_yn "Install mvt (mvt-android, mvt-ios) with pipx?" || { SKIPPED+=("mvt"); return 0; }
  pipx_ready || { FAILED+=("mvt (pipx missing)"); return 0; }
  pipx_install_wheels_only mvt
  pipx ensurepath >/dev/null 2>&1
  pipx_ready
}
step_pmd3() {
  if [ -z "$WITH_PMD3" ]; then
    ask_yn "Install pymobiledevice3 with pipx? (iOS: sysdiagnose, crash pull, profile and app lists)" \
      && WITH_PMD3=1 || WITH_PMD3=0
  fi
  [ "$WITH_PMD3" = "1" ] || { SKIPPED+=("pymobiledevice3"); return 0; }
  pipx_ready || { FAILED+=("pymobiledevice3 (pipx missing)"); return 0; }
  pipx_install_wheels_only pymobiledevice3
}

# ------------------------------------------------------------- 7. androidqf
step_androidqf() {
  ask_yn "Download the latest androidqf (arm64) into $TOOLS_DIR and verify its checksum?" \
    || { SKIPPED+=("androidqf"); return 0; }
  have curl || { warn "curl not found"; FAILED+=("androidqf (curl missing)"); return 0; }
  have sha256sum || { FAILED+=("androidqf (sha256sum missing)"); return 0; }
  local tag asset base
  tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/mvt-project/androidqf/releases/latest 2>/dev/null | sed 's#.*/tag/##')"
  case "$tag" in v[0-9]*) ;; *) warn "could not determine the latest androidqf release (no network?)"; FAILED+=("androidqf"); return 0 ;; esac
  asset="androidqf_linux_arm64_${tag#v}"
  base="https://github.com/mvt-project/androidqf/releases/download/$tag"
  mkdir -p "$TOOLS_DIR" || { warn "cannot create $TOOLS_DIR"; FAILED+=("androidqf"); return 0; }
  log "  -> downloading checksums.txt and $asset from the mvt-project/androidqf $tag release"
  curl -fsSL -o "$TOOLS_DIR/checksums.txt" "$base/checksums.txt" || { FAILED+=("androidqf (checksums)"); return 0; }
  if [ -f "$TOOLS_DIR/$asset" ] && ( cd "$TOOLS_DIR" && sha256sum -c --ignore-missing checksums.txt 2>&1 | grep -F "$asset: OK" >/dev/null ); then
    log "  already downloaded and verified: $TOOLS_DIR/$asset"
  else
    curl -fsSL -o "$TOOLS_DIR/$asset" "$base/$asset" || { FAILED+=("androidqf (download)"); return 0; }
    if ! ( cd "$TOOLS_DIR" && sha256sum -c --ignore-missing checksums.txt 2>&1 | grep -F "$asset: OK" >/dev/null ); then
      warn "checksum verification FAILED; removing the download"
      rm -f "$TOOLS_DIR/$asset"; FAILED+=("androidqf (checksum mismatch)"); return 0
    fi
  fi
  chmod u+x "$TOOLS_DIR/$asset"
  mkdir -p "$HOME/.local/bin" && ln -sf "$TOOLS_DIR/$asset" "$HOME/.local/bin/androidqf"
  add_bin_dir_to_path "$HOME/.local/bin"
  if "$TOOLS_DIR/$asset" -version >/dev/null 2>&1 </dev/null; then
    DONE+=("androidqf $tag (verified; linked as ~/.local/bin/androidqf)")
  else
    warn "androidqf downloaded and checksum-verified but does not run on this system"
    FAILED+=("androidqf (does not run)")
  fi
}

# ------------------------------------------------------------- 8. IOCs
step_iocs() {
  [ "$SKIP_IOCS" -eq 0 ] || { SKIPPED+=("MVT indicators (--skip-iocs)"); return 0; }
  ask_yn "Download MVT indicators now (for later --offline runs)?" || { SKIPPED+=("MVT indicators"); return 0; }
  local ok=1
  if have mvt-android; then show_run mvt-android download-iocs || ok=0; else ok=0; fi
  if have mvt-ios;     then show_run mvt-ios download-iocs     || ok=0; fi
  if [ "$ok" -eq 1 ]; then DONE+=("MVT indicators"); else FAILED+=("MVT indicators (is mvt installed and the Pi online?)"); fi
}

# ------------------------------------------------------------- summary
summary() {
  local t v
  log ""
  log "================ summary ================"
  [ "${#DONE[@]}" -eq 0 ]    || { log "Done:";    printf '  - %s\n' "${DONE[@]}"    >&2; }
  [ "${#SKIPPED[@]}" -eq 0 ] || { log "Skipped:"; printf '  - %s\n' "${SKIPPED[@]}" >&2; }
  [ "${#FAILED[@]}" -eq 0 ]  || { log "FAILED:";  printf '  - %s\n' "${FAILED[@]}"  >&2; }
  log ""
  log "Tool check:"
  for t in adb idevice_id idevicebackup2 ideviceinstaller usbmuxd mvt-android mvt-ios androidqf pymobiledevice3 yara; do
    if have "$t"; then log "  ok       $t"; else log "  MISSING  $t"; fi
  done
  have adb       && log "  adb:       $(adb version 2>&1 | head -n 1)"
  have mvt-android && log "  mvt:       $(mvt-android version 2>&1 | grep -i 'version' | head -n 1 | sed 's/^ *//')"
  have androidqf && log "  androidqf: $(androidqf -version 2>&1 </dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -i version | head -n 1)"
  v="$(swapon --show --noheadings 2>/dev/null | awk '{print $1 " " $3}' | tr '\n' ';')"
  log "  swap:      ${v:-none}"
  if have timedatectl; then log "  clock:     NTP synchronized = $(timedatectl show -p NTPSynchronized --value 2>/dev/null); $(date -u +%Y-%m-%dT%H:%M:%SZ)"; fi
  log ""
  log "Next:"
  log "  - If plugdev was added, log out and back in (or reboot) before using adb."
  log "  - Before each case, confirm the clock is synchronized (timedatectl). Without NTP or an RTC the log timestamps will be wrong."
  log "  - Offline runs: ./android_forensic.sh --offline ...   ./ios_forensic.sh --offline ..."
  log "  - Pass --androidqf $TOOLS_DIR/<file> if androidqf is not found on PATH."
  log "  - Large backups: write cases to external storage (encrypted), not the SD card."
  [ "${#FAILED[@]}" -eq 0 ]
}

preflight
step_apt
step_zram
step_clock
step_groups
step_mvt
step_pmd3
step_androidqf
step_iocs
summary
