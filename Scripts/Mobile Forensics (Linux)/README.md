# Mobile Forensic Collection Scripts

Two Bash scripts that run a mobile-device acquisition and analysis workflow end to end and write everything into one timestamped, hashed case folder.

| Script | Platform | Built around |
|---|---|---|
| `android_forensic.sh` | Android | `adb`, [androidqf](https://github.com/mvt-project/androidqf), [`mvt-android`](https://github.com/mvt-project/mvt) |
| `ios_forensic.sh` | iOS | libimobiledevice utilities, [`mvt-ios`](https://github.com/mvt-project/mvt), optional `pymobiledevice3` |

> **Use only on devices you own or are explicitly authorized to examine.**
> These scripts collect sensitive personal data (messages, app data, identifiers). Handle case folders accordingly.

## Status

- `shellcheck` clean; both scripts pass `bash -n`.
- Exercised end to end against mock `adb`, `androidqf`, `mvt-*` and `idevice*` tools, including the install prompts, save-location creation, missing-tool aborts, encrypted and unencrypted iOS backup paths and the iOS stall watchdog.
- Written against MVT 2026.11.30, androidqf 1.8.3 and libimobiledevice 1.3.0 (man pages).
- Tested end to end on physical Android and iOS devices. The Raspberry Pi setup (`pi_setup.sh`) is the only part not yet tested.

A clean result is not proof that a device is clean. MVT only reports what matches its indicators and checks.

## Requirements

- Linux with GNU coreutils, findutils and grep (the scripts use `find -print0`, `sort -z`, `stat -c`, `readlink -f`, `xargs -P`). Not tested or supported on macOS.
- Bash 4.4+ (older Bash aborts on empty arrays under `set -u`), Python 3, `sha256sum`.
- **Android:** `adb`, `mvt` (provides `mvt-android`), `androidqf`. USB debugging enabled and the host key accepted on the device.
- **iOS:** `idevice_id`, `ideviceinfo`, `idevicepair`, `idevicebackup2` (package `libimobiledevice-utils`), `usbmuxd`, `mvt` (provides `mvt-ios`). The device must be unlocked and trusted.
- **Optional:** `yara`, `clamscan` (ClamAV), `unzip`, `file`, `apksigner`, `aapt`/`aapt2` (Android); `ideviceinstaller`, `pymobiledevice3` (iOS).

No install locations or usernames are assumed. Tools are found on `PATH`, or via options below.

### Install prompts

If a required tool is missing, the preflight check offers to install it, then continues:

- OS packages via `apt-get` (Debian, Ubuntu, Kali and derivatives only; other distros get the package names to install manually)
- `mvt` and `pymobiledevice3` via `pipx` (from PyPI)
- `androidqf` downloaded from the project's GitHub release for your CPU and checked against that release's `checksums.txt` (this catches corruption; both files come from the same origin). The install path is stored in `~/.config/mobile-forensics/androidqf_path` so later runs reuse it instead of offering another download.

Every command is shown before it runs. `--auto-install` answers yes to all prompts. In a non-interactive run, missing tools abort the script before any case folder is created.

## Usage

```bash
chmod +x android_forensic.sh ios_forensic.sh

# Android
./android_forensic.sh -c CASE1 -e "Examiner Name"

# iOS (offer to enable backup encryption, capture a sysdiagnose)
./ios_forensic.sh -c CASE2 -e "Examiner Name" --encrypt-backup --sysdiagnose
```

Without `-o/--out`, an interactive run asks where to save the case output. A missing folder (including parents) is created, and under `sudo` it is handed back to the invoking user.

### Running under sudo

`sudo` resets `PATH`. The scripts ask the invoking user's login shell where a missing tool lives. If your `PATH` is set only in an interactive rc file, keep it explicitly:

```bash
sudo env "PATH=$PATH" ./android_forensic.sh -c CASE1
```

Running without `sudo` is cleaner when `adb` and `idevice_id` can see the device as your user.

## Android

```
-c, --case ID          Case ID (default: android_<UTC timestamp>)
-e, --examiner NAME    Examiner name recorded in case_info.txt
-s, --serial SERIAL    ADB serial (required if more than one device is attached)
-o, --out DIR          Output root
-i, --ioc FILE         Extra STIX2 IOC file (repeatable)
    --ioc-dir DIR      Load every *.stix2 directly inside DIR as extra IOCs (repeatable; sub-folders are ignored)
-y, --yara PATH        YARA rules file or directory (repeatable)
    --apks MODE        all | 3p | none           (default: all)
    --sdcard MODE      targeted | full | none    (default: targeted)
    --pull PATH        Extra remote path to pull (repeatable)
    --androidqf PATH   androidqf binary (default: $ANDROIDQF, then PATH, then the path remembered from a download this script made)
    --qf-fast          androidqf fast mode
    --vt               VirusTotal lookup of non-system APK file hashes via MVT (asks for the API key; see below)
    --vt-delay SECS    Seconds between VirusTotal lookups (default 16; free keys allow 4 per minute, use 0 for a premium key)
    --forget-vt-key    Delete the saved VirusTotal key and exit
    --offline          Do not run "mvt-android download-iocs"
    --intrusion-logs PATH   Also run mvt-android check-intrusion-logs on PATH
    --skip-bugreport | --skip-backup | --skip-androidqf
    --archive          Also create <case>.tar.gz + .sha256
    --no-lock          Do not make the case folder read-only at the end
    --auto-install     Install missing tools without asking
    --tools-dir DIR    Where to install androidqf if it has to be downloaded
```

Environment: `MVT_ANDROID_BACKUP_PASSWORD`, `BACKUP_TIMEOUT` (seconds, default 3600), `ANDROIDQF`, `KNOWN_INSTALLERS_RE` (ERE of installer package names treated as app stores when flagging sideloaded apps), `UNPACK_MAX_MB` and `UNPACK_MAX_FILES` (limits for one APK when unpacking APKs for YARA; default 2048 MiB and 50000 files), and `UNPACK_TOTAL_MB` (limit for all unpacked APKs together; default 8192 MiB). An APK over a limit is skipped and listed in `FINDINGS.txt`; once the total is used up, every later APK is skipped.

**What it does, in order:** IOC download and recording, device selection, device state (properties, kernel, mounts, SELinux, root artifacts, processes, sockets, settings, logcat), per-service `dumpsys`, package inventory with sideload detection, APK pull with hashes and signer certificates, file listings and targeted or full sdcard pull, bugreport, `adb backup`, androidqf, MVT checks (`check-androidqf`, `check-bugreport`, `check-backup`), then scans (hash-IOC matching, executable-type check, optional YARA and ClamAV).

`adb backup` needs you to unlock the device and confirm on screen. androidqf asks its own questions interactively (backup, intrusion logs, which APKs to download) and waits for Enter when it has finished.

**androidqf behaviour the script works around** (checked against the androidqf 1.8.3 source):

- `--qf-fast` passes `-fast`. androidqf's `-f` turns on verbose output, not fast mode.
- androidqf restarts the adb server when it starts. Under `sudo`, a server started by your own user would come back as root's, with a different adb key, and the phone would ask to allow USB debugging again partway through. androidqf would then keep printing "Trying again in 5 seconds", which looks like a hang. The script restarts the server itself at device selection, so any such prompt appears there.
- When androidqf finishes, it deletes the file named `adb` in its own folder (it assumes it unpacked it there). If an `adb` was already there, the script copies it first and puts it back. Keeping androidqf in a folder of its own avoids this.
- A `key.txt` (age public key) next to androidqf makes it write only an encrypted `<uuid>.zip.age` into its own folder and delete the case's `androidqf/` folder. The script moves the archive into `androidqf/`. MVT cannot read it, so `FINDINGS.txt` prints an `ATTENTION` line. Decrypt with `age -d -i <private key> -o acq.zip <uuid>.zip.age`, then run `mvt-android check-androidqf acq.zip`.

MVT removed `check-adb`, so there is no live-device MVT check; analysis goes through androidqf output, the bugreport and the backup.

**VirusTotal (Android script):** with `--vt`, or when you answer yes to the prompt shown in a terminal, MVT looks up the SHA-256 of non-system package files on VirusTotal (hashes only; no files are uploaded). The API key is never hard-coded, never put on a command line, and never written into the case folder. It comes from, in order: `MVT_VT_API_KEY` or `VT_API_KEY` in the environment, a key saved earlier, or a hidden prompt. At the prompt you can save the key (`~/.config/mobile-forensics/vt_api_key` of the invoking user, mode 600). When a saved key exists you are asked each run whether to use it, enter a new one, delete it, or skip VirusTotal; after entering a new key you are asked whether to replace the saved one. Keys are checked against VirusTotal with one request before the long run starts. Non-interactive runs use the environment or saved key, otherwise skip VirusTotal. `sudo` drops environment variables, so a saved key is the easier route under sudo. `--forget-vt-key` deletes the saved key. Free keys are limited to 4 lookups per minute and 500 per day, hence the default 16-second delay (`--vt-delay`).

**ClamAV progress (both scripts):** `clamscan` has no progress output, so while it runs the script shows a status line: percent, files done/total, MiB done/total, elapsed time, seconds since the last file finished, and the file clamscan has open. The percentage is by bytes and approximate (archives take longer than their size suggests); the last-file age and current file show it is working on a large file rather than hung. In a non-interactive run a status line is logged at every 10% and every 5 minutes. Infected files are listed in `scans/clamav_infected.txt`. Ctrl+C during the scan still finalizes the case.

## iOS

```
-c, --case ID           Case ID (default: ios_<UTC timestamp>)
-e, --examiner NAME     Examiner name recorded in case_info.txt
-u, --udid UDID         Device UDID (required if more than one device is attached)
-o, --out DIR           Output root
-i, --ioc FILE          Extra STIX2 IOC file (repeatable)
    --ioc-dir DIR       Load every *.stix2 directly inside DIR as extra IOCs (repeatable; sub-folders are ignored)
-y, --yara PATH         YARA rules file or directory (repeatable)
    --syslog-seconds N  Live syslog capture length (default 60, 0 = skip)
    --sysdiagnose       Capture a sysdiagnose (you trigger it on the device) and pass it to MVT's check-sysdiagnose (MVT 2026.11.30 only records device details there; review the archive by hand)
    --encrypt-backup    Enable backup encryption first if it is off (changes a device setting)
    --skip-backup       Skip the backup and MVT backup analysis
    --fast              mvt-ios check-backup --fast
    --offline           Do not run "mvt-ios download-iocs"
    --backup-tool T     idevicebackup2 (default) or pymobiledevice3
    --backup-debug      Run idevicebackup2 with -d (protocol debug log)
    --stall-timeout N   Seconds without new backup data before it counts as stalled (default 900, 0 = never)
    --archive | --no-lock | --auto-install
```

Environment: `MVT_IOS_BACKUP_PASSWORD` (otherwise prompted; never placed on a command line).

**What it does, in order:** IOC recording, pairing, lockdown info and diagnostics, installed apps, provisioning and configuration profiles, crash reports, timed syslog, optional sysdiagnose, backup (with encryption handling), `decrypt-backup` and `check-backup`, a `Manifest.db` file inventory with heuristic path hits, then scans (executable-type check, optional YARA and ClamAV). If the phone drops off USB during the backup, the script notices after about 30 seconds, saves `backup/stall_diag_N.txt` (kernel log with wall-clock times, newest files written, whether the phone is reachable) and offers a retry.

**Backup stalls:** the backup runs under a watchdog that watches the backup folder. If it stops growing for `--stall-timeout` seconds, the script saves `backup/stall_diag_N.txt` (free space, the most recently written files, device reachability, `usbmuxd`, kernel log tail) and, interactively, offers to retry with debug logging. A partial backup is kept as `backup/partial_attempt_N`. Before starting, it warns if host free space looks too small or the device has under 7% free storage. Also try `--backup-tool pymobiledevice3`, a direct USB port and a known-good cable, and keep the device unlocked and awake.

Not covered: full-filesystem acquisition (`mvt-ios check-fs`). That needs a separate acquisition method.

## Extra IOC sets (`extra_iocs/`)

MVT's own index (`mvt-android download-iocs`) is loaded on every run. `extra_iocs/` adds indicators from sources that publish no STIX2 file: Zimperium's mobile IOC repository (CSV/TXT), the Lookout ProSpy report, the NCSC BADBAZAAR/MOONSHINE advisory, and a DomainTools BTMOB set via ThreatCluster. `SOURCES.md` lists every source, version, check and gap; `NOTICE.md` covers the data's licensing.

```bash
sudo ./android_forensic.sh --ioc-dir extra_iocs      # the three default files
sudo ./ios_forensic.sh     --ioc-dir extra_iocs
sudo ./android_forensic.sh --ioc-dir extra_iocs -i extra_iocs/optional/watchlist_package_names.stix2
```

| File | Contents | Indicators |
|---|---|---|
| `nation_state_spyware.stix2` | DoNot, Lazarus, Coruna/DarkSword (Zimperium), ProSpy (Lookout), MOONSHINE and BADBAZAAR (NCSC), Intellexa Iraq (Recorded Future), Intellexa (Google GTIG) | 448 |
| `rat_trojan_stealer.stix2` | RATs, spyware and stealers (Zimperium), BTMOB lure (DomainTools) | 7,416 |
| `banking_fraud_phishing.stix2` | banking, fraud, phishing, adware (Zimperium) | 7,075 |
| `optional/watchlist_package_names.stix2` | NCSC Appendix B package names; many are also real apps | 73 |
| `optional/bulk_otp_stealer.stix2` | about 106,000 OTP-Stealer sample hashes; adds about 45 seconds to each MVT load | 106,025 (not committed; rebuild it) |

The `optional/` files are not loaded by `--ioc-dir`; pass them with `-i` if you want them. The bulk file is about 49 MiB, so it is not committed to the repository; the rebuild command below generates it. A watchlist hit means "check the signing certificate", not a finding.

The Android script also matches MD5 and SHA-1 indicators against the APK hash table (`packages/apk_hashes.csv`, exact column match), because many published sets carry only MD5 and MVT's package check uses SHA-256. Hits go to `scans/ioc_hash_hits.txt`. MVT still checks `files.json` hashes of all three types itself.

Matching limits: MVT matches a domain indicator against the URL's host, and a registrable domain also matches its subdomains. IP indicators match as text inside the URL. Vendor feeds contain false positives. A match is a lead, not proof.

To rebuild after a Zimperium update:

```bash
git clone --depth 1 https://github.com/Zimperium/IOC.git zimperium-ioc
python3 extra_iocs/build_extra_iocs.py --zimperium zimperium-ioc \
  --manual extra_iocs/manual_sources.json \
  --mvt-ioc-dir <folder with MVT's downloaded *.stix2 files, e.g. iocs/ of an earlier case> \
  --out extra_iocs
```

`manual_sources.json` holds the values read from reports by hand. Re-check them against the original reports before relying on them. `build_report.txt` lists counts per campaign, duplicates and every rejected value with the reason. An output file the build has no data for (for example `banking_fraud_phishing.stix2` when only `--manual` is given) is removed from `--out` if an earlier build left one, and the report says so.

## Raspberry Pi unit (optional)

`pi_setup.sh` prepares a 64-bit Raspberry Pi (written for the Pi Zero 2 W) to run both scripts, including fully offline.

```bash
./pi_setup.sh          # asks before each step; --yes accepts all
```

Run it once, as your normal user, while the Pi is online. It offers to:

- install the OS packages (`adb`, libimobiledevice utilities, `usbmuxd`, `pipx`, `yara`, `zram-tools`, ...)
- set up compressed swap (zram) for the 512 MB of RAM
- turn on NTP (a Pi has no battery-backed clock)
- add your user to `plugdev` for `adb` access
- install `mvt` and optionally `pymobiledevice3` with `pipx`, using prebuilt packages only (nothing is compiled on the board)
- download the androidqf arm64 release and verify it against that release's `checksums.txt`
- download the MVT indicators for later `--offline` runs

Notes:

- A 64-bit OS is required. The androidqf release has no 32-bit ARM build, so the script refuses to run on a 32-bit system.
- ClamAV is deliberately not installed: its signature database typically needs far more memory than a 512 MB board has. The forensic scripts use it only if present.
- With 512 MB of RAM, MVT analysis of a large iOS backup may run out of memory. Write large cases to external, encrypted storage, not the SD card.
- Confirm the clock is synchronized (`timedatectl`) before each case; otherwise log timestamps will be wrong.
- Not yet tested on a physical Pi.

## Output

Each run creates one case folder under the output root:

```
<case>/
  case_info.txt     tool versions, options, device identifiers, host clock
  REPORT.txt        phases run, failed commands
  FINDINGS.txt      summary of MVT detections and scan hits (including YARA match counts and YARA errors)
  SHA256SUMS        hash of every file in the case (its own digest is also saved next to the folder as <case>.manifest.sha256)
  logs/             main.log, commands.tsv (UTC start/end, exit code, command), tool logs
  iocs/  device/  scans/  mvt/  backup/ ...
```

Android adds `dumpsys/`, `packages/`, `apks/`, `files/`, `logcat/`, `bugreport/`, `androidqf/`. iOS adds `apps/`, `profiles/`, `crash/`, `syslog/`, `diagnostics/`, `sysdiagnose/`, and `backup_decrypted/` when a backup was decrypted.

At the end, the manifest is written and the folder is made read-only (`--no-lock` to skip). Verify later with:

```bash
cd <case> && sha256sum -c SHA256SUMS
# the manifest itself, using the copy kept outside the case folder:
cd "$(dirname <case>)" && sha256sum -c <case>.manifest.sha256
```

Package names and device paths returned by the device are checked before they are used in a host path; a name that is not a valid Android package name is skipped, logged and listed in `FINDINGS.txt` (`packages/rejected_package_names.txt`). Device IDs that are not valid UDIDs are ignored by the iOS script.

`FINDINGS.txt` is a pointer to where to look, not a verdict. Read the underlying MVT output. Two things make a "0 detections" result unreliable, and both are printed as `ATTENTION` lines: on iOS, a backup that ended with a nonzero exit code (`BACKUP INCOMPLETE`, also noted in `REPORT.txt`; MVT still runs on what was copied), and a YARA rules file that wrote errors or never produced a results file.

## Repository hygiene

Case folders contain identifiers such as device serials, Android IDs and Bluetooth MAC addresses. Never commit them:

```
cases/
*.tar.gz
*.tar.gz.sha256
```

## Known limits

- Without a jailbreak or a full-filesystem tool, iOS collection is limited to what lockdown services, crash reports, syslog, sysdiagnose and a backup expose.
- `adb backup` is deprecated and many apps opt out of it.
- `adb` shell access cannot see inside app sandboxes, other user profiles or firmware-level implants.
- Settings and property dumps are only meaningful when compared against a known-clean device on the same firmware build.

## License

Original scripts and documentation: MIT, © 2026 JMGResearch (see `LICENSE` in the repository root). The indicator data in `extra_iocs/` is derived from third-party sources and is not covered by that license; see `extra_iocs/NOTICE.md`.
