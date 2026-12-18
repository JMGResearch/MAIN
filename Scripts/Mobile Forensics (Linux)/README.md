# Mobile Forensic Collection Scripts

Two Bash scripts that run a mobile-device acquisition and analysis workflow end to end and write everything into one timestamped, hashed case folder, and an analyzer that reads the case and ranks what looks like a backdoor, spyware, stalkerware, root/jailbreak tooling or a known-bad indicator.

| Component | Platform | Built around |
|---|---|---|
| `android_forensic.sh` | Android | `adb`, [androidqf](https://github.com/mvt-project/androidqf), [`mvt-android`](https://github.com/mvt-project/mvt) |
| `ios_forensic.sh` | iOS | libimobiledevice utilities, [`mvt-ios`](https://github.com/mvt-project/mvt), optional `pymobiledevice3` |
| `forensic_analyzer.py` + `mfa/` | both | Python 3.8+ standard library only; runs automatically at the end of each script, or by hand on any case |
| `rules/mobile_threats.yar` | both | bundled YARA rules (RAT frameworks, Frida, Xposed/LSPatch, shell backdoors, root/jailbreak tools, packers) |

> **Use only on devices you own or are explicitly authorized to examine.**
> These scripts collect sensitive personal data (messages, app data, identifiers). Handle case folders accordingly.

## Status

- `shellcheck` clean; both scripts pass `bash -n`.
- Exercised end to end against mock `adb`, `androidqf`, `mvt-*` and `idevice*` tools, including the install prompts, save-location creation, missing-tool aborts, encrypted and unencrypted iOS backup paths and the iOS stall watchdog.
- Written against MVT 2026.11.30, androidqf 1.8.3 and libimobiledevice 1.3.0 (man pages). The test suite also runs both scripts with the real MVT (checked with 2026.11.30 and 2026.12.17; CI pins 2026.12.17).
- Version 1.0.0 of both scripts was tested end to end on physical Android and iOS devices. The Raspberry Pi setup (`pi_setup.sh`) is the only part not yet tested.
- Version 2.0.0 (analyzer, bundled YARA rules, extra read-only collection) passes the test suite in `tests/` (87 tests on Python 3.13 with the real MVT installed, 84 on Python 3.8 without it; including full runs of both scripts against mock device tools and with the real MVT) but **has not yet been run against a physical device**.

A clean result is not proof that a device is clean. MVT only reports what matches its indicators and checks.

## Requirements

- Linux with GNU coreutils, findutils and grep (the scripts use `find -print0`, `sort -z`, `stat -c`, `readlink -f`, `xargs -P`). Not tested or supported on macOS.
- Bash 4.4+ (older Bash aborts on empty arrays under `set -u`), Python 3 (3.8+ for the analyzer), `sha256sum`.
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
-y, --yara PATH        Extra YARA rules file or directory (repeatable); the bundled rules/mobile_threats.yar run too
    --no-builtin-yara  Do not use the bundled YARA rules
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
    --skip-analysis    Do not run forensic_analyzer.py at the end
    --baseline PATH    Earlier case (or its analysis/ folder) of the same device: list what is new since then
    --no-bundled-iocs  The analysis uses only the case's IOCs, not extra_iocs/*.stix2
    --note TEXT        Free-text note recorded in case_info.txt (authority, reason for the examination)
    --auto-install     Install missing tools without asking
    --tools-dir DIR    Where to install androidqf if it has to be downloaded
```

Environment: `MVT_ANDROID_BACKUP_PASSWORD`, `BACKUP_TIMEOUT` (seconds, default 3600), `ANDROIDQF`, `KNOWN_INSTALLERS_RE` (ERE of installer package names treated as app stores when flagging sideloaded apps), `UNPACK_MAX_MB` and `UNPACK_MAX_FILES` (limits for one APK when unpacking APKs for YARA; default 2048 MiB and 50000 files), and `UNPACK_TOTAL_MB` (limit for all unpacked APKs together; default 8192 MiB). An APK over a limit is skipped and listed in `FINDINGS.txt`; once the total is used up, every later APK is skipped.

**What it does, in order:** IOC download and recording, device selection, device state (properties, kernel, mounts, SELinux, root artifacts, processes with their SELinux labels, sockets, settings, user-installed CA certificates, device clock with UTC offset, logcat), per-service `dumpsys`, package inventory with sideload detection and package-manager queries for the components behind launcher icons, accessibility services, notification listeners, device admins, VPN, keyboards, autofill, boot and SMS receivers, APK pull with hashes and signer certificates, file listings and targeted or full sdcard pull, bugreport, `adb backup`, androidqf, MVT checks (`check-androidqf`, `check-bugreport`, `check-backup`), scans (hash-IOC matching, executable-type check, YARA with the bundled and your own rules, ClamAV), then the heuristic analysis (below).

The collection commands added in 2.0.0 only read (no settings changes, nothing installed). Service names that `dumpsys -l` returns are passed to the device shell only if they are plain names; anything else is skipped and logged.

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
-y, --yara PATH         Extra YARA rules file or directory (repeatable); the bundled rules/mobile_threats.yar run too
    --no-builtin-yara   Do not use the bundled YARA rules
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
    --skip-analysis | --baseline PATH | --no-bundled-iocs | --note TEXT   (as for Android)
```

Environment: `MVT_IOS_BACKUP_PASSWORD` (otherwise prompted; never placed on a command line).

**What it does, in order:** IOC recording, pairing, lockdown info and diagnostics, Developer Mode status, installed apps, provisioning and configuration profiles, supervision/MDM state (`pymobiledevice3 profile cloud-configuration`), crash reports, timed syslog, optional sysdiagnose, backup (with encryption handling), `decrypt-backup` and `check-backup`, a `Manifest.db` file inventory with heuristic path hits, scans (executable-type check, YARA with the bundled and your own rules, ClamAV), then the heuristic analysis (below). If the phone drops off USB during the backup, the script notices after about 30 seconds, saves `backup/stall_diag_N.txt` (kernel log with wall-clock times, newest files written, whether the phone is reachable) and offers a retry.

**Backup stalls:** the backup runs under a watchdog that watches the backup folder. If it stops growing for `--stall-timeout` seconds, the script saves `backup/stall_diag_N.txt` (free space, the most recently written files, device reachability, `usbmuxd`, kernel log tail) and, interactively, offers to retry with debug logging. A partial backup is kept as `backup/partial_attempt_N`. Before starting, it warns if host free space looks too small or the device has under 7% free storage. Also try `--backup-tool pymobiledevice3`, a direct USB port and a known-good cable, and keep the device unlocked and awake.

Not covered: full-filesystem acquisition (`mvt-ios check-fs`). That needs a separate acquisition method.

## Heuristic analysis (`forensic_analyzer.py`)

MVT reports indicator matches and a few checks. The analyzer adds what an examiner would otherwise piece together by hand: it reads the whole case folder, scores every app, checks device state for backdoors and tampering, sweeps all collected text for known-bad indicators, and writes a ranked report with the evidence (file and line) behind each finding. It needs only Python 3.8+ and the standard library, never connects to the network, and never modifies the case folder it reads.

Both scripts run it at the end (`analysis/` inside the case, before the manifest is written). It also works on its own, including on cases made by version 1.0.0 of the scripts (checks whose input is missing are listed as coverage gaps):

```bash
python3 forensic_analyzer.py analyze <case>                    # writes <case>_analysis_<UTC> next to the case
python3 forensic_analyzer.py analyze <case> --baseline <earlier case or analysis folder>
python3 forensic_analyzer.py compare <old analysis> <new analysis>
python3 forensic_analyzer.py verify  <case>                    # manifest + anchor check
python3 forensic_analyzer.py apk     suspicious.apk [--json]   # static analysis of APK files
python3 forensic_analyzer.py iocs --check evil.example com.some.app 1.2.3.4   # exit 3 on a match
```

`analyze` options: `--ioc FILE` / `--ioc-dir DIR` (STIX2 or plain lists, one value per line), `--no-bundled-iocs`, `--no-case-iocs`, `--apk-scope 3p|all|none`, `--recent-days N`, `--sweep-budget-mb N`, `--no-sweep`, `--deep-sweep`, `--fail-on LEVEL` (exit 3, for scripted triage), `--platform`, `--quiet`. It refuses to write into a finalized case (that would break the manifest) unless `--force` is given.

**Android checks**

- **Apps.** Every third-party APK is parsed without external tools: binary manifest (also when attribute names are stripped), app label from `resources.arsc`, DEX strings, v1/v2/v3/v3.1 signer certificates, embedded APK/DEX payloads, and zip tricks malware uses against analysis tools (fake "encrypted" flags, unknown compression methods, duplicate or mismatched entries, a decoy end-of-directory record). Each app gets a risk score from what it declares and what it does: accessibility service (especially combined with gesture dispatch, or with a shell command that enables itself), notification listener, device admin, SMS/call receivers, keyboard, VPN, overlay, surveillance permission combinations, hidden launcher icon, dynamic code loading, shell/su execution, screen capture, Telegram bot or Discord webhook exfiltration, hard-coded raw-IP or dynamic-DNS C2, emulator/anti-analysis checks, packers, debug or public AOSP test-key signatures, package names or labels that imitate system apps, installs over `adb`, from outside an app store or by another third-party app (dropper). Device data raises the score further: accessibility, notification and admin access actually switched on, default SMS app, battery-optimization exemption, background microphone/camera/location use (`appops`), recording at acquisition time. Known RAT frameworks (Metasploit, AhMyth, L3MON, AndroRAT) are named directly.
- **Remote access and backdoors.** ADB over TCP or Wi-Fi, ADB without authorization, listening sockets with the owning app or user resolved (Frida 27042, ADB 5555, shells), netcat-style or reverse shells, programs running from `/data/local/tmp` or shared storage, executables and scripts in `/data/local/tmp`, `LD_PRELOAD` and `wrap.*` launch wrappers, code loaded from shared storage, risky APK files and executables left in user storage (pulled copies are analyzed).
- **Root, hooking and integrity.** su binaries, Magisk/KernelSU/APatch daemons, modules, mounts, init services and SELinux domains, Zygisk/LSPosed, Frida in processes and logs, kernel modules, permissive SELinux, unlocked bootloader / non-green verified boot, test-keys or debuggable builds, fingerprint mismatches, old security patch.
- **Interception and control.** Device-wide or Wi-Fi proxies, private DNS, always-on VPN, user-installed CA certificates, device/profile owners (MDM) and work profiles, Play Protect or package verification switched off, unknown sources.
- **Indicators.** Package names, signer certificates, APK and DEX hashes, URLs/domains/IPs inside APKs, live connections, processes, proxy and DNS settings, and a sweep over all collected text (logcat, dumpsys, bugreport, androidqf output, pulled files) for every indicator. MVT results (below), ClamAV, YARA and hash-scan hits are folded into the same report.

**iOS checks**

Known-bad apps (installed and in the installation history), processes, profiles and proxies; apps signed outside the App Store (enterprise, ad-hoc, development) and private entitlements (no-sandbox, platform-application, task-for-pid); TrollStore, sideloading and jailbreak apps, files, processes and log lines; unusual process paths in crash logs and sysdiagnose (`shutdown.log` delayed-reboot clients, the technique used to spot Pegasus-style implants); configuration profiles with proxy, VPN, root-CA or MDM payloads, profiles that cannot be removed, unremovable MDM enrollment and supervision; proxies found in the backup's network preferences; Wi-Fi sync, Developer Mode, no passcode and old iOS versions.

**MVT results** (both platforms). MVT 2026.x gives every alert a level and records whether an indicator matched. Indicator matches become `MVT-DETECTED` at MVT's level: CRITICAL, or HIGH for weaker matches such as a domain that appears only in a backup file path (a match at a lower level is raised to HIGH). MVT's own heuristics, with no indicator behind them (a root app installed, an old patch level, a risky setting), become `MVT-ALERT` at MVT's level capped at HIGH, so they never read as known-bad matches. `alerts.json` repeats the module files; each alert is counted once. Output of older MVT versions (records without a level) is still read, as CRITICAL `MVT-DETECTED`, and their console warnings, which carried the heuristic detections, stay MEDIUM. Every MVT run gets a coverage note: `ok`; `missing` when MVT stopped (a non-zero exit status in `logs/commands.tsv` or a FATAL line in its console log, with MVT's reason); `partial` when MVT loaded no modules for the data (current MVT has none that examine a sysdiagnose). Warnings about the run itself are listed as INFO.

**Output** (`analysis/`): `report.html` (self-contained, no scripts or external resources; verdict, findings with evidence and ATT&CK Mobile technique IDs, app table, coverage), `findings.txt`, `findings.json` (machine-readable, with tool version, code digest and the SHA-256 of every IOC file used), `apps.csv`, `observables.csv` (every domain, IP, URL, hash, package and process seen, for pivoting), `timeline.csv` (installs, updates, crashes, profile installs and other events, converted to UTC using the device's time zone), and `baseline_compare.txt` with `--baseline`. CSV cells that a spreadsheet would run as a formula are neutralized.

**Severities.** CRITICAL means a known-bad indicator or malware framework matched. HIGH is a strong backdoor, spyware or tampering signal; each still has benign explanations (a rooted hobbyist phone, a company MDM, a developer's Frida). MEDIUM needs review, LOW and INFO are context. App scores are tuned so that one weak signal never reaches HIGH, and apps installed from an app store and not hidden count at 60%. The verdict line says what the worst finding means, and "no known indicators" is never reported as "clean": the coverage list shows what could not be examined.

Comparing against a baseline of the same phone (`--baseline`) is the most reliable way to spot an implant: new apps, new findings, newly granted accessibility/notification/admin access, new default-app roles, profiles and observables are listed separately.

## Bundled YARA rules (`rules/mobile_threats.yar`)

Used by both scripts whenever `yara` is installed (`--no-builtin-yara` turns them off; `-y` adds your own). They scan pulled APKs, the unpacked contents of third-party APKs, pulled files and, on iOS, the backup, crash logs and profiles. Rules cover Metasploit/Meterpreter (Java stager and native mettle), AhMyth, L3MON, AndroRAT, Frida servers and gadgets, LSPatch and Xposed modules, apps that switch on their own accessibility service, Telegram-bot SMS stealers, Discord webhooks, icon hiding combined with device-admin lock/wipe, reverse/bind shell scripts, Android root exploits and root tools, commercial packers, and iOS jailbreak/TrollStore binaries and artifacts. The severity is part of each rule name (`MFA_CRIT_`, `MFA_HIGH_`, `MFA_MED_`, `MFA_LOW_`) and every rule documents its known false positives in `meta.fp`. Results land in `scans/yara_<rules>.txt` and in the analysis report.

## Tests (`tests/`)

```bash
python3 -m unittest discover -s tests -t tests -v
```

87 tests: APK internals (binary XML, `resources.arsc` encodings, DEX, signing blocks, DER, zip tricks), IOC loading and matching, Android and iOS analysis of synthetic infected and clean cases (the clean cases must produce no MEDIUM or worse findings, with the bundled IOC sets loaded), CLI behaviour (verify catches tampering and a rewritten manifest, `--fail-on`, baseline/compare, output placement), every YARA rule against positive and negative samples, MVT result reading (alert levels, older MVT output, runs that stopped), `shellcheck`, full runs of both scripts against mock device tools (`tests/mocks/mockdev.py` answers like `adb`, androidqf, libimobiledevice, `pymobiledevice3` and MVT), and the same runs with the real MVT. Test data is generated in Python at run time (`tests/fixtures.py`); no malware or real device data is stored in the repository. `yara` and `shellcheck` tests are skipped when the tools are missing. The GitHub workflow `.github/workflows/mobile-forensics.yml` runs the suite on Python 3.8 and 3.12 for pull requests that touch this folder, or by hand; the 3.12 job installs the real MVT first.

**Real MVT** (`RealMvtTests` in `tests/test_scripts.py`). Both scripts run with the real `mvt-android` and `mvt-ios` against synthetic data built to MVT's formats: an `adb backup` file holding an SMS, a bugreport, an androidqf acquisition (packages, processes, properties, settings, backup) and an iOS backup (`Manifest.db`, `Info.plist`, SMS database, Safari local storage, a configuration profile). The tests check that MVT itself flags each planted indicator (C2 domain in an SMS, RAT package, `frida-server` process, profile UUID, a domain in a backup file path), that it flags nothing in the clean case, and that the analyzer keeps MVT's indicator matches apart from its heuristics. MVT runs offline (`MVT_NETWORK_ACCESS_ALLOWED=false`) with temporary data and config folders. The tests use `mvt-android` and `mvt-ios` from `MFA_REAL_MVT_BIN` or PATH and are skipped when they are missing; `MFA_REQUIRE_REAL_MVT=1` turns the skip into a failure (MVT needs Python 3.11+):

```bash
python3 -m venv ~/mvt-venv && ~/mvt-venv/bin/pip install mvt==2026.12.17
MFA_REAL_MVT_BIN=~/mvt-venv/bin MFA_REQUIRE_REAL_MVT=1 python3 -m unittest discover -s tests -t tests -v
```

**androidqf** is a stand-in in every test run: `mockdev.py` answers like androidqf (version, device serial, output folder) and copies a synthetic acquisition into the case, which the real MVT then checks. The real androidqf is not run by the tests.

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
| `banking_fraud_phishing.stix2` | banking, fraud, phishing, adware (Zimperium) | 7,074 |
| `optional/watchlist_package_names.stix2` | NCSC Appendix B package names; many are also real apps | 73 |
| `optional/bulk_otp_stealer.stix2` | about 106,000 OTP-Stealer sample hashes; adds about 45 seconds to each MVT load | 106,025 (not committed; rebuild it) |

The analyzer loads the three default files on every run whether or not `--ioc-dir` was given (turn that off with `--no-bundled-iocs`); MVT uses them only when passed with `--ioc-dir`/`-i`. The `optional/` files are not loaded by `--ioc-dir`; pass them with `-i` if you want them. The bulk file is about 49 MiB, so it is not committed to the repository; the rebuild command below generates it. A watchlist hit means "check the signing certificate", not a finding.

The Android script also matches MD5 and SHA-1 indicators against the APK hash table (`packages/apk_hashes.csv`, exact column match), because many published sets carry only MD5 and MVT's package check uses SHA-256. Hits go to `scans/ioc_hash_hits.txt`. MVT still checks `files.json` hashes of all three types itself.

Matching limits: MVT matches a domain indicator against the URL's host, and a registrable domain also matches its subdomains. IP indicators match as text inside the URL. Vendor feeds contain false positives. A match is a lead, not proof. Shared hosting and service domains (GitHub, Dropbox, Telegram's and Discord's APIs, IP-lookup services and similar) are dropped as bare-domain indicators by both the builder and the analyzer, because they would match unrelated apps; a specific URL path on them is kept.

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
  FINDINGS.txt      analyzer verdict and ranked findings, then MVT detections and scan hits (YARA match counts and errors)
  SHA256SUMS        hash of every file in the case (its own digest is also saved next to the folder as <case>.manifest.sha256)
  logs/             main.log, commands.tsv (UTC start/end, exit code, command), tool logs
  analysis/         report.html, findings.txt, findings.json, apps.csv, observables.csv, timeline.csv (see Heuristic analysis)
  iocs/  device/  scans/  mvt/  backup/ ...
```

Android adds `dumpsys/`, `packages/`, `apks/`, `files/`, `logcat/`, `bugreport/`, `androidqf/`. iOS adds `apps/`, `profiles/`, `crash/`, `syslog/`, `diagnostics/`, `sysdiagnose/`, and `backup_decrypted/` when a backup was decrypted.

At the end, the manifest is written and the folder is made read-only (`--no-lock` to skip). The analysis runs before the manifest, so `analysis/` is covered by it. Verify later with:

```bash
python3 forensic_analyzer.py verify <case>      # every file, files added later, and the anchor; exit 1 on any problem
# or by hand:
cd <case> && sha256sum -c SHA256SUMS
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
