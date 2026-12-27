# Sophos XGS Forensic Collection Scripts

Collects evidence from a Sophos Firewall (XGS), analyzes it on a Linux workstation, and writes everything into one timestamped, hashed case folder. The analyzer ranks what looks like a backdoor, a rootkit, persistence, a changed system file or a known-bad indicator.

There are two ways to get the evidence, and they complete each other:

| | Running firewall | Boot stick |
|---|---|---|
| How | SSH or serial console; a read-only collector runs in the firewall's memory | The firewall starts from a USB stick, which copies every sector of its disks |
| Sees | Processes, connections, kernel modules, loaded libraries, `/tmp`, configuration database, files, logs | All files, deleted files, free space, boot areas, UEFI firmware |
| Misses | Whatever a rootkit hides from the running system; deleted files | Everything that lives in memory only |
| Downtime | None | The time of the copy |

**If you can, do both, the running firewall first.** Switching it off destroys processes, connections and `/tmp`.

| Component | Purpose |
|---|---|
| `xgs_forensic.sh` | Main script: collects or opens the evidence, scans, analyzes, seals the case |
| `xgs_make_usb.sh`, `usb/imager.sh` | Builds the boot stick; the program that runs on it |
| `xgs_collect.sh` | Read-only collector (POSIX shell, BusyBox) |
| `xgs_session.py`, `xgs_unpack.py` | Drive the firewall's menu and shell; check and unpack what arrives |
| `xgs_disk.py` | Partitions, file systems, raw search, recovery of deleted files |
| `xgs_analyzer.py`, `xfa/` | Checks and reports (Python 3.8+, standard library only) |
| `rules/`, `iocs/` | YARA rules and indicators for attacks on Sophos Firewall ([sources](iocs/SOURCES.md)) |

> **Use only on firewalls you own or are explicitly authorized to examine.**
> A case holds accounts, addresses and logs, and the boot stick holds complete disks with everything on them. Handle both accordingly.

## Status

Mostly written from public documentation, so try it on a spare or non-critical firewall first. Not known for every model:

- whether it starts from a USB stick without a change in the BIOS setup, and with which key. Sophos's own installer sticks do work on XGS models;
- whether the BIOS is locked, Secure Boot is on, or disks are encrypted. Encrypted partitions are reported but cannot be opened;
- the exact disk layout. Parts of the system can live in memory only; the report says so if no system files are found on the disk.

A clean result is not proof that a firewall is clean.

## Requirements

- Linux with Bash 4.4+, GNU coreutils, findutils and grep, Python 3.8+.
- Running firewall: `ssh`, or a USB serial adapter. The advanced shell must be available (it is not on some trial and home versions).
- Disk copies: root (read-only mounts), `e2fsprogs`, `util-linux`, `zstd`.
- Building the stick: Debian, Kali or Ubuntu on x86-64, internet access for `apt`.
- Optional: `yara`, `clamscan`. A missing tool is offered for installation (`apt`), never installed silently unless you pass `--auto-install`.

Disk images come from a machine that may be compromised, and the workstation's kernel reads their file systems. Use a dedicated computer or a virtual machine.

## Running firewall

```bash
chmod +x *.sh *.py
./xgs_forensic.sh --host 192.0.2.1 -c CASE1 -e "Examiner Name"     # SSH
./xgs_forensic.sh --console /dev/ttyUSB0 -c CASE1                  # serial console, 38400 baud
```

You type the password yourself; it goes straight to the firewall and is not recorded. The script then picks 5 (Device Management) and 3 (Advanced Shell), types the collector into a shell variable, checks its hash and runs it. It never types anything until it recognizes the menu or a shell prompt.

- Ctrl-C stops and keeps what has arrived. Ctrl-T starts at a prompt the script does not recognize. `--manual-menu` leaves the menu to you.
- Suspicious files are copied for a closer look, including programs that were deleted while they still run. `--get PATH` adds your own, `--no-pull` switches this off.
- Over a console the default is `--quick`, with 64 KiB of each log and files cut at 512 KiB (the hash of the whole file is recorded anyway). Expect very roughly 20 to 30 minutes at 38400 baud.
- Messages that the firewall prints in between do no harm: every part carries a hash, and a damaged part is asked for again.
- For the console give the device itself, or a command such as `--console "picocom -b 38400 /dev/ttyUSB0"`. `screen` and `minicom` redraw the text and do not work.
- High availability: collect both nodes.

`--raw-disk sda` (or `all`) also copies the disk while the firewall runs. Use it when the firewall cannot be shut down or does not start from USB. The disk changes while it is read, so the copy is weaker evidence. The script prints the command that analyzes it.

### What it touches on the firewall

Nothing is written to disk by the scripts. The collector contains no command that creates, changes or deletes a file. What cannot be avoided: login records, the shell history of typed lines, access times, some CPU load (it runs at the lowest priority).

## Boot stick

```bash
sudo ./xgs_make_usb.sh --list
sudo ./xgs_make_usb.sh /dev/sdX        # ERASES that stick
```

Take a stick, or better a USB SSD, larger than the firewall's storage (XGS desktop models 16 to 64 GB, rack models up to 480 GB and more). If it is smaller, the copies are compressed. If even that does not fit, the smallest disks are saved first and the copy is marked as incomplete.

Sticks built on Debian or Ubuntu have signed boot files. Kali has none: such a stick starts only where Secure Boot is switched off.

On Kali, packages that a mirror does not deliver come from Kali's own server, `https://kali.download`. `apt`'s signed package lists are used to check them.

1. Collect from the running firewall if you can, then shut it down from its menu (7).
2. Plug the stick in and switch the firewall on. If its own system starts instead, choose the USB stick in the BIOS setup or boot menu.
3. The copy starts by itself after 15 seconds. Progress shows on a monitor and on the serial console (38400 baud); neither is needed. Enter starts at once, `s` opens a shell, `p` powers off.
4. Each copy is read back and compared. The firewall then powers off by itself: remove the stick **before** you switch it on again.

The stick starts a small Linux in memory from your distribution's signed packages. It switches the internal disks to read-only before it reads them, mounts nothing on them and writes only to itself. It saves in this order: basic hardware facts, all disks, then UEFI variables, ACPI and SMBIOS tables, TPM measurements and 16 MiB of UEFI firmware (skipped if the machine blocks it, for example under Secure Boot).

What no software can prevent: an SSD's own housekeeping can erase deleted data while it has power. Not covered: the memory of the separate network processor. Times in the record come from the firewall's clock.

## Analyzing the disks

Plug the stick into the workstation:

```bash
sudo bash xgs_forensic.sh --usb -c CASE1_disk             # finds the stick itself
sudo bash xgs_forensic.sh --image sda.img -c CASE1_disk   # an image you already have
```

File systems that the partition table does not mention are searched for and opened too (`disk/partitions.tsv`). What could not be read is listed in `disk/unread_areas.tsv`.

Every Sophos Firewall holds block lists and checks with the addresses and names of past attacks. A known-bad value on the raw disk is therefore rated by the text around it: CRITICAL if a command or link uses it, INFO if it stands in such a list.

The stick also carries this toolkit in its `toolkit` folder, in the version it was built with; the case is always saved on the computer, not on the stick. The script checks the copy against its hash, opens it read-only, builds the firewall's folder tree, runs the same collector on it, searches every sector for indicators, recovers deleted programs and scripts from free space, and scans everything with YARA and ClamAV.

Limits of recovery: only from ext file systems, only files that were stored in one piece, programs up to 64 MiB, scripts up to 1 MiB. LVM and LUKS are reported but not opened. A start-up archive built into a kernel file is not opened.

Other sources: `--root DIR` for a drive that is already mounted, `--import FILE` for a recorded run of `xgs_collect.sh` (its header explains how to run it by hand).

## What is checked

- **Processes:** hidden from `/proc` listings or from `ps`, running from memory or `/tmp`, deleted or replaced on disk, posing as kernel threads.
- **Libraries:** `LD_PRELOAD`, `ld.so.preload`, unusual libraries in the SSH server (the Pygmy Goat method).
- **Network:** shells and script interpreters with connections, open ports without an owner, raw sockets, known-bad addresses and socket names.
- **Kernel:** modules missing from one of the lists, without a file, or forced; `core_pattern`, `modprobe` and `binfmt_misc` traps.
- **Access:** extra accounts with full control, empty passwords, SSH keys in odd places, SSH server settings. Password hashes are not collected.
- **Persistence:** cron, start scripts, profiles, `hosts` entries that block Sophos.
- **Sophos database:** commands hidden in stored settings, the Asnarök telemetry entry, the `cybersupport` account of an earlier attack. The administrators are listed for you to review.
- **Files:** hidden twins of scripts, programs in temporary folders, SUID files, fresh changes in system folders, hashes and names of known malware.
- **Logs:** commands in web requests, SSH logins from public addresses, logs that lead to `/dev/null`.
- **Firmware:** version against fixed vulnerabilities (CVE-2022-1040, CVE-2022-3236, CVE-2024-12727 and later ones), UEFI volumes, boot areas.
- **`--baseline`:** every difference from an earlier case or a clean firewall with the same version. This is the strongest check for changed system files and firmware, so keep a case of a clean one.

Severity: CRITICAL is a match with published malware. HIGH fits an intruder but can have a harmless reason. MEDIUM needs a look. LOW is context.

## Case folder

```
CASE1/
  FINDINGS.txt  REPORT.txt  case_info.txt  session.json  SHA256SUMS
  analysis/     report.html  findings.txt  findings.json  timeline.csv  observables.csv  state.json
                (with --baseline also baseline_compare.txt)
  collected/    one text file per area (processes, network, files, logs ...)
  pulled/       copies of suspicious files, with index.tsv
  carved/       recovered deleted files, with index.tsv
  disk/         partitions.tsv  raw_hits.tsv  unread_areas.tsv  signatures.tsv  evidence.txt  verify.txt
                (or the live disk copy)
  firmware/     UEFI variables, tables and firmware from the stick
  scans/  logs/  raw/  iocs/
CASE1.manifest.sha256      digest of SHA256SUMS: keep a copy somewhere else
```

`raw/session_output.log` is everything the firewall sent; `logs/session_typed.txt` is everything the script typed. The case is made read-only at the end. Check it later with `python3 xgs_analyzer.py verify CASE1`.

`pulled/` and `carved/` can hold live malware. Do not run or open these files.

## Options

```
Usage: xgs_forensic.sh SOURCE [options]
```

| Option | Meaning |
|---|---|
| `--host ADDRESS` | Running firewall over SSH |
| `--console DEVICE` | Running firewall over its serial console, or a command in quotes that connects to it |
| `--usb [DEVICE\|DIR]` | The boot stick, a copy of its evidence folder, or the `disk` folder of a live case |
| `--image FILE` | Disk image, raw or `.zst` (repeat for several disks of one firewall) |
| `--root DIR` | Mounted drive |
| `--import FILE` | Recorded collector output |
| `--user` `--port` `--identity` `--ssh-option` `--speed` | Connection details |
| `--quick` `--full` `--logs key\|all\|none` `--log-kb N` | How much to collect |
| `--get PATH` `--no-pull` `--pull-mb N` | Copies of single files |
| `--raw-disk NAME` | Copy a disk while the firewall runs |
| `--manual-menu` | You walk through the menu |
| `--skip-verify` `--no-carve` `--work DIR` | Disk copies: no hash check, no recovery, folder for unpacked images |
| `-c, --case` `-e, --examiner` `-o, --out` `--note TEXT` | Case details |
| `-i, --ioc FILE` `--ioc-dir DIR` `--no-bundled-iocs` | Indicators (STIX2, or text with one value per line) |
| `-y, --yara PATH` `--no-builtin-yara` `--no-clamav` | Scanners |
| `--baseline PATH` | Compare with an earlier or clean case |
| `--skip-analysis` `--archive` `--no-lock` `--auto-install` | Rest |

Exit status: 0 complete, 3 partly complete, 1 failed, 2 wrong usage.

`xgs_make_usb.sh [options] /dev/sdX`: `--list` shows USB disks, `--image FILE --size 8G` writes an image file for a virtual machine, `--serial-speed N`, `--wait N` seconds before copying and before power-off, `--packages DIR` keeps downloads, `--any-disk` allows a disk that is not on USB, `--yes`, `--auto-install`.

The analyzer also runs alone: `python3 xgs_analyzer.py analyze CASE --out DIR`, `compare OLD NEW`, `verify CASE`, `iocs --check VALUE`.

## Tests

```bash
sudo python3 -m unittest discover -s tests -t tests      # needs busybox; yara, shellcheck, zstd for all of them
```

Without root the tests that need a fake firewall are skipped. No test attacks anything or connects to a firewall. The boot stick test downloads distribution packages and starts virtual machines, so it only runs when you ask for it (see the top of `tests/test_stick.py`). CI runs all of them, on Python 3.8 and 3.12.
