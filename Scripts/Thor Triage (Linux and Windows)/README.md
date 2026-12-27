# Thor Triage

Scripts that look for signs of a break-in on Windows and Linux PCs. They need nothing installed and change nothing except their own output folder. They collect evidence, rank what looks suspicious, and on later runs show what is new.

![Example report with made-up data](docs/report.png)

| Script | Use |
|---|---|
| `thor-triage.sh` | The one command for a running Linux PC: runs everything, then opens the report |
| `linux-triage.py` | Check a running Linux PC, or the disk of a switched-off Linux or Windows PC. Python 3.6 or later |
| `windows-disk.py` | The part for Windows disks. Keep it next to `linux-triage.py`, which starts it by itself |
| `Invoke-ThorTriage.ps1` | Check a running Windows PC. PowerShell 5.1 or later |
| `scan-disk.sh` | Scan a mounted Windows or Linux disk with THOR Lite |

> **Use only on PCs you own or are explicitly authorized to examine.**

## Start

Linux. Install it once, in a folder that only administrators can change:

```
sudo git clone https://github.com/JMGResearch/MAIN /opt/MAIN
sudo ln -s "/opt/MAIN/Scripts/Thor Triage (Linux and Windows)" /opt/thor-triage
sudo ln -s /opt/thor-triage/thor-triage.sh /usr/local/bin/thor-triage
```

From then on, one command checks the PC and opens the report. It asks for your password by itself:

```
thor-triage
```

If THOR Lite is installed too, it runs as well, which can take hours. `thor-triage quick` leaves it out. To update, run `sudo git -C /opt/MAIN pull`.

Without installing anything, for example from a USB stick, `linux-triage.py` is enough:

```
sudo python3 -I linux-triage.py
```

Windows, in a PowerShell window opened as administrator:

```
powershell -ExecutionPolicy Bypass -File .\Invoke-ThorTriage.ps1
```

A run takes from less than a minute to about 30 minutes, mostly depending on the number of files. Then open `report.html` in the new `run-...` folder.

## Read the report

- **High**: look at it today. **Medium**: find out what it is. **Low**: only for reference.
- "What to do next" gives the next step for each type of finding.
- "What was checked" lists every check as OK, PARTIAL, FAILED or SKIPPED. No findings never means the PC is clean, only that the checks that completed found nothing.

When you have read a report and everything in it is yours, accept it. Later runs then only count what is new or has become worse:

```
thor-triage --accept
powershell -ExecutionPolicy Bypass -File .\Invoke-ThorTriage.ps1 -AcceptLastRun
```

For a mounted disk, add the same `--disk` option again.

Exit codes: 0 everything was checked and nothing is High, 1 something is High, 2 nothing is High but some checks were incomplete, 3 the script could not run.

## If you suspect a rootkit

A rootkit can hide things from every program on the same system, these scripts included. Start another Linux, for example from a USB stick, mount the suspect disk read-only and check it from there. Nothing on that disk is run. `lsblk -f` shows the names of the disks.

A Linux disk:

```
sudo mkdir -p /mnt/disk
sudo mount -o ro,noload,nosuid,nodev,noexec /dev/sdX2 /mnt/disk
sudo python3 -I linux-triage.py --disk /mnt/disk
```

A Windows disk. Shut Windows down with Shift held on "Shut down", because otherwise it only half shuts down and the newest changes may be missing:

```
sudo mkdir -p /mnt/disk
sudo mount -t ntfs-3g -o ro,nosuid,nodev,noexec /dev/sdX3 /mnt/disk
sudo python3 -I linux-triage.py --disk /mnt/disk
```

- With BitLocker, unlock the disk first: `sudo cryptsetup open --type bitlk --readonly /dev/sdX3 win`. It asks for the recovery key. Then mount `/dev/mapper/win`.
- If the report says that Windows compressed some files, mount the disk with `-t ntfs3` instead of `-t ntfs-3g`, and it can read those too.
- `scan-disk.sh` scans the same disk with THOR Lite as a second opinion.

## Your own indicators

Put hashes (MD5, SHA1 or SHA256), IP addresses, networks, domains or web addresses in a text file, one per line. `name:evil.exe` finds every file with that name. Text after a comma or `#` is a note.

```
sudo python3 -I linux-triage.py --iocs list.txt
powershell -ExecutionPolicy Bypass -File .\Invoke-ThorTriage.ps1 -Iocs .\list.txt
```

## What is checked

**Linux**: processes, network connections and open doors, hidden processes, kernel modules and settings, listings and socket tables compared in two ways to find a rootkit, systemd units, cron, startup files and about 40 other places that start programs, PAM, accounts, sudo rules, SSH keys and settings, hosts file, shell history, sign-ins, installs, browser extensions, containers, web shells, every system program and library against its package (apt, dnf, pacman, apk), programs that belong to no package, setuid programs and file capabilities.

**Windows**: processes, network connections, forwarded ports, DNS, services, drivers with known holes, scheduled tasks and hidden tasks, registry autostart places, COM hijacks, WMI subscriptions, shortcuts, PowerShell profiles, accounts, sign-ins, cleared logs, PowerShell script logs, Defender alerts and exclusions, security settings, boot settings and EFI files, root certificates, hosts file, browser extensions, programs that ran, commands typed in PowerShell and in the Run box, downloaded files, signatures and renamed programs.

**A Windows disk, from Linux**: the registry with the changes that Windows had not merged yet, services, drivers, scheduled tasks and hidden tasks, autostart places, COM hijacks, WMI subscriptions, shortcuts, accounts and administrators, event logs, Defender, security settings, root certificates, hosts file, browser extensions, programs that ran, typed commands, and the signature of every program that starts by itself or lies where malware does. Signatures are checked without Windows, so a Windows that lies about them makes no difference.

Command lines from all of these are tested for common attack patterns, also inside Base64 and when their words are broken up to hide them, as in `p^owershell` or `cu''rl`. Findings carry their MITRE ATT&CK number.

## Optional extras

- **VirusTotal**: looks up the most suspicious files. Only SHA256 hashes are sent, never files. On Linux, save your key once where only root can read it: start this, paste the key and press Enter. It does not show on the screen.

  ```
  printf 'Paste the key, then press Enter (it stays invisible): '; read -rs K; echo "$K" | sudo install -m 600 /dev/stdin /etc/thor-triage.key; unset K
  ```

  On Windows, set the environment variable `VT_API_KEY`.
- **THOR Lite**: not included. Get it and a licence from Nextron Systems and unpack it into `thor-linux` next to the scripts. It is only needed for `thor-triage`, `linux-triage.py --thor` and `scan-disk.sh`.
- **Autoruns**: put Sysinternals `autorunsc64.exe` in a `tools` folder next to the Windows script to add its list of autostart entries.

## Good to know

- Keep the scripts in a folder that only administrators can write to.
- Results can contain secrets. The report hides common passwords and keys, but the evidence files do not. Do not publish them.
- The output folder also holds the baseline and the list of accepted findings. Someone who can change that folder can hide things from later runs, so keep a copy elsewhere.
- Package checks trust the package database on the disk, which an attacker with root access could change.
- On a running Windows, settings of people who are not signed in are only partly checked. On a mounted disk they are.
- On a Windows disk these are not checked: the EFI partition, other drives, containers, and whether a certificate was withdrawn later.
- A program whose certificate has run out is only trusted if a time stamp proves that it was signed before.
- Encrypted, remote and very large files are not read, and the memory of programs is not searched.
- If a check says it stopped at a limit, run again with a higher one. On Windows that is `-MaxFiles`, `-MaxWalkMinutes` or `-MaxHashMinutes`, on Linux `--max-files` or `--walk-minutes`.

## Tests

```
sudo python3 tests/test_linux_triage.py
sudo python3 tests/test_windows_disk.py
powershell -ExecutionPolicy Bypass -File .\tests\Test-WindowsTriage.ps1
```

The scripts contain the patterns that they look for. To not report each other or their tests, they know the hashes of these files. After you changed one, run `python3 tests/own_hashes.py`.

GitHub runs the tests for pull requests that change this folder, or by hand, on Ubuntu 22.04 and 24.04, Windows Server 2022 and 2025 and Windows 11. There the Windows test also gets `-Plant`: it plants harmless look-alikes of malware and checks that each one is found. Only use that on a machine you can throw away.
