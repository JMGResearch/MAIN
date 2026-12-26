# Sources, provenance and gaps

`xgs_threats.stix2` was put together on 2026-12-26. It holds 35 indicators of four published attacks on Sophos Firewall
and of one Linux rootkit family.

**How it was read:** the values come from the text that a web search returned for the pages below, and from VirusTotal reports.
The pages themselves were not opened. Compare a match with the original report before you act on it.
Attribution comes from the sources and was not verified independently.

A family name with "(watchlist)" marks a value that can also be harmless. It is reported as HIGH, everything else as CRITICAL.

## Indicators

| Family | Kind | Value | VirusTotal, 2026-12-26 |
|---|---|---|---|
| Pygmy Goat backdoor | SHA-256 | `6455de74ae15071fa98f18cdbc3148c967755e69df7dee747bc31d0387751162` | 30 of 71 engines |
| Pygmy Goat backdoor | MD5 | `c71cd27efcdb8c44ab8c29d51f033a22` | same file |
| Pygmy Goat backdoor | path | `/tmp/.sshd.ipc`, `/tmp/.fgmon_cli.ipc`, `/var/run/goat.pid` | |
| Pygmy Goat backdoor | path | `/run/goat.pid` (added here: `/var/run` is usually a link to `/run`) | |
| Pygmy Goat file name (watchlist) | path | `/lib/libsophos.so` | |
| Asnarok malware | SHA-256 | `736da16da96222d3dfbb864376cafd58239344b536c75841805c661f220072e5` (shell script) | 36 of 69 engines |
| Asnarok malware | domain | `sophosfirewallupdate.com` | 15 engines |
| Asnarok malware | domain | `sophosproductupdate.com` | 15 engines |
| Asnarok malware | domain | `ragnarokfromasgard.com` | 15 engines |
| Asnarok malware | domain | `filedownloaderserverx.com` | 11 engines |
| Asnarok malware | domain | `filedownloaderserver.com` | 10 engines |
| Asnarok malware | domain | `sophosenterprisecenter.com` | 9 engines |
| Asnarok malware | domain | `sophoswarehouse.com` | 6 engines |
| Asnarok malware | file name | `2own`, `.post_MI`, `.pg.sh`, `cssconf.bin` | |
| Asnarok malware | path | `/tmp/.a.PGSQL` | |
| Asnarok address (watchlist) | IP | `43.229.55.44` | 11 engines |
| Asnarok address (watchlist) | file name | `Info.xg` | |
| DriftingCloud address (watchlist) | IP | `180.149.38.136` | 2 engines |
| Cloud Snooper rootkit | SHA-256 | `ec22c6e3537fcc0003bb73dd42f41ae077b2cb3ad9cdab295bca46dc91eac1e1` | 38 of 68 engines |
| Cloud Snooper rootkit | MD5 | `c7a3fefb3c231ad3b683f00edd0e26e4` | same file |
| Cloud Snooper rootkit | MD5 | `a3f1e4b337ba1ed35cac3fab75cec369`, `6a1d21d3fd074520cb6a1fda76d163da`, `9cd93bb2a12cf4ef49ee1ba5bb0e4a95`, `15e96f0ee3abc9d5d2395c99aabc3b92` | no report |
| Cloud Snooper rootkit | process | `snd_floppy`, `rrtkernel` | |
| Cloud Snooper rootkit | file name | `snd_floppy`, `snd_floppy.ko`, `rrtkernel.ko` | |
| Cloud Snooper rootkit | path | `/tmp/rrtserver-lock` | |

ThreatCluster had none of the ten values looked up there. That neither confirms nor contradicts them.

## Sources

| Attack | Source |
|---|---|
| Pygmy Goat (2022, named 2024) | NCSC malware analysis report "Pygmy Goat" (ncsc.gov.uk); Sophos "Pacific Rim" timeline (sophos.com/en-us/blog/pacific-rim-timeline) |
| Asnarok (April 2020, CVE-2020-12271) | Sophos (sophos.com/en-us/blog/asnarok and /asnarok2); SOC Prime Sigma rule (socprime.com/blog/sigma-rule-sophos-firewall-asnarok-malware-campaign); HC3 sector alert (aha.org) |
| DriftingCloud (2022, CVE-2022-1040) | Volexity report, as quoted by securityweek.com and hendryadrian.com |
| Cloud Snooper (February 2020) | SophosLabs report (assets.sophos.com/X24WTUEQ/at/n77r6kb2vmnz7bhxkjr/sophoslabs-cloud-snooper-report.pdf); sophos.com/en-us/blog/cloud-snooper; techmonitor.ai; VirusTotal report of the SHA-256 above |
| CVE-2022-3236 (2022), rule only | Sophos "Covert Channels" (sophos.com/en-us/blog/covert-channels) |

The versions that fix each vulnerability (`xfa/kb.py`) come from the Sophos advisories sophos-sa-20220325, 20220923, 20241219,
20250721 and 20261102, read the same way. The account name `cybersupport` (CVE-2020-29574, Cyberoam firewalls) comes from
sophos-sa-20201210 and from reports about it.

## Left out, and why

- The SSH banner `SSH-2.0-D8pjE` (Pygmy Goat): no source for it was found.
- `libxselinux.so`: no source connects it to Sophos Firewall. A paper from 2019 names it for other malware (Winnti).
- `/tmp/x.sh`, `/tmp/b` and `.lp.sh` (Asnarok): not confirmed by any text found.
- `/var/run/sshd.pid`: named in one article about Pygmy Goat, but every SSH server writes this file.
- `generate_curl_ca_bundle.sh`: a script of the firewall itself, which the Asnarok attackers replaced with a changed copy. The
  analyzer reports a hidden twin of it, and the YARA rule uses the name only together with other traces.
- `cscconf.bin`: the firewall's own program. Only the look-alike `cssconf.bin` is in the list.
- A domain ending in "akamprod.com" (DriftingCloud): its first part was cut off in the text.
- `vsftpd` and `snoopy` as file names (Cloud Snooper): also the names of normal programs. Their hashes are in the list.
- Sophos keeps a longer Pacific Rim list in its own repository. It was not read. Add it with `--ioc FILE`.

## Adding your own

`xgs_forensic.sh --ioc FILE` takes a STIX2 file or a text file with one value per line: domain, URL, IP address, MD5, SHA-1, SHA-256,
e-mail address, or `file_name:`, `file_path:` or `process:` followed by a name. Address ranges are not supported; the report says
so if a list holds one.
