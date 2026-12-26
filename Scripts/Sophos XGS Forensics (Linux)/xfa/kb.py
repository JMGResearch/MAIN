"""What the checks know about Sophos Firewall OS and about attack techniques. Only facts that were
published by Sophos, NCSC, CISA or other named sources are used as facts (see iocs/SOURCES.md);
everything else is worded as a lead."""
from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Optional, Tuple

TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
RUN_DIRS = ("/run/", "/var/run/")
SYSTEM_DIRS = ("/bin/", "/sbin/", "/lib/", "/lib64/", "/usr/", "/scripts/", "/boot/")
CODE_EXT = (".so", ".ko", ".jsp", ".jspx", ".class", ".jar", ".war", ".php", ".pl", ".pm", ".cgi", ".py", ".pyc", ".sh", ".lua", ".rb")
SHELLS = {"sh", "ash", "bash", "dash", "zsh", "ksh", "busybox"}
INTERPRETERS = SHELLS | {"python", "python2", "python3", "perl", "ruby", "php", "php-cgi", "lua", "nc", "ncat", "netcat", "socat", "telnet"}
KERNEL_NAMES = re.compile(r"^(kworker|ksoftirqd|kthreadd|migration|rcu_|rcuo|rcub|watchdog/|kswapd|khugepaged|kcompactd|jbd2/|kdevtmpfs|"
                          r"kauditd|oom_reaper|kblockd|kintegrityd|cpuhp/|idle_inject|ksmd|writeback)")
SOPHOS_NAMES = re.compile(r"(?i)(^|\.)(sophos[a-z0-9-]*|cyberoam|astaro|hitmanpro|surfright)\.[a-z.]{2,}$")
LOG_DIRS = ("/log/", "/var/tslog/", "/var/log/")


def in_dirs(path: str, dirs: Tuple[str, ...]) -> bool:
    return path.startswith(dirs)


class CmdRule(NamedTuple):
    id: str
    severity: str
    what: str
    rx: "re.Pattern[str]"
    attack: str


_SH = r"(?:sudo\s+)?(?:/\S*/)?(?:ba|da|a|z|k)?sh\b"
# Command lines that intruders use and that a firewall's own start scripts have no reason to contain
COMMANDS: List[CmdRule] = [
    CmdRule("CMD-PIPE", "HIGH", "downloads something and pipes it into a shell",
            re.compile(r"\b(?:curl|wget|fetch|ftpget|tftp)\b[^|\n]{0,400}\|\s*" + _SH), "T1105"),
    CmdRule("CMD-DROP", "HIGH", "downloads a file to a temporary folder and makes it executable or runs it",
            re.compile(r"\b(?:curl|wget|fetch|ftpget|tftp)\b.{0,400}?/(?:tmp|var/tmp|dev/shm)/.{0,300}?(?:\bchmod\b|[;&|]\s*" + _SH + r"\s+/)"), "T1105"),
    CmdRule("CMD-DECODE", "HIGH", "decodes hidden data and pipes it into a shell",
            re.compile(r"(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:enc|base64)\b[^|\n]*\s-d|xxd\s+-r)[^|\n]*\|\s*" + _SH), "T1059.004"),
    CmdRule("CMD-DEVTCP", "HIGH", "opens a network connection through the shell (/dev/tcp)",
            re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\d+"), "T1059.004"),
    CmdRule("CMD-NC", "HIGH", "netcat that hands the connection to a program",
            re.compile(r"\b(?:nc|ncat|netcat)\b[^\n;|&]*\s(?:-[a-z]*e|-c|--exec|--sh-exec)\s+\S+"), "T1059.004"),
    CmdRule("CMD-FIFO", "HIGH", "a named pipe joins a shell to a network tool",
            re.compile(r"\bmk(?:fifo|nod)\b.{0,300}\b(?:nc|ncat|netcat|telnet|openssl\s+s_client)\b"), "T1059.004"),
    CmdRule("CMD-SOCKET", "HIGH", "inline script code opens a network connection",
            re.compile(r"\b(?:python[\d.]*|perl|ruby|php|lua)\s+-[a-zA-Z]*[ceEr]\b.{0,600}(?:socket|fsockopen|TCPSocket)", re.S), "T1059.004"),
    CmdRule("CMD-LOGS", "MEDIUM", "empties or removes logs or shell history",
            re.compile(r"(?:\brm\s+(?:-\w+\s+)*|\btruncate\s+(?:-s\s*0\s+)|/dev/null\s*>+\s*|\bln\s+-\w+\s+/dev/null\s+|\bshred\s+(?:-\w+\s+)*)"
                       r"(?:/log/|/var/tslog/|/var/log/|\S*\.(?:ash|bash)_history)"), "T1070.002"),
]


def commands(line: str) -> List[CmdRule]:
    return [r for r in COMMANDS if r.rx.search(line)]


# ------------------------------------------------------------------ fixed vulnerabilities
class Vuln(NamedTuple):
    ids: str
    first: Tuple[int, int, int]
    last: Tuple[int, int, int]      # last affected (major, minor, maintenance release)
    severity: str
    what: str
    fix: str


VULNS: List[Vuln] = [
    Vuln("CVE-2022-1040", (0, 0, 0), (18, 5, 3), "MEDIUM", "authentication bypass and code execution in the user portal and web admin; "
         "exploited in attacks (on the CISA list of exploited vulnerabilities)", "hotfix of March 2022, or 18.5 MR4 and later"),
    Vuln("CVE-2022-3236", (0, 0, 0), (19, 0, 1), "MEDIUM", "code injection in the user portal and web admin; exploited in attacks "
         "(on the CISA list of exploited vulnerabilities)", "hotfix of September 2022, or 19.0 MR2 and later"),
    Vuln("CVE-2024-12727", (0, 0, 0), (21, 0, 0), "MEDIUM", "SQL injection in e-mail protection that can lead to code execution before login",
         "hotfix (the value in /conf/nest_hotfix_status is 320 or higher), or 21.0 MR1 and later"),
    Vuln("CVE-2024-12728", (0, 0, 0), (20, 0, 2), "MEDIUM", "a predictable SSH password set during high-availability setup stays valid",
         "hotfix HF120424.1 or later, or 20.0 MR3 and later"),
    Vuln("CVE-2024-12729", (0, 0, 0), (21, 0, 0), "MEDIUM", "code injection in the user portal after login", "hotfix HF120424.1 or later, or 21.0 MR1 and later"),
    Vuln("CVE-2024-13973, CVE-2024-13974", (0, 0, 0), (21, 0, 0), "LOW", "SQL injection in web admin and a flaw in the update check", "21.0 MR1 and later"),
    Vuln("CVE-2025-6704, CVE-2025-7624, CVE-2025-7382", (0, 0, 0), (21, 5, 0), "LOW", "file writing, SQL injection and command injection flaws "
         "that need certain features switched on", "hotfix, 21.0 MR2, or 21.5 MR1 and later"),
    Vuln("CVE-2026-98432", (0, 0, 0), (23, 0, 0), "MEDIUM", "flaw in the Linux kernel's TCP code", "hotfix HF110626.1, active only after a restart"),
]


def affected(version: Tuple[int, int, int], hotfix: Optional[int] = None) -> List[Vuln]:
    out = []
    for v in VULNS:
        if not v.first <= version <= v.last:
            continue
        if v.ids == "CVE-2024-12727" and hotfix is not None and hotfix >= 320:
            continue
        if v.ids.startswith("CVE-2025-6704") and (21, 0, 2) <= version < (21, 5, 0):
            continue
        out.append(v)
    return out


# ------------------------------------------------------------------ what a section is for
AREAS: Dict[str, str] = {
    "proc/processes": "processes", "proc/hidden": "hidden processes", "net/proc_net": "network connections", "proc/fds": "open files and sockets",
    "proc/maps": "loaded libraries", "kernel/modules": "kernel modules", "access/accounts": "accounts", "access/ssh_keys": "SSH keys",
    "persist/cron": "scheduled jobs", "persist/init": "start scripts", "persist/preload": "preloaded libraries", "files/list": "file list",
    "files/sha256": "file hashes", "sophos/db_checks": "configuration database", "logs/listing": "logs", "boot/dmi": "hardware details",
}
LIVE_ONLY = ("proc/", "net/proc_net", "kernel/modules", "sophos/db_checks", "boot/dmi")
