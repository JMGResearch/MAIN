#!/usr/bin/env python3
"""Linux triage: collect evidence, rank suspicious files, compare with a baseline.

Run it as root on the Linux PC you want to check:

    sudo python3 -I linux-triage.py
    sudo python3 -I linux-triage.py --thor        # also run THOR Lite (can take hours)

-I stops Python from loading modules out of the current folder as root.

When you have read the report and know that everything in it is yours:

    sudo python3 -I linux-triage.py --accept      # later runs only show what is new

If you suspect a rootkit, start another Linux (a live USB is fine), mount the
suspect disk read-only and check it from there. Nothing on that disk is run:

    sudo python3 -I linux-triage.py --disk /mnt/disk

This works for a Windows disk too, if windows-disk.py lies next to this file.

To check another PC, copy this file (and the thor-linux folder for --thor) to a
USB stick and run it there. It needs Python 3.6 or later and nothing else.

Your own indicators (hashes, IP addresses, domains) go in a text file, one per
line, and are compared with everything that was collected:

    sudo python3 -I linux-triage.py --iocs indicators.txt

VirusTotal lookups need a key and only ever send SHA256 hashes, never files. Save
the key once, where only root can read it. Start this, paste the key, press Enter:

    printf 'Paste the key, then press Enter (it stays invisible): '; read -rs K; echo "$K" | sudo install -m 600 /dev/stdin /etc/thor-triage.key; unset K

The environment variable VT_API_KEY works too, and comes first.

Every check is reported as OK, PARTIAL, FAILED or SKIPPED. The report never says
"clean". Nothing on the machine is changed except the output folder. That folder
can contain secrets from command lines and logs, so treat it as sensitive.

Exit codes: 0 all checks completed, no High findings; 1 at least one High
finding; 2 no High findings but coverage was incomplete; 3 could not run.
"""
import argparse
import base64
import binascii
import calendar
import collections
import contextlib
import csv
import fcntl
import glob
import grp
import gzip
import hashlib
import html
import importlib.util
import ipaddress
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor

try:
    import ctypes
except ImportError:  # Some small Python builds leave it out.
    ctypes = None
try:
    import sqlite3
except ImportError:
    sqlite3 = None

VERSION = "2.2.1"
KEY_FILE = "/etc/thor-triage.key"
HERE = os.path.dirname(os.path.abspath(__file__))
SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/")
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/")
SCRIPT_NAME = re.compile(r"\.(sh|py|pl|rb|php|js)$")
PROGRAM_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/systemd", "/lib/systemd")
SKIP_FS = {"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs",
           "configfs", "pstore", "bpf", "autofs", "mqueue", "hugetlbfs", "fusectl", "binfmt_misc", "nsfs",
           "squashfs", "iso9660", "nfs", "nfs4", "cifs", "smb3", "overlay", "efivarfs", "rpc_pipefs"}
# On these, a folder's link count gives the number of folders inside it.
COUNTED_FS = {"ext2", "ext3", "ext4", "xfs", "tmpfs"}
# Program names that malware likes to copy. The real ones live in system folders.
SYSTEM_NAMES = {"sshd", "systemd", "init", "cron", "crond", "dbus-daemon", "rsyslogd", "agetty", "login",
                "systemd-journald", "systemd-logind", "systemd-udevd", "NetworkManager", "kthreadd",
                "kworker", "ksoftirqd", "kswapd0", "khugepaged", "udevd", "polkitd", "auditd"}
KERNEL_NAMES = re.compile(r"(kworker|ksoftirqd|kswapd|kthreadd|khugepaged|kcompactd|kauditd|kdevtmpfs|ksmd|migration/|rcu_|jbd2/|scsi_eh_|irq/)")
PERSIST = {"service", "cron", "startup", "udev", "pam"}
SHELLS = re.compile(r"(sh|bash|dash|zsh|ksh\w*|fish|ash|tcsh|csh|busybox|python[\d.]*|perl[\d.]*|ruby[\d.]*|php[\d.]*|lua[\d.]*|node|awk|gawk|mawk)$")
PASSWORD_PROGRAMS = {"sshd", "sshd-session", "login", "agetty", "sudo", "su", "ssh-agent", "gpg-agent", "polkitd", "gnome-keyring-d",
                     "gdm-session-wor", "lightdm", "sddm-helper", "kwalletd5", "kwalletd6", "keepassxc"}
# Programs that read raw network traffic as part of their job.
SNIFFERS = {"NetworkManager", "dhclient", "dhcpcd", "systemd-networkd", "systemd-network", "wpa_supplicant", "hostapd", "iwd", "dumpcap",
            "tcpdump", "wireshark", "tshark", "nmap", "arpwatch", "arp-scan", "lldpd", "snort", "suricata", "zeek", "kismet", "bettercap",
            "ettercap", "airodump-ng", "netdiscover", "masscan", "dnsmasq", "dhcpd", "keepalived", "connmand", "ModemManager"}
# Programs that let someone use this PC from elsewhere, or open a tunnel into its network.
REMOTE_TOOLS = re.compile(
    r"(anydesk|teamviewerd?|rustdesk|SRServer|SRAgent|SRStreamer|splashtop\S*|connectwise\S*|screenconnect\S*|meshagent|dwagent|dwagsvc|"
    r"nxserver\S*|nxd|x11vnc|x0vncserver|Xvnc|Xtigervnc|vino-server|wayvnc|krfb|gnome-remote-de\S*|xrdp|ngrok|cloudflared|frpc|frps|chisel|"
    r"ligolo\S*|gs-netcat|gsocket|tmate|bore|playit\S*|localtonet|pagekite\S*|rathole|nezha-agent)$", re.I)

COMMAND_RULES = [
    (r"/dev/(tcp|udp)/[\w.\-]+/\d+", "opens a network shell through /dev/tcp", 80),
    (r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", "downloads and runs a script", 60),
    (r"\b(ba|z|da|k)?sh\b\s+(-c\s+)?[\"']?(\$\(|`|<\()\s*(curl|wget)\b", "downloads and runs a script", 60),
    (r"\b(curl|wget)\b.*/(tmp|var/tmp|dev/shm)/\S+.*(chmod\s+\S*[x7]|[;&]\s*(sh|bash|/tmp|/var/tmp|/dev/shm)\b)", "downloads a program to a temporary folder and runs it", 60),
    (r"\b(nc|ncat|netcat)\b.*\s(-e|-c|--exec|--sh-exec)\s*\S*(sh|bash)\b", "network tool attached to a shell", 80),
    (r"\bsocat\b.*\bexec:", "socat attached to a program", 60),
    (r"\b(base64|base32)\s+(-d|--decode|-D)\b.*\|\s*(sudo\s+)?((ba|z|da|k)?sh|python\d?|perl)\b", "decodes and runs hidden code", 80),
    (r"\b(xxd\s+-r|openssl\s+(enc|base64|aes\S*))\b.*\|\s*(sudo\s+)?((ba|z|da|k)?sh|python\d?|perl)\b", "decodes and runs hidden code", 80),
    (r"python[\d.]*\s+-c\s+.*(exec|eval)\s*\(.*(b64decode|decompress|fromhex|unhexlify)", "Python runs hidden code", 80),
    (r"python[\d.]*\s+-c\s+.*(socket|pty\.spawn).*(connect|spawn)", "Python network shell", 80),
    (r"perl\s+-e\s+.*socket", "Perl network shell", 70),
    (r"\b(php|ruby|lua|awk|gawk)\b.*(fsockopen|TCPSocket|socket\.tcp|/inet/tcp/)", "network shell in a script language", 80),
    (r"\bmkfifo\b.*\b(nc|ncat|openssl)\b", "network shell through a pipe", 80),
    (r"\b(gs-netcat|gsocket)\b", "hidden remote shell tool (gsocket)", 70),
    (r"\b(xmrig|minerd|cpuminer|stratum\+(tcp|ssl))\b|--donate-level|\b(supportxmr|moneroocean|nanopool|c3pool|hashvault)\b", "cryptocurrency miner", 80),
    (r"\bhistory\s+-c\b|HISTFILE=/dev/null|unset\s+HISTFILE", "turns off or clears shell history", 50),
    (r"\b(rm|shred|truncate|srm)\b.*(\bwtmp\b|\bbtmp\b|\blastlog\b|auth\.log|_history\b|/var/log/journal)", "deletes sign-in logs or shell history", 60),
    (r"\bLD_PRELOAD=\S*/(tmp|dev/shm|var/tmp|home)/", "preloads a library from a writable folder", 80),
    (r"\bLD_PRELOAD=[\"']?/", "preloads a library into other programs", 40),
    (r"(>|\btee\b).*/etc/ld\.so\.preload", "forces a library into every program", 85),
    (r"\bchmod\s+(\S*u\+s|0?[4-7][0-7]{3})\b", "lets a program run as its owner (setuid)", 40),
    (r"\bsetenforce\s+0\b|\bufw\s+disable\b|\b(systemctl|service)\s.*\b(stop|disable|mask)\b.*\b(auditd|rsyslog|ufw|firewalld|clamav\S*|fail2ban|apparmor|falcon\S*)\b", "turns off a protection", 50),
    (r"\b(nohup|setsid)\b.*\s/(tmp|var/tmp|dev/shm)/", "keeps a program from a temporary folder running", 60),
    (r"\bssh\b.*\s-\w*R\s*\S*:\S+:\d+", "opens a tunnel back into this network", 40),
    (r"api\.telegram\.org/bot|discord(app)?\.com/api/webhooks", "sends data to a chat service", 40),
    (r"\bchattr\s+\+i\b", "makes a file undeletable", 30),
]
COMMAND_RULES = [(re.compile(rx, re.I), why, score) for rx, why, score in COMMAND_RULES]
# Programs that hand over a root shell, or any file, when sudo allows them.
SUDO_ESCAPES = {"sh", "bash", "dash", "zsh", "ksh", "fish", "su", "sudo", "env", "vi", "vim", "nano", "emacs", "ed", "less", "more",
                "man", "find", "awk", "gawk", "mawk", "sed", "perl", "ruby", "lua", "php", "node", "gdb", "tar", "zip", "rsync", "ssh",
                "scp", "ftp", "git", "make", "docker", "podman", "lxc", "nmap", "tcpdump", "socat", "nc", "ncat", "curl", "wget", "cp",
                "mv", "dd", "tee", "install", "chmod", "chown", "mount", "nsenter", "unshare", "chroot", "systemctl", "journalctl",
                "python", "crontab", "apt", "apt-get", "dpkg", "rpm", "dnf", "yum", "pacman", "pip", "pip3", "screen", "tmux", "strace", "xargs"}
OPENS_SCREEN = {"sh", "bash", "dash", "zsh", "ksh", "fish", "vi", "vim", "nano", "emacs", "ed", "less", "more", "man", "ftp", "gdb", "screen", "tmux",
                "python", "perl", "ruby", "lua", "php", "node", "journalctl"}
# None of these is ever installed setuid root.
NEVER_SETUID = SUDO_ESCAPES - {"su", "sudo", "mount", "crontab", "screen", "unshare", "docker", "ssh", "chroot"}
STRONG_CAPS = {0: "chown", 1: "dac_override", 2: "dac_read_search", 3: "fowner", 6: "setgid", 7: "setuid", 16: "sys_module", 17: "sys_rawio",
               19: "sys_ptrace", 21: "sys_admin", 31: "setfcap", 39: "bpf"}

# Scripts in these folders run by themselves: at start-up, sign-in, network changes, updates or sleep.
HOOK_FOLDERS = [
    "/etc/update-motd.d", "/etc/NetworkManager/dispatcher.d", "/etc/network/if-up.d", "/etc/network/if-pre-up.d", "/etc/network/if-down.d",
    "/etc/network/if-post-down.d", "/etc/dhcp/dhclient-enter-hooks.d", "/etc/dhcp/dhclient-exit-hooks.d", "/etc/ppp/ip-up.d",
    "/etc/initramfs-tools/hooks", "/etc/initramfs-tools/scripts", "/etc/kernel", "/etc/grub.d", "/etc/X11/Xsession.d", "/etc/X11/xinit/xinitrc.d",
    "/etc/gdm3", "/etc/bash_completion.d", "/etc/systemd/system-generators", "/run/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators", "/etc/systemd/user-generators", "/usr/local/lib/systemd/user-generators",
    "/etc/systemd/system-sleep", "/etc/systemd/system-shutdown", "/usr/lib/systemd/system-sleep", "/usr/lib/systemd/system-shutdown", "/etc/acpi"]
# Settings files that name a command to run: which files, and how the command is written there.
HOOK_LINES = [
    ("package manager", ["/etc/apt/apt.conf", "/etc/apt/apt.conf.d/*"], r"(?:Pre|Post)-(?:Invoke|Install-Pkgs)[\w:\-]*\s*(?:\{([^}]*)\}|\"([^\"]*)\")"),
    ("package manager", ["/etc/pacman.d/hooks/*.hook"], r"^\s*Exec\s*=\s*(.+)$"),
    ("D-Bus service", ["/usr/share/dbus-1/system-services/*.service", "/usr/local/share/dbus-1/system-services/*.service",
                       "/etc/dbus-1/system-services/*.service", "~/.local/share/dbus-1/services/*.service"], r"^\s*Exec\s*=\s*(.+)$"),
    ("kernel module rule", ["/etc/modprobe.d/*.conf", "/run/modprobe.d/*.conf", "/usr/lib/modprobe.d/*.conf"], r"^\s*(?:install|remove)\s+\S+\s+(.+)$"),
    ("log rotation", ["/etc/logrotate.d/*"], r"(?:post|pre|first|last)(?:rotate|action)\s*\n(.*?)\n\s*endscript"),
    ("sign-in environment", ["/etc/environment.d/*.conf", "~/.config/environment.d/*.conf", "/etc/security/pam_env.conf"], r"^\s*(LD_\w+.*)$"),
    ("SSH sign-in", ["/etc/ssh/sshrc", "~/.ssh/rc"], r"^\s*([^#\s].*)$"),
]

# MITRE ATT&CK technique for each kind of finding. Some findings name a closer one themselves.
ATTACK = {"Rootkit": "T1014", "Kernel": "T1547.006", "Service": "T1543.002", "Cron": "T1053.003", "Startup file": "T1546.004",
          "udev rule": "T1546.017", "Autostart": "T1037", "SSH key": "T1098.004", "SSH": "T1021.004", "Account": "T1078", "Hosts file": "T1562",
          "Shell history": "T1059.004", "Sign-in": "T1110", "Log": "T1070.002", "Package": "T1554", "Process": "T1059.004",
          "Remote access": "T1219", "Browser": "T1176", "Container": "T1610", "Web file": "T1505.003", "File": "", "THOR": ""}
# What to do about each kind of finding. Fixed text only: a copied command must never contain a name an attacker chose.
ADVICE = {
    "Rootkit": "Do not trust this system to check itself. Switch it off, start from a live USB and run this script with --disk.",
    "Process": "Note the program's path and connections before you stop it. Check the path under File and in the evidence folder.",
    "Package": "Reinstall the named package from your distribution, then run this check again. If it changes back, treat the PC as compromised.",
    "Account": "Remove accounts and rules you did not create. Change passwords from another device.",
    "SSH key": "Remove keys you do not recognise, and check when they were added in the Timeline.",
    "Service": "Look at the file the service starts. Disable it only after you have a copy.",
    "Cron": "Look at the file the job starts. Remove the line only after you have a copy.",
    "Browser": "Open the browser's extension page and remove what you did not install.",
    "Remote access": "If you did not install it, someone else may be able to use this PC. Disconnect it from the network first.",
    "File": "Look the SHA256 up on VirusTotal. A file nobody has seen is not proof either way.",
    "Sign-in": "Change the password from another device and switch SSH to keys only.",
}


class Skip(Exception):
    """Raised by a check that could not run."""


class NotNeeded(Skip):
    """Raised by a check that was not asked for or does not apply, so it leaves no gap."""


class TimeUp(Exception):
    """Raised inside a check that has used up its time."""


class State(object):
    def __init__(self):
        self.coverage, self.findings, self.reviewed, self.partial = [], [], [], []
        self.evidence = {}
        self.keep = {}            # extra evidence files: name -> bytes, written when the check ends
        self.events = []          # (time, what, detail) for the timeline
        self.candidates = {}      # path -> set of origins
        self.owned = None         # files that belong to a package
        self.checksums = {}       # path -> MD5 recorded by its package
        self.diverted = set()     # paths where dpkg-divert swapped the file
        self.mounts = []          # (folder, file system type)
        self.bpf_pids = set()     # processes that hold eBPF programs
        self.iocs = None
        self.vt_key = ""
        self.peek_seconds = 60.0  # how long scripts in temporary folders may be read
        self.not_peeked = 0
        self.ioc_lines_skipped = 0
        self.names = {}           # user ID -> user name
        self.now = time.time()    # for a mounted disk: when it was last in use
        self.host = socket.gethostname()
        self.run_dir = self.evidence_dir = None
        self.log_handle = None
        self.root_fd = self.finders = None
        self.windows = None       # windows-disk.py, when the disk holds Windows
        self.conda = {}
        self.stopped = 0
        self.abort = False
        self.baseline_note = "The baseline comparison did not run."


S = State()
ARGS = argparse.Namespace(disk=None, recent_days=14)


# ---------------------------------------------------------------- helpers
def log(message, level="INFO"):
    line = "[%s] [%s] %s" % (time.strftime("%H:%M:%S"), level, message)
    line = "".join(c if c.isprintable() else "?" for c in line)
    color = {"ERROR": "31", "WARN": "33", "OK": "32"}.get(level, "36")
    print("\r\033[K\033[%sm%s\033[0m" % (color, line) if sys.stdout.isatty() else line, flush=True)
    if S.log_handle:
        S.log_handle.write(line + "\n")
        S.log_handle.flush()


def progress(message):
    """Shows on a terminal what a long step is doing right now. The next message or log line takes its place."""
    if sys.stdout.isatty():
        line = "".join(c if " " <= c <= "~" else "?" for c in message)
        print("\r\033[K" + line[:shutil.get_terminal_size().columns - 1], end="", flush=True)


def text(raw):
    return raw.decode("utf-8", "backslashreplace")


def opener(path, flags):
    """Leave access times alone, because they are evidence, and never wait on a pipe."""
    flags |= os.O_NONBLOCK
    try:
        return os.open(path, flags | getattr(os, "O_NOATIME", 0))
    except PermissionError:  # Only the owner and root may ask for that.
        return os.open(path, flags)


def read_bytes(path, limit=8 << 20):
    # Small blocks: the kernel refuses one huge read on some /proc files.
    blocks, size = [], 0
    with open(path, "rb", buffering=0, opener=opener) as f:
        while size < limit:
            block = f.read(min(65536, limit - size))
            if not block:
                break
            blocks.append(block)
            size += len(block)
    return b"".join(blocks)


ODD_BREAKS = re.compile("[\x0b\x0c\x1c-\x1e\x85\u2028\u2029]|\r(?!\n)")


def plain(raw):
    """Text the way a shell reads it. It ignores zero bytes, and to Python more characters end a line than to a shell."""
    return ODD_BREAKS.sub(" ", text(raw).replace("\0", ""))


def read(path, limit=8 << 20):
    return plain(read_bytes(path, limit))


def content(path, limit=8 << 20):
    """The same, or nothing and a note. One file that cannot be read must not stop a whole check."""
    try:
        return read(path, limit)
    except OSError as e:
        partial("%s: %s" % (path, e.strerror))
        return ""


def part(value, kind):
    """A piece of a settings file, or an empty one. Any program can write there, so any piece can be of another type."""
    return value if isinstance(value, kind) else kind()


def write_file(path, data):
    """Write next to the target, then rename, so a planted link is never followed."""
    temp = path + ".new"
    if os.path.lexists(temp):
        os.unlink(temp)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8", "backslashreplace"))
    os.replace(temp, path)


def save_json(path, data):
    write_file(path, json.dumps(data, indent=1, default=lambda o: sorted(o) if isinstance(o, set) else str(o)))


def when(moment):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(moment))
    except (OverflowError, ValueError, OSError):  # A damaged file can hold any number.
        return "?"


def run(cmd, timeout=120, ok=(0,)):
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if ok is not None and p.returncode not in ok:
        raise RuntimeError("%s: exit %d %s" % (cmd[0], p.returncode, text(p.stderr).strip()[:200]))
    return text(p.stdout)


def parallel(func, jobs):
    """Run func on every job in threads. When the check runs out of time, drop the jobs still waiting."""
    stop = []

    def guarded(job):
        return None if stop else func(job)
    with ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as pool:
        try:
            return list(pool.map(guarded, jobs))
        except BaseException:
            stop.append(True)
            raise


def severity(score):
    return "High" if score >= 80 else "Medium" if score >= 50 else "Low"


def redact(value):
    """Hide passwords and keys in anything shown in the report."""
    if len(value) > 4000:
        value = value[:4000] + " [cut]"
    value = re.sub(r"\beyJ[\w\-]+\.[\w\-]+\.[\w\-]*", "[hidden]", value)
    value = re.sub(r"(?i)\b(bearer|basic)\s+[\w.+/=\-]{8,}", r"\1 [hidden]", value)
    value = re.sub(r"(?i)(?<![\w\-])((?!NOPASSWD|PASSWD:)[\w\-]*(?:api_?key|token|secret|passw(?:or)?d|pwd)[\w\-]*[\"']?\s*[=:]\s*)"
                   r"(\"[^\"]*\"|'[^']*'|[^\s&;|]+)", r"\1[hidden]", value)
    value = re.sub(r"(?i)(--?(?:password|passwd|token|secret|api-?key)\s+)(\"[^\"]*\"|'[^']*'|\S+)", r"\1[hidden]", value)
    value = re.sub(r"(\bsshpass\s+-p\s*|\bmysql\w*\b.{0,200}?\s-p|\bcurl\b.{0,200}?\s(?:-u|--user)\s+[^\s:]+:|\s-U\s*[^\s%]+%|\s/p:|\bapi\.telegram\.org/bot"
                   r"|/api/webhooks/\d+/)[^\s/]+", r"\1[hidden]", value)
    if S.windows:
        value = S.windows.hide_windows_secrets(value)
    value = re.sub(r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_\w{30,}|github_pat_\w{30,}|xox[abprs]-[\w\-]{10,}|glpat-[\w\-]{20,}|sk-[\w\-]{20,})", "[hidden]", value)
    return re.sub(r"(://[^/\s:@]+:)[^@\s/]+@", r"\1[hidden]@", value)


# ---------------------------------------------------------------- the system being checked
@contextlib.contextmanager
def on_disk():
    """With --disk, make the mounted disk the root folder, so its paths and links resolve inside it.

    Nothing on the disk may run. Python would load modules from there, so that is switched off meanwhile."""
    if not ARGS.disk or S.finders is not None:
        yield
        return
    S.finders, sys.meta_path[:] = sys.meta_path[:], []
    try:
        os.chroot(ARGS.disk)
        os.chdir("/")
        yield
    finally:
        os.fchdir(S.root_fd)
        os.chroot(".")
        sys.meta_path[:], S.finders = S.finders, None


Account = collections.namedtuple("Account", "pw_name pw_passwd pw_uid pw_gid pw_gecos pw_dir pw_shell")


def accounts():
    """Every account. For a mounted disk this reads its file, because the system call would answer for this PC."""
    if not ARGS.disk:
        return pwd.getpwall()
    rows = [l.split(":") for l in read("/etc/passwd").splitlines()]
    return [Account(f[0], f[1], int(f[2]), int(f[3]), f[4], f[5], f[6]) for f in rows if len(f) == 7 and f[2].isdecimal() and f[3].isdecimal()]


def group(name):
    """(group ID, members) or None."""
    if not ARGS.disk:
        try:
            g = grp.getgrnam(name)
        except KeyError:
            return None
        return g.gr_gid, g.gr_mem
    for line in content("/etc/group").splitlines():
        f = line.split(":")
        if f[0] == name and len(f) > 3 and f[2].isdecimal():
            return int(f[2]), [m for m in f[3].split(",") if m]
    return None


def homes(everyone=False):
    """(user, uid, home) for root and every person, or for service accounts too."""
    seen = set()
    for p in accounts():
        if (everyone or p.pw_uid == 0 or p.pw_uid >= 1000) and os.path.isdir(p.pw_dir) and p.pw_dir not in ("/", "/nonexistent"):
            if p.pw_dir not in seen:
                seen.add(p.pw_dir)
                yield p.pw_name, p.pw_uid, p.pw_dir


def user_name(uid):
    if uid not in S.names:
        try:
            S.names[uid] = pwd.getpwuid(uid).pw_name if not ARGS.disk else next(p.pw_name for p in accounts() if p.pw_uid == uid)
        except (KeyError, StopIteration, OSError):
            S.names[uid] = str(uid)
    return S.names[uid]


def expand(patterns):
    """Files that match any of the patterns. A leading ~ stands for every home folder."""
    for pattern in patterns:
        starts = [glob.escape(h) + pattern[1:] for _, _, h in homes()] if pattern.startswith("~") else [pattern]
        for start in starts:
            for path in sorted(glob.glob(start)):
                if os.path.isfile(path):
                    yield path


def listed(pattern, folder=""):
    """Files that match, in a folder if one is given. Also those that start with a dot, because not every program skips them."""
    path, name = os.path.split(pattern)
    return sorted(glob.glob(glob.escape(folder) + pattern) + glob.glob(glob.escape(folder) + path.rstrip("/") + "/." + name))


def mount_path(raw):
    """/proc/self/mounts writes a space as \\040. Everything else is plain UTF-8."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def get_mounts():
    """(folder, file system type) for the system being checked."""
    out = []
    for line in text(read_bytes("/proc/self/mounts")).split("\n")[:-1]:
        f = line.split(" ")  # Other kinds of blanks can be part of a name.
        path = mount_path(f[1])
        if ARGS.disk:
            if path != ARGS.disk and not path.startswith(ARGS.disk.rstrip("/") + "/"):
                continue
            path = "/" + os.path.relpath(path, ARGS.disk) if path != ARGS.disk else "/"
        out.append((path, f[2]))
    return out


# ---------------------------------------------------------------- findings
def finding(score, category, title, target, reason, attack="", **extra):
    S.findings.append(dict({"severity": severity(score), "score": score, "category": category, "title": title[:300], "target": redact(target),
                            "reason": redact(reason), "attack": attack or ATTACK.get(category, "")}, **extra))


def partial(message):
    S.partial.append(message)


def event(moment, what, detail):
    """Remember something for the timeline."""
    S.events.append((moment, what, redact(detail[:500])))


def file_event(path, what):
    """Add a file's last change to the timeline. Unlike the modified time, a program cannot set this one."""
    try:
        event(os.stat(path).st_ctime, what, path)
    except OSError:
        pass


def candidate(path, origin):
    if path and path.startswith("/") and not in_appimage(path):
        S.candidates.setdefault(os.path.realpath(path), set()).add(origin)


def in_appimage(path):
    """AppImage programs run from a temporary mount. The mount type proves it is one, the folder name alone does not."""
    if not path.startswith("/tmp/.mount_"):
        return False
    top = "/".join(path.split("/")[:3])
    return any(folder == top and kind.startswith("fuse") for folder, kind in S.mounts)


def pieces(value, size=4000, overlap=400, most=200):
    """Split long text into overlapping pieces, so that one crafted line cannot stall the rules."""
    if len(value) <= size:
        return [value]
    starts = range(0, len(value), size - overlap)
    return [value[i:i + size] for i in starts[:most]] + ([value[-size:]] if len(starts) > most else [])


# To a shell, cu''rl, c\\url and cu$@rl are all curl.
DROPPED = re.compile(r"\\(?=[\w./\-])|[\"']|\$[@*](?=\w)|\$\{[@*]\}|\$\(\)|``")
BROKEN_WORD = re.compile(r"\w(\\|[\"']{1,2}|\$[@*]|\$\{[@*]\}|\$\(\)|``)\w")


def command_hits(command):
    """{reason: (points, text to show)}. The rules look at a command as it is written, the way the shell reads it, and at what its Base64 says."""
    texts, hits = [command], {}
    for raw in re.findall(r"[A-Za-z0-9+/]{40,}", command[:100000])[:20]:
        try:
            decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        except ValueError:
            continue
        if re.match(r"[^\x00-\x08\x0e-\x1f]+$", decoded):
            texts.append(decoded)
    for body in texts:
        for reading in collections.OrderedDict.fromkeys((body, DROPPED.sub("", body))):
            for piece in pieces(reading):
                for rx, why, score in COMMAND_RULES:
                    m = rx.search(piece) if score > hits.get(why, (0,))[0] else None
                    if not m:
                        continue
                    shown = piece[max(0, m.start() - 200):m.start() + 1200]  # The part that matters, not the padding in front of it.
                    shown = "%s ... decoded: %s" % (command[:300], shown) if body is not command else command if len(command) <= 1500 else "... " + shown + " ..."
                    hits[why] = score, shown
                    if reading != body and BROKEN_WORD.search(body):
                        hits["breaks up its words, so that a search does not find them"] = 60, shown
    return hits


def command_flags(command):
    return [(why, score) for why, (score, _) in command_hits(command).items()]


def check_command(command, category, name, extra=0, attack=""):
    hits = command_hits(command)
    if hits:
        score, shown = max(hits.values(), key=lambda h: (" ... decoded: " in h[1], h[0]))
        score = min(100, max(s for s, _ in hits.values()) + 10 * (len(hits) - 1) + extra)
        finding(score, category, "Suspicious command: %s" % name, shown, "; ".join(sorted(hits)), attack)
    return bool(hits)


def check_lines(body, category, path, extra=20):
    """Check each line of a script or settings file, comments aside."""
    for line in re.sub(r"\\\n", " ", body).splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            check_command(line, category, path, extra)


def command_paths(command):
    """Absolute paths named in a command line, plus a bare first word found on PATH."""
    command = command[:20000]
    out = re.findall(r"(?<![\w.:/=\-])(/[^\s\"';|&<>()$`*,]+)", command)
    first = re.match(r"\s*[-@+!:|]*([\w.\-]+)(\s|$)", command)
    if first:
        found = shutil.which(first.group(1))
        if found:
            out.append(found)
    return [p for p in out if os.path.isfile(p)]


def ring_bell(signum, frame):
    raise TimeUp()


def check(name, func, minutes=5, scope="files"):
    """Run one check and record how it went. One that hangs is stopped, so it cannot hold up the rest.

    scope: "live" needs the running system, "files" looks at its files (or those on the mounted disk),
    "results" only works with what other checks collected."""
    log(name + " ...")
    S.partial, S.keep = [], {}
    start = time.time()
    items, detail, status, gap = [], "", "OK", True
    try:
        if S.abort:
            raise Skip("the run was stopped with Ctrl-C")
        if scope == "live" and ARGS.disk:
            raise NotNeeded("needs the running system")
        signal.setitimer(signal.ITIMER_REAL, (minutes or 0) * 60)
        with on_disk() if scope == "files" else contextlib.suppress(TimeoutError):
            for item in func() or ():
                items.append(item)
    except Skip as e:
        status, detail, gap = "SKIPPED", str(e), not isinstance(e, NotNeeded)
    except TimeUp:
        partial("stopped after %g minutes" % minutes)
    except KeyboardInterrupt:
        partial("stopped with Ctrl-C")
        S.abort = time.time() - S.stopped < 3
        S.stopped = time.time()
        log("stopped this check. Press Ctrl-C twice to stop the whole run and write the report", "WARN")
    except Exception as e:  # A broken check must be reported, not end the run.
        items, status, detail = [], "FAILED", "%s: %s" % (type(e).__name__, e)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if status == "OK" and S.partial:
        status, detail = "PARTIAL", "; ".join(S.partial[:3])
        if len(S.partial) > 3:
            detail += "; and %d more" % (len(S.partial) - 3)
    S.evidence[name] = items
    if status in ("OK", "PARTIAL"):
        save_json(os.path.join(S.evidence_dir, re.sub(r"\W+", "-", name.lower()) + ".json"), items)
    for file_name, data in S.keep.items():
        write_file(os.path.join(S.evidence_dir, file_name), data)
    S.coverage.append({"check": name, "status": status, "items": len(items), "seconds": round(time.time() - start, 1),
                       "detail": detail, "gap": gap and status != "OK"})
    log("%s: %s (%d items)%s" % (name, status, len(items), " - " + detail if detail else ""),
        {"OK": "OK", "FAILED": "ERROR"}.get(status, "WARN" if gap else "INFO"))


def status_of(name):
    return next((c["status"] for c in S.coverage if c["check"] == name), "MISSING")


# ---------------------------------------------------------------- live state
def injected_code(pid):
    """Files a process runs code from that lie in memory or in a temporary folder."""
    out = set()
    for line in text(read_bytes("/proc/%d/maps" % pid, 32 << 20)).split("\n"):
        f = line.split(None, 5)
        if len(f) < 6 or "x" not in f[1] or not f[5].startswith(("/memfd:",) + TEMP_DIRS):
            continue
        # Graphics drivers and just-in-time compilers do this all the time.
        if not re.match(r"/(memfd:|tmp/)/?(\.gl\w+|doublemapper|libffi|\S*jit)", f[5], re.I) and not in_appimage(f[5]):
            out.add(f[5])
    return out


def get_processes():
    own_ns = os.readlink("/proc/self/ns/mnt")
    boot = float(re.search(r"^btime (\d+)", read("/proc/stat"), re.M).group(1))
    tick = os.sysconf("SC_CLK_TCK")
    denied = 0
    for pid in sorted(int(d) for d in os.listdir("/proc") if d.isdigit()):
        base = "/proc/%d/" % pid
        try:
            status = dict(l.split(":\t", 1) for l in read(base + "status").splitlines() if ":\t" in l)
            fields = read(base + "stat").rsplit(")", 1)[1].split()
            cmd = text(read_bytes(base + "cmdline")).replace("\0", " ").strip()
        except (OSError, IndexError):
            continue  # It exited while we were looking.
        ppid, uid = int(status["PPid"]), int(status["Uid"].split()[0])
        exe, same_ns, net, env, stdio = "", True, "", [], {}
        try:
            exe = os.readlink(base + "exe")
            same_ns = os.readlink(base + "ns/mnt") == own_ns
            net = os.readlink(base + "ns/net")
            env = text(read_bytes(base + "environ")).split("\0")
        except PermissionError:
            denied += 1
        except OSError:
            pass  # Kernel threads have no program file.
        preload = next((e for e in env if e.startswith(("LD_PRELOAD=", "LD_AUDIT="))), "")
        name = status.get("Name", "")
        kernel = not exe and (pid == 2 or ppid == 2)
        label = "%s (PID %d)" % (name, pid)
        started = boot + float(fields[19]) / tick
        program = os.path.basename(exe.replace(" (deleted)", ""))
        if exe.startswith("/memfd:"):
            # Containers do this too, but malware can pick the same name.
            container = re.match(r"/memfd:(runc|crun)", exe)
            finding(40 if container else 85, "Process", "Program runs from memory only: " + label, cmd or exe,
                    "No file on disk, a known way to avoid scanners" + (". Normal while a container starts" if container else ""), "T1620")
        elif exe.endswith(" (deleted)"):
            old = exe[:-10]
            if old.startswith(TEMP_DIRS):
                finding(85, "Process", "Running program was deleted: " + label, old, "It ran from a temporary folder and then removed its file", "T1070.004")
            elif same_ns and not old.startswith(SYSTEM_DIRS + ("/opt/", "/snap/")) and not os.path.exists(old):
                finding(45, "Process", "Running program was deleted: " + label, old, "Its file is gone. Updates can also cause this", "T1070.004")
        elif exe and same_ns:
            candidate(exe, "running")
        if exe and (re.match(r"\[[^\]]+\](\s|$)", cmd) or KERNEL_NAMES.match(name)):
            finding(90, "Process", "Pretends to be a kernel thread: " + label, exe, "It uses the name of a kernel thread, but it is a normal program", "T1036.004")
        elif name in SYSTEM_NAMES and exe and same_ns and exe != "/init" and not exe.startswith(SYSTEM_DIRS + ("/opt/", "/snap/", "/nix/", "/memfd:")):
            finding(80, "Process", "Uses the name of a system program: " + label, exe, "The real one lives in a system folder", "T1036.005")
        if preload and re.search(r"[=:](/tmp|/var/tmp|/dev/shm|/home)/", preload):
            finding(70, "Process", "Library injected into " + label, preload, "Loaded from a writable folder", "T1574.006")
        tracer = int(status.get("TracerPid", "0").strip() or 0)
        if tracer and name in PASSWORD_PROGRAMS:
            finding(80, "Process", "Program that handles passwords is being watched: " + label, "by PID %d" % tracer,
                    "Debuggers can read passwords out of it. Confirm you started one", "T1056")
        if exe and not kernel and pid != os.getpid():
            try:
                code = injected_code(pid) - {exe}
            except OSError:
                code = set()
            for path in sorted(code):
                if same_ns and not path.endswith(" (deleted)"):
                    candidate(path, "loaded")
            if code:
                java = program == "java" or os.path.exists(os.path.dirname(exe) + "/java")
                finding(30 if java else 55, "Process", "Runs code from a temporary place: " + label, "; ".join(sorted(code)[:5]),
                        "Java and packed Python programs do this. Otherwise it can be injected code", "T1055")
        if not kernel:
            check_command(cmd, "Process", label)
        if REMOTE_TOOLS.match(program) or REMOTE_TOOLS.match(name):
            finding(50, "Remote access", "Remote access or tunnel program is running: " + label, exe or cmd, "Confirm you installed it")
        if SHELLS.match(program):
            for number in "01":
                try:
                    stdio[number] = os.readlink(base + "fd/" + number)
                except OSError:
                    pass
            if same_ns:
                for p in command_paths(cmd):
                    candidate(p, "running")
            if re.search(r"^\S*sh\s(.*\s)?-\w*i\b", cmd) and not re.search(r"\s-\w*c\b", cmd) and stdio.get("0", "").startswith("pipe:"):
                finding(60, "Process", "Interactive shell without a terminal: " + label, cmd, "Its input comes from another program. Remote shells work this way")
        yield {"pid": pid, "ppid": ppid, "name": name, "user": user_name(uid), "exe": exe, "command": cmd, "container": not same_ns,
               "net": net, "preload": preload, "tracer": tracer, "stdio": stdio, "started": when(started), "epoch": started}
    if denied:
        partial("%d processes not fully readable%s" % (denied, "" if os.geteuid() == 0 else " without root"))


def get_hidden_processes():
    """Ask for every process ID directly. A rootkit that filters the /proc
    listing often forgets to filter direct access."""
    limit = min(int(read("/proc/sys/kernel/pid_max")), 4194304)
    start, suspects = time.time(), []
    before = set(os.listdir("/proc"))
    for pid in range(1, limit):
        if pid % 4096 == 0 and time.time() - start > ARGS.pid_seconds:
            partial("checked process IDs up to %d of %d" % (pid, limit))
            break
        if str(pid) in before:
            continue
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            pass
        suspects.append(pid)
    for pid in suspects:
        try:
            info = read("/proc/%d/status" % pid)
            if int(re.search(r"^Tgid:\s*(\d+)", info, re.M).group(1)) != pid:
                continue  # A thread. These are never listed.
            name = re.search(r"^Name:\s*(.*)", info, re.M).group(1)
        except FileNotFoundError:
            try:
                os.kill(pid, 0)  # Still alive but has no /proc entry?
            except OSError:
                continue
            if os.path.exists("/proc/%d" % pid):
                continue
            name = "no /proc entry"
        except (OSError, AttributeError):
            continue
        if str(pid) not in os.listdir("/proc"):
            finding(95, "Rootkit", "Hidden process: PID %d" % pid, name, "It exists but is missing from the process list")
            yield {"pid": pid, "name": name}


def decode_address(raw):
    host, port = raw.split(":")
    data = bytes.fromhex(host)
    data = b"".join(struct.pack("=I", int.from_bytes(data[i:i + 4], "big")) for i in range(0, len(data), 4))
    address = socket.inet_ntop(socket.AF_INET if len(data) == 4 else socket.AF_INET6, data)
    return address.replace("::ffff:", "", 1) if "." in address else address, int(port, 16)


def is_local(address):
    return bool(re.match(r"(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0$|::1?$|fe80|f[cd])", address))


def get_network():
    procs = {p["pid"]: p for p in S.evidence.get("Processes", [])}
    inodes = {}
    for fd in glob.iglob("/proc/[0-9]*/fd/*"):
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.setdefault(target[8:-1], int(fd.split("/")[2]))
        elif target.startswith("anon_inode:bpf"):
            S.bpf_pids.add(int(fd.split("/")[2]))
    # Each container has its own network. One of its processes gives access to it.
    own = os.readlink("/proc/self/ns/net")
    spaces = {own: "/proc/self/net/"}
    for p in procs.values():
        if p["net"]:
            spaces.setdefault(p["net"], "/proc/%d/net/" % p["pid"])
    unknown, sockets = 0, {}
    for space, folder in spaces.items():
        for kind in ("tcp", "tcp6", "udp", "udp6"):
            try:
                lines = read(folder + kind, 64 << 20).splitlines()[1:]
            except OSError:
                continue  # No IPv6, or the container just ended.
            for line in lines:
                f = line.split()
                (lhost, lport), (rhost, rport) = decode_address(f[1]), decode_address(f[2])
                state = {"01": "established", "0A": "listen"}.get(f[3], "other")
                if kind.startswith("udp"):
                    state = "listen" if rport == 0 else "established"
                p = procs.get(inodes.get(f[9]), {})
                if state == "listen" and not p and space == own:
                    unknown += 1
                if p.get("exe") and not p["container"]:
                    if state == "established" and not is_local(rhost):
                        candidate(p["exe"].replace(" (deleted)", ""), "network")
                    if state == "listen" and not re.match(r"127\.|::1$", lhost):
                        candidate(p["exe"].replace(" (deleted)", ""), "listening")
                row = {"protocol": kind[:3], "local": lhost, "local_port": lport, "remote": rhost, "remote_port": rport, "state": state,
                       "pid": p.get("pid"), "process": p.get("name", ""), "exe": p.get("exe", ""), "container": space != own}
                if state == "established":
                    sockets["socket:[%s]" % f[9]] = row
                yield row
    for p in procs.values():
        # A shell that reads from and writes to a network connection is what a remote shell looks like.
        row = sockets.get(p["stdio"].get("0"))
        if row and p["stdio"].get("1") in sockets:
            away = not is_local(row["remote"])
            finding(95 if away else 75, "Process", "Shell connected to the network: %s (PID %d)" % (p["name"], p["pid"]),
                    "%s:%d | %s" % (row["remote"], row["remote_port"], p["command"]), "Its input and output go straight to another computer"
                    if away else "Its input and output are a connection on this network")
    if unknown and os.geteuid() != 0:
        partial("%d listening ports have no known program without root" % unknown)
    for item in get_sniffers(procs, inodes):
        yield item


def get_sniffers(procs, inodes):
    """Programs that see all traffic. Backdoors such as BPFDoor wait for a secret packet this way, with no open port."""
    try:
        lines = read("/proc/self/net/packet").splitlines()[1:]
    except OSError:
        lines = []
    seen = set()
    for line in lines:
        p = procs.get(inodes.get(line.split()[-1]))
        if not p or p["pid"] in seen:
            continue
        seen.add(p["pid"])
        if p["exe"] and not p["container"]:
            candidate(p["exe"].replace(" (deleted)", ""), "sniffer")
        if p["name"] not in SNIFFERS:
            finding(55, "Process", "Reads raw network traffic: %s (PID %d)" % (p["name"], p["pid"]), p["exe"] or p["command"],
                    "Confirm it is a network tool you started. Some backdoors listen this way, without an open port", "T1205.002")
        yield {"protocol": "raw", "local": "", "local_port": 0, "remote": "", "remote_port": 0, "state": "raw traffic", "pid": p["pid"],
               "process": p["name"], "exe": p["exe"], "container": p["container"]}
    for path in glob.glob("/sys/class/net/*/flags"):
        card = path.split("/")[4]
        try:
            if int(read(path), 16) & 0x100 and not os.path.exists("/sys/class/net/%s/brport" % card):
                finding(40, "Process", "Network card records all traffic: " + card, "promiscuous mode", "Normal with Wireshark or virtual machines", "T1040")
        except (OSError, ValueError):
            pass


def get_system():
    release = {}
    for line in content("/etc/os-release").splitlines() if os.path.exists("/etc/os-release") else ():
        if "=" in line:
            k, v = line.split("=", 1)
            release[k] = v.strip("\"'")
    preload = "/etc/ld.so.preload"
    libraries = content(preload).strip() if os.path.exists(preload) else ""
    if libraries:
        for path in libraries.split():
            candidate(path, "startup")
        finding(90, "Rootkit", "A library is forced into every program", libraries[:500],
                "Set in /etc/ld.so.preload, which is almost never used by normal software", "T1574.006")
    row = {"computer": S.host, "os": release.get("PRETTY_NAME", "?"), "root": os.geteuid() == 0}
    if ARGS.disk:
        row.update(kernel="(mounted disk)", secure_boot="unknown", last_used=when(S.now))
    else:
        secure = "unknown"
        for var in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
            secure = "on" if read_bytes(var)[-1:] == b"\1" else "off"
        boot = time.time() - float(read("/proc/uptime").split()[0])
        event(boot, "PC started", "")
        options = read("/proc/cmdline").strip()
        for first in re.findall(r"\b(?:rd)?init=(\S+)", options):
            if not re.match(r"(/usr)?/(s?bin/(init|systemd)|lib/systemd/systemd|init)$", first):
                candidate(first, "startup")
                finding(60, "Kernel", "An unusual program is started first", options, "Set with init= in the boot menu. Confirm you did this", "T1542")
        row["kernel_options"] = options
        row.update(kernel=os.uname().release, secure_boot=secure, boot_time=when(boot), taint=read("/proc/sys/kernel/tainted").strip())
    yield row


def get_kernel_modules():
    if not os.path.exists("/proc/modules"):
        raise NotNeeded("this kernel does not support loadable modules")
    listed = {}
    for line in read("/proc/modules").splitlines():
        flags = re.search(r"\(([A-Z]+)\)", line)
        listed[line.split()[0]] = flags.group(1) if flags else ""
    for name in os.listdir("/sys/module"):
        if os.path.exists("/sys/module/%s/initstate" % name) and name not in listed:
            if name not in read("/proc/modules"):  # It may have loaded just now.
                finding(95, "Rootkit", "Hidden kernel module: " + name, "/sys/module/" + name, "Loaded, but missing from /proc/modules")
    for name, flags in sorted(listed.items()):
        if "E" in flags or "F" in flags:
            finding(40, "Kernel", "Unsigned kernel module: " + name, name,
                    "Normal for NVIDIA, VirtualBox and other DKMS drivers. Confirm you installed it")
        yield {"name": name, "flags": flags}
    # The kernel remembers that an outside module was loaded, even after a rootkit has hidden it.
    taint = int(read("/proc/sys/kernel/tainted"))
    if taint & (1 << 12 | 1 << 13) and not any(re.search("[OE]", f) for f in listed.values()):
        names = {m.group(1) for m in re.finditer(r"\b([\w\-]+): (?:loading out-of-tree module|module verification failed)", kernel_log())}
        finding(60, "Rootkit", "A module from outside the kernel was loaded and is no longer listed", ", ".join(sorted(names - set(listed))) or "name unknown",
                "Either it was unloaded since the PC started, or it hides itself")


def kernel_log():
    """The kernel's own messages since the PC started, as far back as it still has them."""
    lines = []
    try:
        fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        while len(lines) < 100000:
            try:
                lines.append(text(os.read(fd, 8192)).split(";", 1)[-1].split("\n")[0])
            except BrokenPipeError:
                continue  # Older messages were overwritten while we were reading.
            except OSError:
                break
    finally:
        os.close(fd)
    return "\n".join(lines)


# ---------------------------------------------------------------- rootkit cross-checks
def system_call(number, *values):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(number), *values)
    if result < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return result


def call_number(name):
    """System call numbers differ by processor."""
    table = {"getdents64": {"x86_64": 217, "aarch64": 61, "riscv64": 61, "ppc64le": 202, "s390x": 220},
             "bpf": {"x86_64": 321, "aarch64": 280, "riscv64": 280, "ppc64le": 361, "s390x": 351}}[name]
    return table.get(os.uname().machine) if struct.calcsize("P") == 8 and ctypes else None


def raw_names(folder):
    """List a folder by asking the kernel directly, past any library that filters the answer."""
    names, buf = set(), ctypes.create_string_buffer(1 << 16)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        while True:
            size = system_call(call_number("getdents64"), ctypes.c_int(fd), buf, ctypes.c_uint(len(buf)))
            if size == 0:
                return names - {".", ".."}
            at = 0
            while at < size:
                names.add(os.fsdecode(ctypes.string_at(ctypes.addressof(buf) + at + 19)))
                at += struct.unpack_from("=H", buf, at + 16)[0]
    finally:
        os.close(fd)


def hidden_names(folder):
    """Names the kernel reports but a normal program does not see. Asked twice, because files come and go."""
    first = raw_names(folder) - set(os.listdir(folder))
    return first and first & (raw_names(folder) - set(os.listdir(folder)))


def kernel_sockets():
    """TCP sockets over netlink, which does not use the files in /proc: {(state, local port, remote port)}."""
    found = set()
    for family in (socket.AF_INET, socket.AF_INET6):
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 4) as s:  # 4: socket diagnostics
            s.settimeout(5)
            s.send(struct.pack("=IHHII", 72, 20, 0x301, 1, 0) + struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 0xFFFFFFFF) + b"\0" * 48)
            done = False
            while not done:
                data = s.recv(1 << 18)
                while len(data) >= 16:
                    size, kind = struct.unpack_from("=IH", data)
                    if kind in (2, 3) or size < 16:  # an error, or the end of the list
                        done = True
                        break
                    found.add((data[17],) + struct.unpack_from("!HH", data, 20))
                    data = data[(size + 3) & ~3:]
    return {row for row in found if row[0] in (1, 10)}  # established and listening


def listed_sockets():
    found = set()
    for kind in ("tcp", "tcp6"):
        if os.path.exists("/proc/self/net/" + kind):
            for line in read("/proc/self/net/" + kind, 64 << 20).splitlines()[1:]:
                f = line.split()
                found.add((int(f[3], 16), int(f[1].split(":")[1], 16), int(f[2].split(":")[1], 16)))
    return found


def loaded_bpf():
    """(name, kind, user ID) of the eBPF programs in the kernel that can change what programs see."""
    kinds = {2: "kprobe", 5: "tracepoint", 7: "perf event", 17: "raw tracepoint", 24: "raw tracepoint", 26: "tracing", 29: "security hook", 6: "network card",
             3: "traffic", 4: "traffic"}
    number, current = call_number("bpf"), 0
    while True:
        attr = ctypes.create_string_buffer(struct.pack("=I", current), 128)
        try:
            system_call(number, ctypes.c_int(11), attr, ctypes.c_uint(128))  # 11: next program ID
        except FileNotFoundError:
            return
        current = struct.unpack_from("=I", attr, 4)[0]
        try:
            fd = system_call(number, ctypes.c_int(13), ctypes.create_string_buffer(struct.pack("=I", current), 128), ctypes.c_uint(128))
        except FileNotFoundError:
            continue  # It was removed just now.
        try:
            info = ctypes.create_string_buffer(256)
            system_call(number, ctypes.c_int(15), ctypes.create_string_buffer(struct.pack("=IIQ", fd, 256, ctypes.addressof(info)), 128), ctypes.c_uint(128))
        finally:
            os.close(fd)
        kind = struct.unpack_from("=I", info, 0)[0]
        if kind in kinds:
            yield text(info.raw[64:80].split(b"\0")[0]), kinds[kind], struct.unpack_from("=I", info, 48)[0]


def get_cross_checks():
    """Ask the same question in two ways. A rootkit has to lie the same way both times."""
    folders = ["/", "/etc", "/etc/cron.d", "/etc/systemd/system", "/usr/lib/systemd/system", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/bin",
               "/tmp", "/var/tmp", "/dev/shm", "/dev", "/proc", "/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib/security"] + [h for _, _, h in homes()]
    if call_number("getdents64"):
        for folder in sorted({os.path.realpath(f) for f in folders if os.path.isdir(f)}):
            try:
                names = hidden_names(folder)
            except OSError as e:
                partial("%s: %s" % (folder, e.strerror))
                continue
            if names:
                finding(95, "Rootkit", "Files hidden from normal programs in " + folder, ", ".join(sorted(names)[:20]),
                        "The kernel lists them, but the system library leaves them out", "T1564.001")
            yield {"test": "folder listing", "what": folder, "result": sorted(names)}
    else:
        partial("folder listings not compared on this processor")

    # Libraries this script itself was given. A preloaded rootkit is in here too.
    prefix = os.path.realpath(sys.base_prefix)
    own_code = {l.split(None, 5)[5] for l in read("/proc/self/maps").splitlines() if "/" in l and "x" in l.split()[1]}
    for path in sorted(own_code):
        yield {"test": "library in this script", "what": path, "result": ""}
        if path.startswith(prefix + "/") and prefix != "/usr":
            continue
        S.candidates.setdefault(os.path.realpath(path.replace(" (deleted)", "")), set()).add("in this script")

    # Asking over netlink can load a kernel module, so only do it where that has already happened.
    can_ask = os.path.exists("/sys/module/tcp_diag")
    if not can_ask:
        try:
            can_ask = "/tcp_diag.ko" in read("/lib/modules/%s/modules.builtin" % os.uname().release)
        except OSError:
            pass
    if can_ask:
        hidden = kernel_sockets() - listed_sockets()
        if hidden:
            time.sleep(0.5)
            hidden &= kernel_sockets() - listed_sockets()
        for state, local, remote in sorted(hidden):
            finding(90, "Rootkit", "Hidden network connection", "local port %d%s" % (local, ", remote port %d" % remote if remote else ", listening"),
                    "The kernel reports it over netlink, but it is missing from /proc/net")
        yield {"test": "network connections", "what": "netlink", "result": sorted(hidden)}
    else:
        yield {"test": "network connections", "what": "netlink", "result": "not compared, because that would load a kernel module"}

    # Programs the kernel starts by itself.
    helpers = {"/proc/sys/kernel/modprobe": r"(/usr)?/s?bin/(modprobe|kmod)$", "/proc/sys/kernel/hotplug": r"$", "/sys/kernel/uevent_helper": r"$",
               "/proc/sys/kernel/core_pattern": r"([^|]|\|/((usr/)?(lib|libexec|share|s?bin)/\S*(systemd-coredump|apport|abrt|drkonqi|crash)|wsl-capture-crash)|$)"}
    for path, normal in sorted(helpers.items()):
        try:
            value = read(path).strip()
        except OSError:
            continue
        for p in command_paths(value):
            candidate(p, "startup")
        if not re.match(normal, value):
            finding(70, "Kernel", "The kernel starts an unusual program", "%s = %s" % (path, value), "Programs set here run with full rights", "T1546")
        yield {"test": "kernel helper", "what": path, "result": value}

    # Rootkits hook these kernel functions to hide files, processes and connections.
    for path in ("/sys/kernel/tracing/enabled_functions", "/sys/kernel/debug/tracing/enabled_functions"):
        try:
            lines = read(path, 64 << 20).splitlines()
        except OSError:
            continue
        for line in lines:
            m = re.match(r"(?:__\w+?_)?(sys_(?:getdents(?:64)?|kill|openat?|read|stat\w*|newfstatat|\w*init_module|recvmsg|execve|bpf)|"
                         r"(?:tcp|udp)[46]_seq_show|filldir(?:64)?|fillonedir|find_ge_pid|m_show|tpacket_rcv|packet_rcv)\b(.*)", line)
            if m and "->" in line and not re.search(r"kprobe|bpf|function_trace|graph", line):
                finding(90, "Rootkit", "Kernel function is hooked: " + m.group(1), line.strip(), "Rootkits do this to hide files, processes and connections")
        yield {"test": "kernel function hooks", "what": path, "result": lines[:200]}
        break

    if os.geteuid() == 0 and call_number("bpf"):
        try:
            programs = [p for p in loaded_bpf() if not re.match(r"(hid_|dump_bpf_|bpf_iter|sd_|sysctl_monitor|restrict_f|userns_restrict)", p[0])]
        except OSError as e:
            partial("eBPF programs: %s" % e.strerror)
            programs = []
        procs = {p["pid"]: p["name"] for p in S.evidence.get("Processes", [])}
        owners = sorted({procs.get(pid, str(pid)) for pid in S.bpf_pids})
        if programs:
            finding(45, "Kernel", "%d eBPF programs watch or change what the kernel does" % len(programs), ", ".join(sorted({"%s (%s)" % p[:2] for p in programs})[:20]),
                    "Held by: %s. Tools such as OpenSnitch, Falco and bpftrace need this. Rootkits use it too" % (", ".join(owners) or "no visible program"), "T1014")
        for name, kind, uid in programs:
            yield {"test": "eBPF program", "what": name, "result": "%s, loaded by %s" % (kind, user_name(uid))}

    messages = kernel_log()
    S.keep["kernel-log.txt"] = messages
    if "bpf_probe_write_user" in messages:
        finding(75, "Rootkit", "An eBPF program that can change other programs' memory was loaded", "kernel log",
                "The kernel warned about bpf_probe_write_user. Almost no normal tool needs it")


# ---------------------------------------------------------------- persistence
def get_services():
    folders = ["/etc/systemd/system", "/run/systemd/system", "/run/systemd/generator", "/usr/local/lib/systemd/system",
               "/usr/lib/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user"]
    if not os.path.islink("/lib"):
        folders.append("/lib/systemd/system")
    folders += [os.path.join(h, d) for _, _, h in homes() for d in (".config/systemd/user", ".local/share/systemd/user")]
    known = tuple(os.path.realpath(f) + "/" for f in folders)
    for folder in folders:
        for base, _, files in os.walk(folder):
            for name in sorted(files):
                path = os.path.join(base, name)
                if not re.search(r"\.(service|timer|socket|path|conf)$", name):
                    continue
                if os.path.islink(path):
                    # Links between unit folders are normal. One that leads elsewhere is a unit of its own.
                    target = os.path.realpath(path)
                    if target == "/dev/null" or target.startswith(known) or not os.path.isfile(target):
                        continue
                try:  # To systemd, a zero byte ends a line too, and so does \r alone.
                    body = re.sub(r"\\\n", " ", re.sub("[\r\0]", "\n", text(read_bytes(path))))
                except OSError as e:
                    partial("%s: %s" % (path, e.strerror))
                    continue
                commands = [c.strip() for c in re.findall(r"^\s*Exec\w+\s*=\s*(.+)$", body, re.M) if c.strip()]
                for c in commands:
                    check_command(c, "Service", name, 20)
                    for p in command_paths(c):
                        candidate(p, "service")
                for value in re.findall(r"^\s*Environment\s*=\s*(.*LD_PRELOAD.*)$", body, re.M):
                    check_command(value.replace('"', ""), "Service", name, 20, "T1574.006")
                if REMOTE_TOOLS.match(name.rsplit(".", 1)[0]):
                    finding(45, "Remote access", "Remote access or tunnel service is installed: " + name, path, "Confirm you installed it")
                if commands or name.endswith(".timer"):
                    if not path.startswith("/run/") and not path.startswith("/usr/lib/"):
                        file_event(path, "service file changed")
                    yield {"unit": path, "commands": commands}
    for path in glob.glob("/etc/init.d/*"):
        candidate(path, "service")
        yield {"unit": path, "commands": []}


def get_cron():
    system = ["/etc/crontab", "/etc/anacrontab"] + glob.glob("/etc/cron.d/*")
    user = [p for d in ("/var/spool/cron/crontabs", "/var/spool/cron") for p in glob.glob(d + "/*") if os.path.isfile(p)]
    for folder in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        if os.path.isdir(folder) and not os.access(folder, os.R_OK):
            partial("%s not readable" % folder)
    for path in system + user:
        if not os.path.isfile(path):
            continue
        try:
            lines = read(path).splitlines()
        except OSError as e:
            partial("%s: %s" % (path, e.strerror))
            continue
        file_event(path, "cron file changed")
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            check_command(line, "Cron", path, 20)
            if re.match(r"^\w+\s*=", line):
                continue
            for p in command_paths(line):
                candidate(p, "cron")
            yield {"file": path, "line": line}
    for path in sorted(glob.glob("/etc/cron.*ly/*") + glob.glob("/var/spool/cron/atjobs/*") + glob.glob("/var/spool/at/*")):
        if os.path.isfile(path):
            candidate(path, "cron")
            try:
                body = read(path)
            except OSError as e:
                partial("%s: %s" % (path, e.strerror))
                continue
            check_lines(body, "Cron", path)
            yield {"file": path, "line": "sha256 " + hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()}


def check_shell_tricks(body, path):
    """Start-up lines that swap a command such as sudo for something else, which is how passwords get stolen."""
    for line in body.splitlines():
        m = re.match(r"\s*alias\s+(?:--\s+)?(sudo|su|ssh|passwd|gpg|doas)=(.*)", line)
        if m:
            name, value = m.group(1), m.group(2).strip("\"' ")
            odd = [p for p in re.findall(r"(?:^|\s)([~/$][^\s;|&]*)", value) if not p.startswith(SYSTEM_DIRS)]
            if odd or not any(w == name or w[:len(name)] == name and w[len(name):].isdigit() for w in re.findall(r"[\w\-]+", value)):
                finding(70 if odd else 50, "Startup file", "Typing %s runs something else" % name, "%s: %s" % (path, line.strip()),
                        "An alias replaces it. This can steal passwords. Confirm you added it", "T1546.004")
        m = re.match(r"\s*(?:function\s+)?(sudo|su|passwd|doas)\s*\(\s*\)", line)
        if m:
            finding(60, "Startup file", "Typing %s runs something else" % m.group(1), "%s: %s" % (path, line.strip()),
                    "A shell function replaces it. This can steal passwords. Confirm you added it", "T1546.004")
        if re.match(r"\s*(export\s+)?PATH=[\"']?(/tmp|/var/tmp|/dev/shm)/", line):
            finding(70, "Startup file", "Commands are looked up in a temporary folder first", "%s: %s" % (path, line.strip()),
                    "Any program can put a fake command there", "T1574.007")


def get_startup():
    files = ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc", "/etc/zsh/zshenv", "/etc/zshrc", "/etc/zshenv", "/etc/rc.local",
             "/etc/rc.d/rc.local", "/etc/environment"] + glob.glob("/etc/profile.d/*") + listed("/etc/xdg/autostart/*.desktop")
    names = (".bashrc", ".bash_profile", ".bash_login", ".bash_aliases", ".profile", ".bash_logout", ".zshrc", ".zshenv", ".zprofile",
             ".zlogin", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc", ".pam_environment", ".config/fish/config.fish", ".config/kitty/kitty.conf")
    for _, _, home in homes():
        files += [os.path.join(home, n) for n in names] + listed("/.config/autostart/*.desktop", home)
        files += listed("/.config/plasma-workspace/env/*", home) + listed("/.config/autostart-scripts/*", home)
    for path in files:
        if not os.path.isfile(path):
            continue
        try:
            body = read(path)
        except OSError as e:
            partial("%s: %s" % (path, e.strerror))
            continue
        check_lines(body, "Startup file", path)
        check_shell_tricks(body, path)
        if not path.startswith("/etc/xdg/"):
            file_event(path, "start-up file changed")
        targets = re.findall(r"^Exec=(.+)$", body, re.M) if path.endswith(".desktop") else [body] if path.endswith("/rc.local") else []
        for t in targets:
            for p in command_paths(t):
                candidate(p, "startup")
        yield {"file": path, "sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()}
    for path in glob.glob("/etc/udev/rules.d/*.rules"):
        for command in re.findall(r'(?:RUN|PROGRAM|IMPORT\{program\})[^=]*\+?=+\s*"([^"]+)"', content(path)):
            check_command(command, "udev rule", path, 20)
            for p in command_paths(command):
                candidate(p, "udev")
            yield {"file": path, "sha256": command}


def get_autostart():
    """The many less known places that run a program by themselves."""
    for top in HOOK_FOLDERS:
        for base, _, names in os.walk(top):
            for name in sorted(names):
                path = os.path.join(base, name)
                if name.endswith((".dpkg-dist", ".dpkg-old", "README")) or not os.path.isfile(path):
                    continue
                candidate(path, "startup")
                try:
                    raw = read_bytes(path)
                except OSError as e:
                    partial("%s: %s" % (path, e.strerror))
                    continue
                if raw[:4] != b"\x7fELF":
                    check_lines(plain(raw), "Autostart", path)
                yield {"file": path, "detail": "sha256 " + hashlib.sha256(raw).hexdigest()}

    for kind, patterns, rule in HOOK_LINES:
        for path in expand(patterns):
            try:
                found = re.findall(rule, read(path), re.M | re.S if "(.*?)" in rule else re.M)
            except OSError as e:
                partial("%s: %s" % (path, e.strerror))
                continue
            for command in found:
                command = " ".join(command) if isinstance(command, tuple) else command
                command = " ".join(command.split())
                if not command or command in ("/bin/true", "/bin/false", "/usr/bin/true", "/usr/bin/false"):
                    continue
                check_command(command, "Autostart", "%s in %s" % (kind, path), 20)
                for p in command_paths(command):
                    candidate(p, "startup")
                yield {"file": path, "detail": command[:2000]}

    for path in ["/etc/ld.so.conf"] + sorted(glob.glob("/etc/ld.so.conf.d/*.conf")):
        if not os.path.isfile(path):
            continue
        for line in content(path).splitlines():
            line = line.split("#")[0].strip()
            if not line or line.startswith("include"):
                continue
            try:
                info = os.stat(line)
                loose = info.st_uid != 0 or info.st_mode & 0o002
            except OSError:
                loose = False
            if loose or line.startswith(TEMP_DIRS + ("/home/",)):
                finding(75, "Autostart", "Programs load libraries from a folder that normal users can change", "%s: %s" % (path, line),
                        "Anyone who can write there can put code into every program", "T1574.006")
            yield {"file": path, "detail": line}

    for path in ["/etc/modules"] + sorted(glob.glob("/etc/modules-load.d/*.conf")):  # Kernel modules loaded at start-up.
        if os.path.isfile(path):
            for line in content(path).splitlines():
                if line.strip() and not line.strip().startswith(("#", ";")):
                    yield {"file": path, "detail": line.strip()}

    for item in get_python_hooks():
        yield item

    if not ARGS.disk:
        for path in glob.glob("/proc/sys/fs/binfmt_misc/*"):
            if os.path.basename(path) in ("register", "status"):
                continue
            m = re.search(r"^interpreter (\S+)", read(path), re.M)
            if m:
                candidate(m.group(1), "startup")
                yield {"file": path, "detail": m.group(1)}


def get_python_hooks():
    """Python runs these files at every start, whatever program is started. Poisoned packages use them."""
    folders = glob.glob("/usr/lib*/python3*/*-packages") + glob.glob("/usr/local/lib*/python3*/*-packages")
    folders += [f for _, _, h in homes() for f in glob.glob(glob.escape(h) + "/.local/lib/python3*/site-packages")]
    for folder in folders:
        for path in listed("/*.pth", folder) + [p for p in (folder + "/sitecustomize.py", folder + "/usercustomize.py") if os.path.exists(p)]:
            try:
                body = read(path, 1 << 20)
            except OSError as e:
                partial("%s: %s" % (path, e.strerror))
                continue
            code = [l for l in body.splitlines() if l.startswith(("import ", "import\t"))] if path.endswith(".pth") else [body]
            for line in code:
                if re.search(r"b64decode|subprocess|urllib|requests|socket|os\.system|os\.popen|\bcompile\s*\(|decompress|fromhex", line):
                    finding(75, "Autostart", "Hidden code runs whenever Python starts", "%s: %s" % (path, line[:300]),
                            "Normal packages have no reason to download, decode or start programs here", "T1546")
            if code:
                yield {"file": path, "detail": "sha256 " + hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()}


def get_pam():
    """The modules that check passwords at sign-in."""
    modules = {}
    for folder in glob.glob("/lib*/security") + glob.glob("/usr/lib*/security") + glob.glob("/usr/lib/*/security") + glob.glob("/lib/*/security"):
        for path in glob.glob(folder + "/pam_*.so"):
            modules.setdefault(os.path.basename(path), os.path.realpath(path))
            candidate(path, "pam")
    for path in ["/etc/pam.conf"] + sorted(glob.glob("/etc/pam.d/*")):
        if not os.path.isfile(path):
            continue
        for line in re.sub(r"\\\n", " ", content(path)).splitlines():
            line = " ".join(line.split("#")[0].split())
            m = re.match(r"-?(auth|account|password|session)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)", line)
            if not m:
                continue
            kind, control, module, options = m.groups()
            name = os.path.basename(module)
            candidate(module if module.startswith("/") else modules.get(module, ""), "pam")
            if name == "pam_exec.so":
                finding(65, "Account", "A program runs at every sign-in", "%s: %s" % (path, line), "Set through pam_exec. It can see passwords. Confirm you added it", "T1556.003")
                for p in command_paths(options):
                    candidate(p, "pam")
            # Arch uses this rule for background services, where nobody signs in.
            if name == "pam_permit.so" and kind == "auth" and (control == "sufficient" or "success=done" in control) and not path.endswith("/system-services"):
                auto = "autologin" in path
                finding(30 if auto else 90, "Account", "Sign-in works with any password", "%s: %s" % (path, line),
                        "pam_permit accepts everything" + (". Used for automatic sign-in" if auto else ""), "T1556.003")
            yield {"file": path, "line": line}


def get_accounts():
    for p in accounts():
        shell = not re.search(r"(nologin|false|sync|halt|shutdown)$", p.pw_shell)
        if p.pw_uid == 0 and p.pw_name != "root":
            finding(90, "Account", "Second root account: " + p.pw_name, "/etc/passwd", "User ID 0 gives it full control", "T1136.001")
        if p.pw_passwd == "":
            finding(85, "Account", "Account without a password: " + p.pw_name, "/etc/passwd", "Anyone can sign in as this user")
        if p.pw_passwd.startswith("$") or re.match(r"[./0-9A-Za-z]{13}$", p.pw_passwd):
            finding(85, "Account", "Password set in the wrong file: " + p.pw_name, "/etc/passwd",
                    "Normal systems keep passwords in /etc/shadow. Attackers add accounts this way", "T1136.001")
        if shell:
            yield {"type": "login", "name": p.pw_name, "detail": "uid %d, shell %s" % (p.pw_uid, p.pw_shell)}
    users = {p.pw_name: p for p in accounts()}
    try:
        for line in read("/etc/shadow").splitlines():
            f = line.split(":")
            p = users.get(f[0])
            if len(f) > 1 and f[1] == "" and p:
                finding(80, "Account", "Account without a password: " + f[0], "/etc/shadow", "Anyone can sign in as this user")
            if f[1:] and f[1].startswith("$"):
                if p and 0 < p.pw_uid < 1000 and not re.search(r"(nologin|false|sync|halt|shutdown)$", p.pw_shell):
                    finding(65, "Account", "Service account can sign in: " + f[0], "%s, shell %s" % (f[0], p.pw_shell), "System accounts normally have no password")
                if len(f) > 2 and f[2].isdecimal():
                    event(int(f[2]) * 86400, "password last changed", f[0])
                yield {"type": "password", "name": f[0], "detail": "can sign in with a password"}
    except OSError as e:
        partial("/etc/shadow: %s" % e.strerror)
    for line in content("/etc/group").splitlines():
        f = line.split(":")
        if f[0] in ("sudo", "wheel", "admin", "root", "docker", "lxd", "disk", "shadow") and len(f) > 3 and f[3]:
            for member in f[3].split(","):
                yield {"type": "group " + f[0], "name": member, "detail": "administrator-level access"}
    for item in get_sudoers():
        yield item


def get_sudoers():
    for path in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        try:
            lines = re.sub(r"\\\n", " ", read(path)).splitlines()
        except OSError as e:
            if os.path.exists(path):
                partial("%s: %s" % (path, e.strerror))
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith(("#", "@include")):
                continue
            if line.startswith("Defaults"):
                if re.search(r"env_keep.*\bLD_(PRELOAD|LIBRARY_PATH|AUDIT)", line):
                    finding(75, "Account", "sudo lets users load their own code as root", path + ": " + line, "It keeps LD_PRELOAD or LD_LIBRARY_PATH", "T1574.006")
                if "!authenticate" in line:
                    finding(60, "Account", "sudo does not ask for a password", path + ": " + line, "Confirm you set this up", "T1548.003")
                continue
            risk = sudo_risk(line)
            if risk:
                if sudo_group_empty(line):
                    finding(10, "Account", "Passwordless sudo rule for an empty group", path + ": " + line, "Nobody is in this group, so the rule is unused", "T1548.003")
                else:
                    finding(50, "Account", "Administrator rights without a password", path + ": " + line, risk, "T1548.003")
            yield {"type": "sudo", "name": path, "detail": line}


def sudo_group_empty(line):
    """True only if a sudoers rule is for one local group that has no members."""
    m = re.match(r"%([A-Za-z_][\w.\-]*)\s+[^\s,=]+\s*=", line)
    found = group(m.group(1)) if m else None
    return bool(found) and not found[1] and not any(p.pw_gid == found[0] for p in accounts())


def sudo_risk(line):
    """Why a passwordless sudo rule amounts to full root access, or None."""
    free = False
    for part in re.split(r"(?<!\\),", re.sub(r"\([^)]*\)", "", line.partition("=")[2])):
        part = part.strip()
        while True:
            tag = re.match(r"([A-Z_]+):\s*", part)
            if not tag:
                break
            free = {"NOPASSWD": True, "PASSWD": False}.get(tag.group(1), free)
            part = part[tag.end():]
        if not free or not part or part.startswith("!"):
            continue
        if part == "ALL":
            return "Confirm you set this up"
        program, _, options = part.partition(" ")
        # A rule that spells out the options allows only those. That is safe unless the program opens a screen to type in.
        if program_name(program) in (OPENS_SCREEN if options and "*" not in options else SUDO_ESCAPES):
            return "%s can be used to open a root shell or change any file" % program
        if program.startswith(TEMP_DIRS + ("/home/",)):
            return "%s is in a folder that normal users can write to" % program
    return None


def get_ssh():
    users = list(homes(everyone=True))
    settings = {}
    for path in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        if not os.path.exists(path):
            continue
        for line in content(path).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, _, value = line.replace("=", " ", 1).partition(" ")
            settings.setdefault(key.lower(), value.strip())
            if re.match(r"(?i)PermitRootLogin\s+yes", line):
                finding(50, "SSH", "SSH allows root to sign in with a password", path, line)
            if re.match(r"(?i)PermitEmptyPasswords\s+yes", line):
                finding(80, "SSH", "SSH allows empty passwords", path, line)
            if re.match(r"(?i)PermitUserEnvironment\s+yes", line):
                finding(50, "SSH", "SSH keys may set LD_PRELOAD and similar", path, line, "T1574.006")
            if re.match(r"(?i)(AuthorizedKeysCommand|ForceCommand)\s+/", line):
                check_command(line, "SSH", path, 20)
                for p in command_paths(line):
                    candidate(p, "startup")
            yield {"user": "", "file": path, "key": line}
    places = [p for p in settings.get("authorizedkeysfile", "").split() if p != "none"] or [".ssh/authorized_keys", ".ssh/authorized_keys2"]
    done = set()
    for user, uid, home in users:
        for place in places + [".ssh/authorized_keys"]:
            path = os.path.join(home, place.strip('"').replace("%h", home).replace("%u", user).replace("%U", str(uid)).replace("%%", "%"))
            try:
                if path in done or not os.path.exists(path):
                    continue
                done.add(path)
                lines = [l for l in read(path).splitlines() if l.strip() and not l.startswith("#")]
            except OSError as e:
                partial("%s: %s" % (path, e.strerror))
                continue
            file_event(path, "SSH key file changed")
            notes = []
            for line in lines:
                check_command(line, "SSH key", path, 20)
                f = re.search(r"((?:ssh|ecdsa|sk)-\S+)\s+(\S+)\s*(.*)", line)
                key = hashlib.sha256(f.group(2).encode("utf-8", "replace")).hexdigest()[:16] if f else "?"
                notes.append((f.group(3) if f else line[:80]) or key)
                yield {"user": user, "file": path, "key": "%s %s" % (key, f.group(3) if f else line[:80])}
            if notes:
                score = 55 if uid == 0 else 60 if uid < 1000 else 30
                finding(score, "SSH key", "%d SSH key(s) can sign in as %s" % (len(notes), user), "%s: %s" % (path, ", ".join(notes[:10])),
                        "Whoever holds these keys can use this account. Confirm each one is yours")


def get_hosts():
    if not os.path.exists("/etc/hosts"):
        raise Skip("the hosts file is missing")
    for line in read("/etc/hosts").splitlines():
        line = " ".join(line.split("#")[0].split())
        if not line:
            continue
        if re.search(r"(?i)\b(security\.ubuntu|security\.debian|archive\.ubuntu|deb\.debian|http\.kali|virustotal|clamav|download\.fedoraproject)\.", line + "."):
            finding(80, "Hosts file", "Hosts file redirects a security or update site", line, "Malware does this to block updates")
        yield {"entry": line}


def get_history():
    for user, _, home in homes():
        for name in (".bash_history", ".zsh_history", ".python_history", ".ash_history", ".local/share/fish/fish_history"):
            path = os.path.join(home, name)
            if os.path.islink(path) and os.readlink(path) == "/dev/null":
                finding(55, "Shell history", "Shell history is thrown away for " + user, path, "Linked to /dev/null, which hides what was typed", "T1562.003")
                continue
            try:
                if not os.path.isfile(path):
                    continue
                lines = read(path, 32 << 20).splitlines()
            except OSError as e:
                partial("%s: %s" % (path, e.strerror))
                continue
            typed, moment = {}, None  # command -> when, where the shell keeps that
            for line in lines:
                m = re.match(r": (\d{1,12}):\d+;(.*)", line)
                if re.match(r"#\d{9,11}$", line):
                    moment = int(line[1:])
                    continue
                if m:
                    moment, line = int(m.group(1)), m.group(2)
                typed[line[7:] if line.startswith("- cmd: ") else line] = moment
                moment = None
            shown = 0
            for line in sorted(typed):
                hits = command_flags(line)
                matched = ioc_hits(line)
                if matched:
                    finding(90, "Shell history", "%s typed something on your indicator list" % user, line[:500], "; ".join(matched))
                if hits:
                    shown += 1
                    if shown <= 40:  # People install things this way too, so this stays Low.
                        finding(35, "Shell history", "%s typed a risky command" % user, line[:500], "; ".join(sorted(w for w, _ in hits)))
                if hits or matched:
                    if typed[line]:
                        event(typed[line], "risky command typed by " + user, line)
                    yield {"user": user, "file": path, "line": redact(line)[:1000]}
            if shown > 40:
                finding(35, "Shell history", "%d more risky commands typed by %s" % (shown - 40, user), path, "Listed in evidence/shell-history.json")


# ---------------------------------------------------------------- sign-ins and installs
def log_time(line):
    """Turn the start of a log line into a time, or None."""
    try:
        return parse_time(line)
    except (ValueError, OverflowError):  # There is no such day.
        return None


def parse_time(line):
    m = re.match(r"\[?(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?", line)
    if m:
        parts = tuple(int(x or 0) for x in m.groups()[:6])
        zone = m.group(7)
        if not zone:
            return time.mktime(parts + (0, 0, -1))
        shift = 0 if zone == "Z" else (int(zone[1:3]) * 3600 + int(zone[-2:]) * 60) * (-1 if zone[0] == "-" else 1)
        return calendar.timegm(parts + (0, 0, 0)) - shift
    m = re.match(r"([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d)", line)  # The old style leaves out the year.
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    if m and m.group(1) in months:
        year = time.localtime(S.now).tm_year
        for y in (year, year - 1):
            moment = time.mktime((y, months.index(m.group(1)) + 1) + tuple(int(x) for x in m.groups()[1:]) + (0, 0, -1))
            if moment < S.now + 86400:
                return moment
    return None


def modified(path):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0


def read_logs(pattern, most=8):
    """Lines of a log and its rotated copies, oldest first."""
    lines = []
    for path in sorted(glob.glob(pattern), key=modified)[-most:]:
        try:
            if path.endswith(".gz"):
                with gzip.open(open(path, "rb", opener=opener)) as f:
                    lines += plain(f.read(64 << 20)).splitlines()
            elif not path.endswith((".xz", ".bz2", ".zst")):
                lines += read(path, 64 << 20).splitlines()
        except (OSError, EOFError, zlib.error) as e:
            partial("%s: %s" % (path, e))
    return lines


def get_logs():
    since = S.now - ARGS.event_days * 86400
    lines = []
    journal = os.path.join(ARGS.disk, "var/log/journal") if ARGS.disk else ""
    if shutil.which("journalctl") and (not ARGS.disk or os.path.isdir(journal)):
        cmd = ["journalctl", "--no-pager", "-q", "-o", "short-iso", "--since", "@%d" % since] + (["--directory", journal] if journal else [])
        names = ["sshd", "sshd-session", "sudo", "su", "useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd", "login"]
        lines = run(cmd + " + ".join("_COMM=" + n for n in names).split(), timeout=180, ok=(0, 1)).splitlines()
    with on_disk():
        if not lines:
            lines = [l for l in read_logs("/var/log/auth.log*") + read_logs("/var/log/secure*") if (log_time(l) or S.now) >= since]
        logins = list(read_sign_ins())
    if not lines and not logins:
        partial("no sign-in log entries found")
    S.keep["auth-log.txt"] = "\n".join(lines)
    failed, sources = 0, {}
    for line in lines:
        m = re.search(r"Failed (?:password|publickey) for .* from (\S+)", line)
        if m:
            failed += 1
            sources[m.group(1)] = sources.get(m.group(1), 0) + 1
            continue
        m = re.search(r"Accepted (\S+) for (\S+) from (\S+)", line)
        if m:
            where = m.group(3)
            if sources.get(where, 0) >= 10:
                finding(90, "Sign-in", "Sign-in worked after many failures: " + m.group(2), line, "%d failed tries came from %s first" % (sources[where], where))
            event(log_time(line) or S.now, "SSH sign-in", "%s from %s (%s)" % (m.group(2), where, m.group(1)))
            yield {"event": "ssh sign-in", "address": where, "line": line}
        elif re.search(r"\bsu(\[\d+\])?: \(to \S+\) \S+ on", line):
            event(log_time(line) or S.now, "su", line.split(": ", 1)[-1])
            yield {"event": "account or sudo", "line": line}
        elif re.search(r"\b(new user|new group|password changed|COMMAND=|to group '?(sudo|wheel|root|docker))", line):
            if "new user" in line:
                finding(50, "Account", "User account created", line, "Confirm you created it", "T1136.001")
            if re.search(r"to group '?(sudo|wheel|root)\b", line):
                finding(50, "Account", "Account was given administrator rights", line, "Confirm you did this", "T1098")
            m = re.search(r"COMMAND=(.*)", line)
            if m:
                check_command(m.group(1), "Shell history", "run with sudo")
            event(log_time(line) or S.now, "sudo" if m else "account change", m.group(1) if m else line.split(": ", 1)[-1])
            yield {"event": "account or sudo", "line": line}
    if failed >= 50:
        top = ", ".join("%s (%d)" % kv for kv in sorted(sources.items(), key=lambda kv: -kv[1])[:5])
        finding(50, "Sign-in", "%d failed SSH sign-ins" % failed, top, "Someone is probably guessing passwords")
    for where, count in sorted(sources.items(), key=lambda kv: -kv[1])[:500]:
        yield {"event": "failed ssh sign-ins", "address": where, "count": count}
    for item in logins:
        yield item


def read_sign_ins():
    """The binary sign-in history. Tools that wipe their traces leave blank records or an empty file behind."""
    for name in ("wtmp", "btmp", "lastlog"):
        path = "/var/log/" + name
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > 100 << 20:
                continue
            raw = S.keep[name] = read_bytes(path, 100 << 20)
        except OSError as e:
            partial("%s: %s" % (path, e.strerror))
            continue
        if name != "wtmp":
            continue
        if not raw:
            if not glob.glob("/var/log/wtmp[.-]*") and not os.path.exists("/var/lib/wtmpdb/wtmp.db"):
                finding(45, "Log", "Sign-in history is empty", path, "It may have been wiped, or just rotated")
            continue
        # Records are 384 bytes on Intel and AMD, and 400 bytes with a longer time field on ARM. Try both, because
        # a mounted disk may come from another kind of computer.
        for size, layout, place in ((384, "=i", 340), (400, "=q", 344)):
            if len(raw) % size == 0 and all(raw[at] < 10 and raw[at + 1] == 0 for at in range(0, len(raw), size)):
                break
        else:
            partial("%s has an unknown layout" % path)
            continue
        blank = 0
        for at in range(0, len(raw), size):
            record = raw[at:at + size]
            if not record.strip(b"\0"):
                blank += 1
                continue
            kind, moment = struct.unpack_from("=h", record)[0], struct.unpack_from(layout, record, place)[0]
            user, line, host = (text(record[a:b].split(b"\0")[0]) for a, b in ((44, 76), (8, 40), (76, 332)))
            if kind == 7 and moment > S.now - 400 * 86400:
                event(moment, "sign-in", "%s on %s%s" % (user, line, " from " + host if host else ""))
                yield {"event": "sign-in", "address": host, "line": "%s %s on %s" % (when(moment), user, line)}
        if blank:
            finding(75, "Log", "Sign-in history was edited", path, "%d records are blank. Tools that hide a break-in do this" % blank, "T1070.002")


def get_installs():
    """Installed and removed packages, for the timeline."""
    since, days = S.now - ARGS.timeline_days * 86400, {}
    for line in read_logs("/var/log/dpkg.log*"):
        m = re.match(r"\S+ \S+ (install|upgrade|remove|purge) (\S+)", line)
        if m:
            days.setdefault((log_time(line), m.group(1)), []).append(m.group(2).split(":")[0])
    for line in read_logs("/var/log/pacman.log*"):
        m = re.match(r"\[[^\]]+\] \[ALPM\] (installed|upgraded|removed) (\S+)", line)
        if m:
            days.setdefault((log_time(line), m.group(1)), []).append(m.group(2))
    for line in read_logs("/var/log/zypp/history"):
        f = line.split("|")
        if len(f) > 2 and f[1] in ("install", "remove "):
            days.setdefault((log_time(line), f[1].strip()), []).append(f[2])
    if not days and (os.path.isdir("/var/lib/rpm") or os.path.isdir("/usr/lib/sysimage/rpm")):
        try:
            for h in rpm_headers():
                days.setdefault((h.get("installed", (0,))[0], "install or upgrade"), []).append(h["name"][0])
        except Skip:
            for line in run(["rpm", "-qa", "--qf", "%{INSTALLTIME} %{NAME}\\n"], 120).splitlines() if shutil.which("rpm") and not ARGS.disk else []:
                days.setdefault((int(line.split()[0]), "install or upgrade"), []).append(line.split()[1])
    minutes = {}
    for (moment, what), names in days.items():
        if moment and moment >= since:
            minutes.setdefault((int(moment // 600) * 600, what), []).extend(names)
    if not minutes:
        raise NotNeeded("no package log from the last %d days" % ARGS.timeline_days)
    for (moment, what), names in sorted(minutes.items()):
        names = sorted(set(names))
        event(moment, "packages: " + what, "%d: %s" % (len(names), ", ".join(names[:12]) + (", ..." if len(names) > 12 else "")))
        yield {"time": when(moment), "what": what, "packages": names}


# ---------------------------------------------------------------- packages and files
def real(path):
    """Resolve links in the folder part only, e.g. /bin/ls -> /usr/bin/ls."""
    folder, name = os.path.split(path)
    if folder not in real.cache:
        real.cache[folder] = os.path.realpath(folder)
    return os.path.join(real.cache[folder], name)


real.cache = {}


def dpkg_files():
    """Debian, Ubuntu, Kali."""
    for path in glob.glob("/var/lib/dpkg/info/*.list"):
        for line in content(path, 256 << 20).splitlines():
            yield "", line, "", ""
    if os.path.exists("/var/lib/dpkg/diversions"):
        rows = read("/var/lib/dpkg/diversions", 64 << 20).splitlines()  # three lines each: from, to, package
        for original, moved in ((rows[i], rows[i + 1]) for i in range(0, len(rows) - 1, 3)):
            S.diverted.add(real(original))
            yield "", moved, "", ""
    for path in glob.glob("/var/lib/dpkg/info/*.md5sums"):
        for line in content(path, 256 << 20).splitlines():
            md5, _, name = line.partition("  ")
            yield os.path.basename(path)[:-8], "/" + name, "md5", md5


def pacman_files():
    """Arch, Manjaro."""
    for folder in glob.glob("/var/lib/pacman/local/*/"):
        package = os.path.basename(folder[:-1])
        for line in content(folder + "files", 256 << 20).splitlines():
            if line and not line.startswith("%") and "\t" not in line:
                yield package, "/" + line, "", ""
        try:
            with gzip.open(open(folder + "mtree", "rb", opener=opener)) as f:
                rows = text(f.read(256 << 20)).splitlines()
        except FileNotFoundError:
            continue
        except (OSError, EOFError, zlib.error) as e:
            partial("%smtree: %s" % (folder, e))
            continue
        for row in rows:
            digest = re.search(r"\bsha256digest=([0-9a-f]{64})", row)
            if digest and row.startswith("./"):
                yield package, mount_path(row.split(" ")[0])[1:], "sha256", digest.group(1)


def apk_files():
    """Alpine."""
    package = folder = name = ""
    for path in {os.path.realpath(p) for p in ("/lib/apk/db/installed", "/usr/lib/apk/db/installed") if os.path.exists(p)}:
        for line in read(path, 256 << 20).splitlines():
            key, value = line[:2], line[2:]
            if key == "P:":
                package = value
            elif key == "F:":
                folder = "/" + value
            elif key == "R:":
                name = os.path.join(folder, value)
                yield package, name, "", ""
            elif key == "Z:" and value.startswith("Q1"):
                yield package, name, "sha1", binascii.hexlify(base64.b64decode(value[2:])).decode()


def rpm_headers():
    """{tag: values} of every installed RPM package, read from its database without running rpm."""
    for path in ("/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite"):
        if sqlite3 and os.path.exists(path):
            if os.path.exists(path + "-wal") and os.path.getsize(path + "-wal"):
                log("the newest changes to the package database are not included", "WARN")
            # "immutable" keeps SQLite from writing anything next to the database.
            with contextlib.closing(sqlite3.connect("file:%s?mode=ro&immutable=1" % path, uri=True)) as db:
                for (blob,) in db.execute("SELECT blob FROM Packages"):
                    yield rpm_header(blob)
            return
    raise Skip("this format of the RPM package database cannot be read" + (" on a mounted disk" if ARGS.disk else ""))


def rpm_header(blob):
    wanted = {1000: "name", 1008: "installed", 1035: "digests", 1037: "flags", 1116: "folder_numbers", 1117: "names", 1118: "folders", 5011: "digest_kind"}
    count = struct.unpack_from(">I", blob)[0]
    start, out = 8 + count * 16, {}
    for i in range(count):
        tag, kind, offset, items = struct.unpack_from(">4I", blob, 8 + i * 16)
        if tag in wanted:
            at = start + offset
            if kind == 4:  # numbers
                out[wanted[tag]] = struct.unpack_from(">%dI" % items, blob, at)
            else:  # texts that each end with a zero
                values = []
                for _ in range(items):
                    end = blob.index(b"\0", at)
                    values.append(text(blob[at:end]))
                    at = end + 1
                out[wanted[tag]] = values
    return out


def rpm_files():
    """Fedora, Red Hat, SUSE. Older ones keep their database in a format that only rpm can read."""
    kinds = {1: "md5", 2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512"}
    try:
        for h in rpm_headers():
            package, kind = h["name"][0], kinds.get(h.get("digest_kind", (1,))[0], "")
            folders = h.get("folders", [])
            rows = zip(h.get("folder_numbers", ()), h.get("names", ()), h.get("digests", ()), h.get("flags", ()))
            for number, name, digest, flags in rows:
                # 1 marks a settings file, 64 one that the package only names. Both may differ.
                yield package, folders[number] + name, kind if digest and not flags & 65 else "", digest
    except Skip:
        if ARGS.disk or not shutil.which("rpm"):
            raise
        out = run(["rpm", "-qa", "--qf", "[%{=NAME}|%{=FILEDIGESTALGO}|%{FILEFLAGS}|%{FILEDIGESTS}|%{FILENAMES}\\n]"], 600)
        for line in out.splitlines():
            f = line.split("|", 4)
            if len(f) == 5 and f[2].isdecimal():
                kind = kinds.get(int(f[1]) if f[1].isdecimal() else 1, "")
                yield f[0], f[4], kind if f[3] and not int(f[2]) & 65 else "", f[3]


# Files worth comparing with their package: programs, libraries, sign-in modules, and what starts by itself.
WATCHED = re.compile(r"/usr/s?bin/|/s?bin/|/usr/(local/)?(games|libexec)/|/(usr/)?lib(32|64)?/([^/]+-linux-[^/]+/)?[^/]+\.so[.\d]*$|/security/pam_[^/]+$|"
                     r"/usr/lib/(systemd|udev|openssh|sudo|polkit-1|policykit-1|dbus-1\.0|modprobe\.d|apt)/|/usr/lib/python3\.\d+/[^/]+\.py$|"
                     r"/usr/share/(polkit-1|dbus-1)/|/boot/vmlinuz|/etc/init\.d/")


def get_packages():
    """Collect which files belong to packages, and compare the important ones
    with the checksums their packages were installed with."""
    S.owned = None
    owned, jobs = set(), {}
    sources = [("/var/lib/dpkg/info", dpkg_files), ("/var/lib/pacman/local", pacman_files), ("/lib/apk/db/installed", apk_files),
               ("/usr/lib/apk/db/installed", apk_files), ("/usr/lib/sysimage/rpm", rpm_files), ("/var/lib/rpm", rpm_files)]
    problem, done = "no package database that this script can read", set()
    for place, reader in sources:
        if not os.path.exists(place) or reader in done:
            continue
        done.add(reader)
        try:
            for package, path, kind, digest in reader():
                target = real(path)
                owned.add(target)
                if kind:
                    # Two packages can own the same file, for example a 32-bit and a 64-bit one.
                    S.checksums.setdefault(target, set()).add((kind, digest))
                    if WATCHED.match(target):
                        jobs[target] = package
        except Skip as e:
            problem = str(e)
    if not owned:
        raise Skip(problem + ", so system files cannot be compared")
    S.owned = owned

    def compare_file(target):
        try:
            if os.path.islink(target) or not os.path.isfile(target) or same_as_package(target) is not False:
                return None
            return target, ""
        except OSError as e:
            return target, e.strerror
    unreadable = []
    for target, error in filter(None, parallel(compare_file, sorted(jobs))):
        if error:
            unreadable.append(target)
        elif target not in S.diverted:
            finding(85, "Package", "System file was changed: " + os.path.basename(target), target,
                    "It no longer matches package %s. Reinstall the package to compare" % jobs[target])
            file_event(target, "system file changed")
            yield {"package": jobs[target], "file": target, "change": "checksum differs"}
    if unreadable:
        partial("%d system files not readable, e.g. %s" % (len(unreadable), unreadable[0]))
    log("compared %d system files with their packages" % len(jobs))


def same_as_package(path):
    """True or False, or None if no package recorded a checksum for this file."""
    known = S.checksums.get(real(path))
    if not known:
        return None
    return any(file_hash(path, kind) == digest for kind, digest in known)


def file_capabilities(path):
    """Names of the strong rights a program was given without being setuid."""
    if not hasattr(os, "getxattr"):  # Some small Python builds leave it out.
        return []
    try:
        raw = os.getxattr(path, "security.capability", follow_symlinks=False)
    except OSError:
        return []
    values = struct.unpack("<%dI" % (len(raw) // 4), raw[:len(raw) // 4 * 4])
    permitted = (values[1] if len(values) > 1 else 0) | (values[3] << 32 if len(values) > 3 else 0)
    return [name for bit, name in STRONG_CAPS.items() if permitted >> bit & 1]


def program_name(path):
    """vim.basic -> vim, python3.12 -> python"""
    return re.match(r"[^.\d]*", os.path.basename(path)).group()


def hides_folders(folder):
    """A folder's link count includes every folder inside it, even one that a rootkit leaves out of the listing."""
    for _ in range(3):  # Folders come and go, so only believe a difference that stays.
        before = os.stat(folder).st_nlink
        inside = sum(e.is_dir(follow_symlinks=False) for e in os.scandir(folder))
        if before <= inside + 2 or os.stat(folder).st_nlink != before:
            return False
        time.sleep(0.2)
    return True


def container_stores():
    """Folders that hold whole systems of their own: the images of Docker, Podman and others."""
    out = ["/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/snap/docker/common/var-lib-docker", "/var/lib/rancher/k3s/agent/containerd"]
    out += [h + d for _, _, h in homes() for d in ("/.local/share/containers/storage", "/.local/share/docker")]
    try:
        out.append(str(json.loads(read("/etc/docker/daemon.json")).get("data-root", "")))
    except (OSError, ValueError, AttributeError):
        pass
    return {os.path.realpath(p) for p in out if p.startswith("/") and p != "/" and os.path.isdir(p)}


def find_files():
    """One pass over the local disks: programs outside packages, special rights,
    programs in temporary folders, and folders that do not add up."""
    if S.owned is None:
        partial("no package list, so every program counts as unknown")
    if not hasattr(os, "getxattr"):
        partial("this Python cannot read file capabilities")
    owned = S.owned or set()
    roots, counted = {}, set()
    skip = container_stores()
    for path in sorted(skip):
        log("not searched: %s (container images)" % path)
    skip |= {"/proc", "/sys", "/snap", "/run/credentials"}
    inside_skipped = tuple(p + "/" for p in skip)
    for path, kind in S.mounts:
        if kind in SKIP_FS or kind.startswith("fuse") or path in skip or path.startswith(inside_skipped):
            if kind in ("fuseblk", "nfs", "nfs4", "cifs", "smb3"):
                log("not searched: %s (%s)" % (path, kind), "WARN")
            continue
        roots[path] = kind
        if kind in COUNTED_FS:
            try:
                counted.add(os.stat(path).st_dev)
            except OSError:
                pass
    # Root cannot even look at another user's FUSE mount, so skip these by name.
    other_mounts = {path for path, _ in S.mounts} - set(roots)
    out_root = None if ARGS.disk else os.path.realpath(ARGS.output)
    start, denied, odd, drivers = time.time(), [], [], {}
    top = os.stat("/")
    stack, seen = [("/", top.st_dev, top.st_nlink)], set()
    wanted = S.iocs["name"] if S.iocs else {}
    while stack:
        if time.time() - start > ARGS.walk_minutes * 60:
            partial("stopped after %d minutes with folders left; raise --walk-minutes" % ARGS.walk_minutes)
            break
        folder, device, links = stack.pop()
        inside = 0
        try:
            entries = list(os.scandir(folder))
        except FileNotFoundError:
            continue
        except OSError:
            denied.append(folder)
            continue
        for e in entries:
            path = e.path
            try:
                inside += e.is_dir(follow_symlinks=False)
                if path in other_mounts:
                    continue
                info = e.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    key = (info.st_dev, info.st_ino)
                    if key in seen or path == out_root:
                        continue
                    seen.add(key)
                    if os.path.ismount(path) and path not in roots:
                        continue
                    if path not in skip:
                        stack.append((path, info.st_dev, info.st_nlink))
                    continue
                if e.name.lower() in wanted:
                    yield {"file": path, "owner": user_name(info.st_uid), "mode": oct(info.st_mode & 0o7777), "kind": "on your list"}
                if not stat.S_ISREG(info.st_mode):
                    continue
                row = look_at_file(path, e.name, info, owned)
                if row:
                    if row["kind"] == "kernel module":
                        place = re.match(r"(.*/modules/[^/]+)/", path)
                        drivers.setdefault(place.group(1) if place else folder, []).append(path)
                    yield row
            except FileNotFoundError:
                pass  # Removed while we were looking.
            except OSError:
                denied.append(path)
        if device in counted and links > inside + 2:
            try:
                if hides_folders(folder):
                    odd.append(folder)
            except OSError:
                pass
    for folder, modules in sorted(drivers.items()):
        # One module that nobody installed is odd. Hundreds are a kernel that was built by hand.
        many = len(modules) > 50
        finding(35 if many else 60, "Kernel", "%d kernel module(s) from outside packages in %s" % (len(modules), folder), "\n".join(modules[:10]),
                "Looks like a kernel that was built by hand" if many else "Confirm you built or installed it", "T1547.006")
    if S.not_peeked:
        partial("%d of very many scripts in temporary folders were not read" % S.not_peeked)
    if odd:
        finding(85, "Rootkit", "%d folder(s) contain a folder that is not listed" % len(odd), "\n".join(odd[:10]),
                "The disk counts more folders inside than it shows. Check the disk from another system with --disk", "T1564.001")
    if denied:
        partial("%d files or folders could not be read, e.g. %s" % (len(denied), ", ".join(denied[:3])))


def odd_kernel_module(path, owned):
    """Drivers built on this PC (DKMS and similar) go to folders of their own. Others belong to a package."""
    if S.owned is None or real(path) in owned:
        return False
    name = re.sub(r"\.ko.*", "", os.path.basename(path))
    if "/dkms/" in path:
        return not glob.glob("/var/lib/dkms/*/*/*/*/module/%s.ko*" % glob.escape(name)) and not glob.glob("/var/lib/dkms/*/kernel-*/module/%s.ko*" % glob.escape(name))
    return True


def look_at_file(path, name, info, owned):
    temp = path.startswith(TEMP_DIRS)
    if re.search(r"\.ko(\.(xz|gz|zst))?$", name):
        return {"file": path, "owner": user_name(info.st_uid), "mode": oct(info.st_mode & 0o7777), "kind": "kernel module"} if odd_kernel_module(path, owned) else None
    runnable = info.st_mode & 0o111
    special = info.st_mode & (stat.S_ISUID | stat.S_ISGID) and runnable
    if not (runnable or temp or ".so" in name):
        return None
    packaged = real(path) in owned
    row = {"file": path, "owner": user_name(info.st_uid), "mode": oct(info.st_mode & 0o7777)}
    caps = file_capabilities(path) if runnable else []
    if caps:
        easy = program_name(path) in SUDO_ESCAPES
        if easy or not packaged:
            finding(90 if easy else 60, "File", "Program was given special rights: " + name, "%s: %s" % (path, ", ".join(caps)),
                    "Anyone who runs it can take over the system" if easy else "It can bypass normal limits. Confirm you installed it", "T1548.001")
        row.update(mode=row["mode"] + " " + ",".join(caps), kind="special rights")
    if packaged:
        if info.st_mode & stat.S_ISUID and info.st_uid == 0 and program_name(path) in NEVER_SETUID:
            finding(90, "File", "Program gives anyone a root shell: " + name, path, "It is setuid root. No distribution ships it that way", "T1548.001")
        if special:
            row["kind"] = "special rights"
        return row if "kind" in row else None
    with open(path, "rb", opener=opener) as f:
        magic = f.read(4)
        elf, script = magic == b"\x7fELF", magic[:2] == b"#!"
        if temp and not elf and not script and (runnable or SCRIPT_NAME.search(name)):
            # "sh file" runs a script without a first line that says what it is, so only the rest of it can tell.
            if S.peek_seconds <= 0:
                S.not_peeked += 1
            else:
                began = time.time()
                script = bool(risky_lines(magic + f.read(1 << 20)))
                S.peek_seconds -= time.time() - began
    if not elf and not (script and (temp or special or path.startswith(SYSTEM_DIRS))):
        return row if caps else None
    candidate(path, "setuid" if special else "found")
    if not caps:
        row["kind"] = "special rights" if special and os.path.realpath(path) == path else "elf" if elf else "script"
    return row


def file_hash(path, kind="sha256"):
    h = hashlib.new(kind, usedforsecurity=False) if sys.version_info >= (3, 9) else hashlib.new(kind)
    with open(path, "rb", opener=opener) as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def score_file(path, origins, packaged, recent, root_owned, conda=False):
    """Pure function: facts in, score and reasons out. packaged is None if there is no package list to ask."""
    if packaged:
        return 0, []
    name = os.path.basename(path)
    system = path.startswith(SYSTEM_DIRS) and not path.startswith(("/usr/local/", "/usr/src/"))
    if packaged is None and system:
        return 5, ["package unknown"]  # Nearly all of these are normal.
    score, why = (10, ["installed by conda"]) if conda else (15, ["not from a package"]) if packaged is False else (10, ["package unknown"])
    if path.startswith(TEMP_DIRS):
        score += 30
        why.append("in a temporary folder")
    elif system and not conda:
        score += 20
        why.append("placed among system programs")
    if name in SYSTEM_NAMES and not conda:
        score += 50
        why.append("uses the name of a system program")
    if name.startswith(".") and not conda:
        score += 15
        why.append("hidden file")
    auto = sorted(PERSIST & set(origins))
    if auto:
        score += 25
        why.append("starts automatically (%s)" % ", ".join(auto))
    if "pam" in origins:
        score += 30
        why.append("sees passwords at sign-in")
    if "setuid" in origins:
        score += 35 if root_owned else 10
        why.append("runs with its owner's rights" + (" (root)" if root_owned else ""))
    if "running" in origins:
        score += 15
        why.append("running now")
    if "loaded" in origins:
        score += 15
        why.append("loaded into a running program")
    if "in this script" in origins:
        score += 60
        why.append("loaded into this script without being asked for")
    for origin, points, reason in (("network", 5, "connected to the internet"), ("listening", 5, "accepts connections from the network"),
                                   ("sniffer", 20, "reads raw network traffic")):
        if origin in origins:
            score += points
            why.append(reason)
    if recent:
        score += 10
        why.append("changed in the last %d days" % ARGS.recent_days)
    return min(100, score), why


def looks_runnable(path, info):
    if info.st_mode & 0o111 or SCRIPT_NAME.search(path) or re.search(r"\.(so[.\d]*|bin|elf)$", path):
        return True
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
    except OSError:
        return True  # Unknown, so keep it in the list.
    return magic == b"\x7fELF" or magic[:2] == b"#!"


# This script and those that belong to it contain the patterns that it looks for. It knows them by their hashes, which tests/own_hashes.py writes.
OWN_FILES = {
    "1c96adb9d1bfe3efbdef4acb0dc92fd0622363f6639c16a1059073df36cad882",  # 1.0 linux-triage.py
    "8c6dc1905ed14b111d9a322445de010d352247883d5ecbc17ecd5750cdcb58ab",  # 1.0 scan-disk.sh
    "e5427a610d0b0cb50ee66dc72dff9a0b776f96db761dbb5620ae80dd3e03a30e",  # 1.1 linux-triage.py
    "c356597b1efdf28febf1ee7bd7c2deb063efcd72df94765bf41e64d5e4db9637",  # 1.1 scan-disk.sh
    "fb2ecd9eb673c9d33c043d112f94c9dac449674a9407c34543ecedf568fef7d0",  # 2.0 linux-triage.py
    "f22482e198885344cb414acc0c4fe1a3f73c17c6413bebf376a03f2d291534aa",  # 2.0 tests/test_linux_triage.py
    "b1ba89918754d26c71baf76a0969b06bd9271c04db4a1aac5aac9dc96c728701",  # 2.1 linux-triage.py
    "3c3d57b068f889b347db952b53f5e4a6f8bbe1327b45146795396817e776b771",  # 2.1 scan-disk.sh
    "d002c14b76ecd1c3d1a7cfe2b8ba4f2ca00f02e022660338294cf325db5655dd",  # 2.1 windows-disk.py
    "650b231a99cb209268823253f87fad8ea67be67359bcd86d6382bd74f4b48325",  # 2.1 tests/fake_windows.py
    "b429130dc9cba12ed77fc98bf4da9e16203e02c6ee7902a4119c48dc2ed9d783",  # 2.1 tests/own_hashes.py
    "92c30799853e63a3efa2ca4498c6ca9fd28920231633f5086692a5ae21eb7b8b",  # 2.1 tests/test_linux_triage.py
    "3121a1f43e3fdd29ff2ccf13824e93fbc074f39df4acfb41c2f62791030cd984",  # 2.1 tests/test_windows_disk.py
    "12d952f1bb5fae662a2f65634c920c14b0d82446bf67e3e86ed0e599bb2c55aa",  # 2.1.1 linux-triage.py
    "3c3d57b068f889b347db952b53f5e4a6f8bbe1327b45146795396817e776b771",  # 2.1.1 scan-disk.sh
    "5285ba4c101ea91ef2d7bbad7d75806b8d6e30213239c1175ec28d73e17a0200",  # 2.1.1 windows-disk.py
    "650b231a99cb209268823253f87fad8ea67be67359bcd86d6382bd74f4b48325",  # 2.1.1 tests/fake_windows.py
    "b429130dc9cba12ed77fc98bf4da9e16203e02c6ee7902a4119c48dc2ed9d783",  # 2.1.1 tests/own_hashes.py
    "8587a37cb9bee327fbf2664117b2d00ead9f66dd34d32147ac44d71d3df1f4f8",  # 2.1.1 tests/test_linux_triage.py
    "56c18b56fa57b28f1ead3000e1ec147db4439608cc0ebc736b5bb1483a6be96f",  # 2.1.1 tests/test_windows_disk.py
    "3c3d57b068f889b347db952b53f5e4a6f8bbe1327b45146795396817e776b771",  # scan-disk.sh
    "ebe210a7e8c4e0b6259c1896758682a263cc5da8325a818e8df3756ba820ea3b",  # thor-triage.sh
    "6609839ee6372221cc9ed80fddf5883e4e10265877569fe74591e208a3a57857",  # windows-disk.py
    "650b231a99cb209268823253f87fad8ea67be67359bcd86d6382bd74f4b48325",  # tests/fake_windows.py
    "43277facb0fa26b5eb69cc4afe16b4868977c9b5be52a672e29cceed0a80cae3",  # tests/own_hashes.py
    "e338a07df330eb3432c356ae42de3b8511ad14e60d833b705d732d5a049b74bb",  # tests/test_linux_triage.py
    "56c18b56fa57b28f1ead3000e1ec147db4439608cc0ebc736b5bb1483a6be96f",  # tests/test_windows_disk.py
}


def plain_hash(path):
    """The SHA256 of a script. Other line ends do not change it."""
    return hashlib.sha256(read_bytes(path, 1 << 20).replace(b"\r", b"").strip()).hexdigest()


def risky_lines(data):
    """The suspicious commands in a script, as {reason: score}. Comments do not count."""
    hits = {}
    for line in plain(data).splitlines():
        if not line.lstrip().startswith("#"):
            hits.update(command_flags(line))
    return hits


def inspect_file(path, origins):
    """Extra (points, reasons) from what is inside a file that is not from a package."""
    points, why = 0, []
    with open(path, "rb", opener=opener) as f:
        head = f.read(1 << 20)
        if head[:4] == b"\x7fELF":
            f.seek(max(0, os.fstat(f.fileno()).st_size - 4096))
            if b"UPX!" in head[:4096] or b"UPX!" in f.read():
                points += 20
                why.append("packed with UPX, which hides what is inside")
        elif set(origins) & (PERSIST | {"running", "setuid"}) or path.startswith(TEMP_DIRS):
            hits = risky_lines(head)
            if hits:
                points += max(hits.values()) // 2
                why.append("contains a command that " + ", ".join(sorted(hits)))
        try:
            flags = struct.unpack("=I", fcntl.ioctl(f, 0x80086601, b"\0" * 8)[:4])[0]  # the attributes that chattr sets
            if flags & 0x10:
                points += 15
                why.append("locked so that it cannot be deleted")
        except OSError:
            pass  # Not every file system has them.
    return points, why


def from_conda(path):
    """True if conda installed this file and it is unchanged. Conda brings its own copies of system programs."""
    folder = os.path.dirname(path)
    while len(folder) > 1:
        if folder not in S.conda:
            S.conda[folder] = known = {}
            for name in glob.glob(glob.escape(folder) + "/conda-meta/*.json") + glob.glob(glob.escape(folder) + "/info/paths.json"):
                try:
                    data = json.loads(read(name, 64 << 20))
                    for p in data.get("paths_data", data)["paths"]:
                        known[p["_path"]] = {p.get("sha256"), p.get("sha256_in_prefix")}
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    pass
        if S.conda[folder]:
            return file_hash(path) in S.conda[folder].get(os.path.relpath(path, folder), ())
        folder = os.path.dirname(folder)
    return False


def rank_files():
    if status_of("File search") != "OK":
        partial("the file list is incomplete, see File search")
    owned = S.owned or set()
    cut = S.now - ARGS.recent_days * 86400
    rows, skipped = [], 0
    reported = {r["file"] for r in S.evidence.get("Package check", [])}
    own_script = None if ARGS.disk else os.path.realpath(__file__)
    for path, origins in S.candidates.items():
        try:
            info = os.stat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or path == own_script:
            continue
        if not looks_runnable(path, info) and "pam" not in origins:
            continue  # A data file that a service or command line mentions.
        packaged = real(path) in owned if S.owned is not None else None
        recent = max(info.st_mtime, info.st_ctime) > cut
        score, why = score_file(path, origins, packaged, recent, info.st_uid == 0)
        if packaged:
            skipped += 1
            # It runs or starts by itself, so do not trust the package name alone.
            try:
                if real(path) not in reported and real(path) not in S.diverted and same_as_package(path) is False:
                    finding(85, "Package", "Running or auto-starting program was changed: " + os.path.basename(path), path,
                            "It no longer matches the package that installed it")
            except OSError as e:
                partial("%s: %s" % (path, e.strerror))
            continue
        try:
            if score >= 30 and from_conda(path):
                score, why = score_file(path, origins, packaged, recent, info.st_uid == 0, conda=True)
            points, more = inspect_file(path, origins)
            score, why = min(100, score + points), why + more
            if score >= 30 and info.st_size < 1 << 20 and plain_hash(path) in OWN_FILES:
                continue
        except OSError:
            pass  # Counted below, when hashing fails too.
        rows.append({"path": path, "sha256": "", "size": info.st_size, "owner": user_name(info.st_uid), "modified": when(info.st_mtime),
                     "changed": info.st_ctime, "origins": sorted(origins), "score": score, "reasons": why, "vt": "", "vt_link": ""})
    rows.sort(key=lambda r: -r["score"])
    log("%d files belong to packages and were set aside, %d did not" % (skipped, len(rows)))
    if len(rows) > ARGS.max_files:
        partial("hashed the top %d of %d files; raise --max-files" % (ARGS.max_files, len(rows)))
    others = [k for k in ("md5", "sha1") if S.iocs and any(len(h) == {"md5": 32, "sha1": 40}[k] for h in S.iocs["hash"])]

    def add_hash(row):
        try:
            row["sha256"] = file_hash(row["path"])
            for kind in others:
                row[kind] = file_hash(row["path"], kind)
        except OSError:
            return 1
        return 0
    bad = sum(filter(None, parallel(add_hash, rows[:ARGS.max_files])))
    if bad:
        partial("%d files could not be hashed" % bad)
    return rows


def get_web_files():
    """Backdoors in the folders of a web server."""
    rule = re.compile(r"\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|create_function)\s*\(\s*@?\s*"
                      r"(base64_decode|gzinflate|str_rot13|gzuncompress|\$_(GET|POST|REQUEST|COOKIE|SERVER)|\$\{)|Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.", re.I)
    folders = [f for f in ("/var/www", "/srv/http", "/srv/www", "/usr/share/nginx/html", "/usr/local/www") if os.path.isdir(f)]
    if not folders:
        raise NotNeeded("no web server folder")
    for folder in folders:
        for base, _, names in os.walk(folder):
            for name in names:
                path = os.path.join(base, name)
                if not re.search(r"\.(php\d?|phtml|phar|jsp|jspx|cgi|pl|py)$", name, re.I) or not os.path.isfile(path):
                    continue
                try:
                    body = read(path, 2 << 20)
                except OSError as e:
                    partial("%s: %s" % (path, e.strerror))
                    continue
                found = next((m for piece in pieces(body, 60000, 400, 40) for m in [rule.search(piece)] if m), None)
                if found:
                    finding(80, "Web file", "Web page runs commands sent by a visitor", "%s: %s" % (path, found.group(0)[:200]), "This is how web shells work. Confirm you wrote it")
                    file_event(path, "web page changed")
                yield {"file": path, "suspicious": bool(found)}


# ---------------------------------------------------------------- browsers and containers
CHROME_FOLDERS = ["google-chrome", "google-chrome-beta", "chromium", "BraveSoftware/Brave-Browser", "microsoft-edge", "vivaldi", "opera"]
FIREFOX_FOLDERS = [".mozilla/firefox", ".config/mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox",
                   ".librewolf", ".zen", ".thunderbird"]
# How Chrome says an extension got there. 1 is the normal way, 5 and 10 are part of the browser.
CHROME_ORIGINS = {2: "added by another program", 3: "added by another program", 4: "loaded from a folder in developer mode", 6: "added by another program",
                  7: "forced by a policy", 8: "loaded from the command line", 9: "forced by a policy"}


def chrome_extensions(user, folders):
    """Extensions of Chrome and its relatives. Those that did not come from the browser's own store are reported."""
    for path in [p for f in folders for name in ("Preferences", "Secure Preferences") for p in glob.glob("%s/*/%s" % (glob.escape(f), name))]:
        try:
            settings = part(json.loads(read(path, 64 << 20)), dict).get("extensions")
        except (OSError, ValueError) as e:
            partial("%s: %s" % (path, e))
            continue
        for key, x in part(part(settings, dict).get("settings"), dict).items():
            x = part(x, dict)
            manifest, origin = part(x.get("manifest"), dict), part(x.get("location"), int)
            if origin in (5, 10) or not (manifest or x.get("path")):
                continue
            name = str(manifest.get("name") or key)
            if origin in CHROME_ORIGINS:
                finding(50, "Browser", "Browser extension was %s: %s" % (CHROME_ORIGINS[origin], name), "%s | %s" % (key, x.get("path", "")),
                        "User %s. Extensions like this skip the store's checks. Confirm you added it" % user)
            yield {"user": user, "browser": path, "id": key, "name": name, "origin": CHROME_ORIGINS.get(origin, "store"),
                   "rights": [str(r) for r in part(manifest.get("permissions"), list) + part(manifest.get("host_permissions"), list)]}


def firefox_extensions(user, folders):
    """The same for Firefox and its relatives."""
    for path in [p for f in folders for p in glob.glob("%s/*/extensions.json" % glob.escape(f))]:
        try:
            addons = part(json.loads(read(path, 64 << 20)), dict).get("addons")
        except (OSError, ValueError) as e:
            partial("%s: %s" % (path, e))
            continue
        for x in part(addons, list):
            x = part(x, dict)
            place, where = str(x.get("location")), str(x.get("path") or "")
            if x.get("type") != "extension" or place.startswith(("app-builtin", "app-system")) or where.startswith(("/usr/share/", "/usr/lib")):
                continue
            name, installed = str(part(x.get("defaultLocale"), dict).get("name") or x.get("id")), x.get("installDate")
            odd = "not signed by Mozilla" if x.get("signedState", 0) not in (1, 2, 3, 4) else "added by another program" if x.get("foreignInstall") else ""
            if odd:
                finding(50, "Browser", "Browser extension is %s: %s" % (odd, name), "%s | %s" % (x.get("id"), where), "User %s. Confirm you added it" % user)
            if isinstance(installed, (int, float)) and 0 < installed < 1 << 50:
                event(installed / 1000.0, "browser extension installed", "%s (%s)" % (name, user))
            yield {"user": user, "browser": path, "id": str(x.get("id")), "name": name, "origin": odd or "store",
                   "rights": [str(r) for r in part(part(x.get("userPermissions"), dict).get("permissions"), list)]}


def get_browser_extensions():
    """Extensions can read every page, password and cookie."""
    for user, _, home in homes():
        folders = [os.path.join(home, ".config", f) for f in CHROME_FOLDERS] + [os.path.join(home, "snap/chromium/common/chromium")]
        plain_home = glob.escape(home)
        folders += [f for name in ("google-chrome", "chromium", "BraveSoftware/Brave-Browser") for f in glob.glob(plain_home + "/.var/app/*/config/" + name)]
        for row in chrome_extensions(user, folders):
            yield row
        for row in firefox_extensions(user, [os.path.join(home, f) for f in FIREFOX_FOLDERS]):
            yield row
        for path in glob.glob(plain_home + "/.config/*/NativeMessagingHosts/*.json") + glob.glob(plain_home + "/.config/*/*/NativeMessagingHosts/*.json"):
            try:
                candidate(str(json.loads(read(path)).get("path", "")), "startup")
            except (OSError, ValueError, AttributeError):
                pass
    for path in expand(["/etc/opt/*/policies/managed/*.json", "/etc/chromium*/policies/managed/*.json", "/etc/brave/policies/managed/*.json",
                        "/etc/firefox/policies/policies.json", "/usr/lib/firefox*/distribution/policies.json"]):
        body = content(path)
        if re.search(r"ExtensionInstallForcelist|force_installed|\"Install\"\s*:", body):
            finding(50, "Browser", "A policy forces an extension into the browser", path, "Normal on a company PC, unusual at home")
        yield {"user": "", "browser": path, "id": "", "name": "policy", "origin": "policy", "rights": []}


def get_containers():
    """Docker containers that could take over this PC."""
    folders = glob.glob("/var/lib/docker/containers/*/config.v2.json")
    if not folders:
        raise NotNeeded("no Docker containers")
    for path in folders:
        try:
            config = part(json.loads(read(path)), dict)
            host = part(json.loads(read(os.path.join(os.path.dirname(path), "hostconfig.json"))), dict)
        except (OSError, ValueError) as e:
            partial("%s: %s" % (path, e))
            continue
        name, image = str(config.get("Name", "?")).lstrip("/"), str(part(config.get("Config"), dict).get("Image", "?"))
        shared = [str(b).split(":")[0] for b in part(host.get("Binds"), list)] + [str(part(m, dict).get("Source", "")) for m in part(host.get("Mounts"), list)]
        risks = ["runs with full rights (privileged)"] if host.get("Privileged") else []
        risks += ["can change %s on this PC" % s for s in shared if s in ("/", "/etc", "/root", "/home", "/boot", "/var/run/docker.sock", "/run/docker.sock")]
        risks += ["sees every program on this PC"] if host.get("PidMode") == "host" else []
        if risks:
            finding(50, "Container", "Container can take over this PC: " + name, image, "It " + ", ".join(risks) + ". Confirm you set it up that way")
        command = " ".join([str(config.get("Path", ""))] + [str(a) for a in part(config.get("Args"), list)])
        check_command(command, "Container", name)
        yield {"name": name, "image": image, "command": command, "risks": risks, "created": config.get("Created", ""),
               "restart": part(host.get("RestartPolicy"), dict).get("Name", "")}


# ---------------------------------------------------------------- your own indicators
def load_iocs(path):
    """Read indicators, one per line: a hash, IP address, network, domain, web address, or name:FILENAME.
    Anything after a ; or , is a note. Tables from OTX and similar sites work too."""
    iocs, bad = {"hash": {}, "ip": {}, "net": [], "domain": {}, "url": {}, "name": {}}, 0
    files = sorted(p for p in glob.glob(path + "/**", recursive=True) if os.path.isfile(p)) if os.path.isdir(path) else [path]
    for file_name in files:
        for line in read(file_name, 256 << 20).splitlines():
            line = line.strip().lstrip("\ufeff")
            if not line or line.startswith(("#", "//")):
                continue
            cells = [c.strip().strip("\"'") for c in re.split(r"[;,\t]", line)]
            for i, cell in enumerate(cells):
                kind, value = classify(cell)
                if kind:
                    note = "; ".join(c for j, c in enumerate(cells) if j != i and c)[:200] or os.path.basename(file_name)
                    if kind == "net":
                        iocs["net"].append((value, note))
                    else:
                        iocs[kind][value] = note
                    break
            else:
                bad += 1
    iocs["phrase"] = {name: note for name, note in iocs["name"].items() if re.search(r"[\s\"'=|&()<>]", name)}  # not one word in a command
    return iocs, bad


def classify(value):
    """(kind, clean value) of one indicator, or (None, None)."""
    v = value.strip().lower().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("hxxp", "http")
    if re.match(r"([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})$", v):
        return "hash", v
    if v.startswith("name:") and v[5:].strip():
        return "name", re.split(r"[\\/]", v[5:].strip())[-1]
    v = re.sub(r"^(\d+(?:\.\d+){3}):\d+$", r"\1", v)  # leave out the port
    try:
        net = ipaddress.ip_network(v, strict=False)
        if net.is_loopback or net.is_unspecified or net.num_addresses > 1 << 24 and net.version == 4:
            return None, None  # This would match everything.
        return ("ip", str(net.network_address)) if net.num_addresses == 1 else ("net", net)
    except ValueError:
        pass
    m = re.match(r"\w+://([^/:?#\s]+)(\S*)", v)
    if m and len(m.group(2)) > 1:
        return "url", m.group(1) + m.group(2)
    v = m.group(1) if m else v
    if re.match(r"([a-z0-9_]([a-z0-9_\-]*[a-z0-9])?\.)+[a-z][a-z0-9\-]+$", v):
        return "domain", v
    return None, None


def ioc_hits(value):
    """Which of your indicators appear in a piece of text."""
    if not S.iocs:
        return []
    value, hits = value.lower(), {}
    for word in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])|(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", value):
        try:
            address = ipaddress.ip_address(word)
        except ValueError:
            continue
        if str(address) in S.iocs["ip"]:
            hits[word] = S.iocs["ip"][str(address)]
        for net, note in S.iocs["net"]:
            if address.version == net.version and address in net:
                hits[word] = note
    for word in re.findall(r"(?<![\w\-])(?:[\w\-]{1,63}\.){1,127}[a-z][\w\-]{1,62}", value):
        parts = word.split(".")
        for i in range(len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in S.iocs["domain"]:
                hits[parent] = S.iocs["domain"][parent]
    for word in re.findall(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b", value):
        if word in S.iocs["hash"]:
            hits[word] = S.iocs["hash"][word]
    if S.iocs["name"]:
        for word in re.findall(r"[^\s\\/\"'=;|&()<>]+", value):
            if word in S.iocs["name"]:
                hits[word] = S.iocs["name"][word]
        for name, note in S.iocs.get("phrase", {}).items():
            if name in value and re.search(r"(?:^|[\\/\s\"'=])" + re.escape(name) + r"(?![\w.\-])", value):
                hits[name] = note
    for url, note in S.iocs["url"].items():
        if url in value:
            hits[url] = note
    return ["%s (%s)" % kv for kv in sorted(hits.items())]


def match_iocs():
    """Compare everything that was collected with your own list."""
    if not ARGS.iocs:
        raise NotNeeded("add --iocs FILE to use your own list")
    counts, told = {k: len(v) for k, v in S.iocs.items() if v and k != "phrase"}, set()
    if S.ioc_lines_skipped:
        partial("%d lines of your list were not understood" % S.ioc_lines_skipped)
    if not counts:
        raise RuntimeError("no indicators recognised in %s" % ARGS.iocs)
    log("comparing with " + ", ".join("%d %s" % (n, k) for k, n in sorted(counts.items())))
    for name, items in S.evidence.items():
        for item in items:
            if name in ("Shell history", "Command history", "Your indicators"):
                continue
            words = " \n".join(str(v) for v in flatten(item))
            hits = ioc_hits(words)
            if hits:
                target = item.get("path") or item.get("command") or item.get("line") or item.get("file") or item.get("remote") or words[:300]
                if name == "Network":
                    target = "%s:%s | %s" % (item["remote"], item["remote_port"], item["exe"] or item["process"])
                if (str(target), tuple(hits)) in told:
                    continue  # Another check saw the same file.
                told.add((str(target), tuple(hits)))
                finding(95, "Your indicators", "On your indicator list (%s)" % name.lower(), str(target), "; ".join(hits))
                yield {"check": name, "target": str(target), "indicators": hits}


def flatten(value):
    if isinstance(value, dict):
        value = value.values()
    elif not isinstance(value, (list, set, tuple)):
        return [value]
    return [x for v in value for x in flatten(v)]


# ---------------------------------------------------------------- VirusTotal and THOR
def vt_report(sha256, key):
    request = urllib.request.Request("https://www.virustotal.com/api/v3/files/" + sha256, headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            stats = json.loads(answer.read().decode())["data"]["attributes"]["last_analysis_stats"]
        return {"state": "FOUND", "malicious": stats["malicious"],
                "total": sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))}
    except urllib.error.HTTPError as e:
        return {"state": {404: "NOT_FOUND", 429: "LIMIT", 401: "BAD_KEY", 403: "BAD_KEY"}.get(e.code, "ERROR"), "message": str(e)}
    except (OSError, ValueError, KeyError) as e:
        return {"state": "ERROR", "message": str(e)}


def apply_vt(rows, result):
    for r in rows:
        if result["state"] == "NOT_FOUND":
            r["vt"] = "not known"
            continue
        r["vt"] = "%d/%d" % (result["malicious"], result["total"])
        r["vt_link"] = "https://www.virustotal.com/gui/file/" + r["sha256"]
        if result["malicious"] >= 5:
            r["score"] = max(95, r["score"])
        elif result["malicious"]:
            r["score"] = min(100, r["score"] + 25)
        if result["malicious"]:
            r["reasons"].append("VirusTotal: %d engines say malicious" % result["malicious"])


def saved_key():
    try:
        with open(KEY_FILE) as f:
            return f.read(500).strip()
    except (OSError, ValueError):
        return ""


def virustotal():
    key = S.vt_key
    if ARGS.max_vt == 0:
        raise NotNeeded("turned off")
    if not key:
        raise Skip("needs a key, see the top of the script")
    groups = {}
    for r in S.evidence.get("File ranking", []):
        if r["sha256"] and (r["score"] >= 30 or set(r["origins"]) - {"found"}):
            groups.setdefault(r["sha256"], []).append(r)
    path = os.path.join(ARGS.output, "vt-cache.json")
    today, cache = time.strftime("%Y-%m-%d", time.gmtime()), {"day": "", "used": 0, "entries": {}}
    oldest = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 7 * 86400))
    try:
        cache.update(json.loads(read(path, 64 << 20)))
    except FileNotFoundError:
        pass
    except ValueError:
        partial("the VirusTotal cache was damaged and was rebuilt")
    if cache["day"] != today:
        cache.update(day=today, used=0)
    new = sum(1 for sha in groups if cache["entries"].get(sha, {"day": ""})["day"] < oldest)
    new = min(new, ARGS.max_vt, max(0, ARGS.vt_per_day - cache["used"]))
    if new > 1:
        log("asking VirusTotal about %d files, this takes about %d min" % (new, 1 + new * (60 / ARGS.vt_per_minute + 0.5) // 60))
    asked = errors = left = 0
    stop, last = "", 0
    for sha, rows in sorted(groups.items(), key=lambda kv: -max(r["score"] for r in kv[1])):
        hit = cache["entries"].get(sha)
        if not hit or hit["day"] < oldest:
            if not stop and asked >= ARGS.max_vt:
                stop = "reached --max-vt (%d)" % ARGS.max_vt
            if not stop and cache["used"] >= ARGS.vt_per_day:
                stop = "daily limit of %d reached" % ARGS.vt_per_day
            if stop:
                left += 1
                continue
            progress("VirusTotal: file %d of %d" % (asked + 1, new))
            time.sleep(max(0, last + 60.0 / ARGS.vt_per_minute + 0.5 - time.time()) if last else 0)
            last = time.time()
            hit = vt_report(sha, key)
            asked += 1
            cache["used"] += 1
            save_json(path, cache)  # Failed lookups use up the daily limit too.
            if hit["state"] not in ("FOUND", "NOT_FOUND"):
                left += 1
                errors += 1
                if hit["state"] == "BAD_KEY":
                    stop = "VirusTotal rejected the API key"
                elif hit["state"] == "LIMIT":
                    stop = "VirusTotal rate limit reached"
                elif errors >= 5:
                    stop = "too many errors, last: " + hit["message"]
                continue
            hit["day"] = today
            cache["entries"][sha] = hit
            save_json(path, cache)
        apply_vt(rows, hit)
        yield {"sha256": sha, "state": hit["state"], "malicious": hit.get("malicious", 0), "total": hit.get("total", 0)}
    if left:
        message = "%d of %d hashes were NOT looked up: %s" % (left, len(groups), stop or "%d errors" % errors)
        if left == len(groups):
            raise RuntimeError(message)
        partial(message)


def matches_package(path):
    """True when a file, or the archive it is inside, is exactly what its package installed."""
    while len(path) > 1 and not os.path.lexists(path):
        path = os.path.dirname(path)
    path = real(path)
    try:
        return path in S.checksums and os.path.isfile(path) and file_hash(path, "md5") == S.checksums[path]
    except OSError:
        return False


def thor_results(path):
    known = 0
    with open(path, "rb") as f:
        for line in f:
            try:
                row = json.loads(text(line))
            except ValueError:
                partial("unreadable line in the THOR results")
                continue
            level = row.get("meta", {}).get("level")
            if row.get("type") != "THOR assessment" or level not in ("Alert", "Warning"):
                continue
            subject = row.get("subject") or {}
            target = str(subject.get("path") or subject.get("command") or subject.get("line") or subject.get("name") or subject.get("type") or "?")
            reasons = "; ".join(str(r.get("summary", "")) for r in row.get("reasons") or [])
            packaged = subject.get("type") == "file" and matches_package(target)
            if packaged:
                known += 1  # Security tools shipped by the distribution, for example.
            else:
                score = max(80, row.get("score", 80)) if level == "Alert" else min(79, max(50, row.get("score", 50)))
                finding(score, "THOR", row.get("message", "THOR " + level), target, reasons)
            yield {"level": level, "score": row.get("score"), "target": target, "reasons": reasons, "matches_package": packaged}
    if known:
        finding(30, "THOR", "%d hits set aside: unchanged package files" % known, "evidence/thor.json",
                "These files are exactly what their packages installed, such as Metasploit or Exploit-DB")


def last_line(path):
    with open(path, "rb") as f:
        f.seek(max(0, os.path.getsize(path) - 4096))
        lines = [line.strip() for line in re.split(r"[\r\n]+", text(f.read())) if line.strip()]
    return lines[-1] if lines else "starting"


def run_thor():
    if not ARGS.thor:
        raise NotNeeded("add --thor to run it")
    exe = os.path.join(ARGS.thor_dir, "thor-lite-linux-64")
    if not os.path.isfile(exe):
        raise RuntimeError("not found: " + exe)
    out = os.path.join(S.evidence_dir, "thor")
    os.mkdir(out, 0o700)
    console = os.path.join(out, "console.txt")
    log("THOR is running, this can take hours. Ctrl-C stops only THOR. All of its output: " + console)
    with open(console, "wb") as f:
        start = time.time()
        thor = subprocess.Popen([exe, "-e", out, "--no-tui", "--no-color"] + ARGS.thor_args.split(),
                                cwd=ARGS.thor_dir, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)
        try:
            while thor.poll() is None:
                progress("THOR is working, %d min so far: %s" % ((time.time() - start) / 60, last_line(console)))
                with contextlib.suppress(subprocess.TimeoutExpired):
                    thor.wait(timeout=2)
        except BaseException:  # Such as Ctrl-C
            thor.kill()
            thor.wait()
            raise
        code = thor.returncode
    if code != 0 or "Thor Scan finished" not in read(console, 1 << 30):
        partial("THOR stopped early (exit code %d), see console.txt" % code)
    results = glob.glob(os.path.join(out, "*.jsonl"))
    if not results:
        raise RuntimeError("THOR wrote no results (exit code %d), see %s" % (code, console))
    for path in results:
        for item in thor_results(path):
            yield item


# ---------------------------------------------------------------- baseline and reviewed findings
def snapshot():
    """Section -> (check it depends on, score for new items, keys)."""
    def rows(name):
        return S.evidence.get(name, [])
    if S.windows:
        return S.windows.snapshot()
    return {
        "Services": ("Services", 50, ["%s | %s" % (r["unit"], " ; ".join(r["commands"])) for r in rows("Services") if not r["unit"].startswith("/run/")]),
        "Cron jobs": ("Cron jobs", 60, ["%s | %s" % (r["file"], r["line"]) for r in rows("Cron jobs")]),
        "Startup files": ("Startup files", 50, ["%s | %s" % (r["file"], r["sha256"]) for r in rows("Startup files")]),
        "Other autostart places": ("Other autostart places", 50, ["%s | %s" % (r["file"], r["detail"]) for r in rows("Other autostart places")
                                                                 if not r["file"].startswith(("/run/", "/proc/"))]),
        "Sign-in modules": ("Sign-in modules", 70, ["%s | %s" % (r["file"], r["line"]) for r in rows("Sign-in modules")]),
        "Accounts": ("Accounts", 80, ["%s | %s | %s" % (r["type"], r["name"], r["detail"]) for r in rows("Accounts")]),
        "SSH keys and settings": ("SSH", 80, ["%s | %s" % (r["file"], r["key"]) for r in rows("SSH")]),
        "Kernel modules": ("Kernel modules", 30, [r["name"] for r in rows("Kernel modules")]),
        "Hosts file": ("Hosts file", 50, [r["entry"] for r in rows("Hosts file")]),
        "Listening ports": ("Network", 30, ["%s %d | %s" % (r["protocol"], r["local_port"], r["process"]) for r in rows("Network")
                                            if r["state"] == "listen" and r["local_port"] < 32768 and not r["container"]]),
        "Files with special rights": ("File search", 60, ["%s | %s | %s" % (r["file"], r["owner"], r["mode"]) for r in rows("File search") if r["kind"] == "special rights"]),
        "Auto-starting files outside packages": ("File ranking", 50, ["%s | %s" % (r["path"], r["sha256"]) for r in rows("File ranking") if PERSIST & set(r["origins"])]),
        "Browser extensions": ("Browser extensions", 40, ["%s | %s | %s" % (r["user"], r["id"], r["name"]) for r in rows("Browser extensions")]),
        "Containers": ("Containers", 40, ["%s | %s | %s" % (r["name"], r["image"], r["command"]) for r in rows("Containers")]),
    }


def compare(old, new):
    """Pure function. A failed check is never read as 'everything was removed'."""
    usable = ("OK", "PARTIAL")
    for name, now in new.items():
        before = old.get(name)
        if before and before["status"] == now["status"] == "NOT RUN":
            continue
        if not before or before["status"] not in usable or now["status"] not in usable:
            yield {"section": name, "change": "Not compared", "item": "check was %s before, %s now" % (before["status"] if before else "missing", now["status"])}
            continue
        for k in sorted(set(now["keys"]) - set(before["keys"])):
            yield {"section": name, "change": "Added", "item": k}
        if now["status"] == "OK":
            for k in sorted(set(before["keys"]) - set(now["keys"])):
                yield {"section": name, "change": "Removed", "item": k}


def snapshot_status(name):
    """A check with nothing to look at, such as Docker on a PC without it, counts as an empty list."""
    row = next((c for c in S.coverage if c["check"] == name), None)
    if row and row["status"] == "SKIPPED" and not row["gap"]:
        return "NOT RUN" if ARGS.disk and "running system" in row["detail"] else "OK"
    return row["status"] if row else "MISSING"


def store(kind):
    """One file per computer, so the same USB stick can serve several."""
    return os.path.join(ARGS.output, "%s-%s%s.json" % (kind, "windows-" if S.windows else "", re.sub(r"[^\w.\-]", "_", S.host)))


def baseline():
    path = store("baseline")
    parts = snapshot()
    now = {n: {"status": snapshot_status(c), "keys": sorted(set(k))} for n, (c, _, k) in parts.items()}
    record = {"version": 2, "created": when(time.time()), "root": os.geteuid() == 0, "disk": bool(ARGS.disk), "sections": now}
    save_json(os.path.join(S.run_dir, "snapshot.json"), record)
    if not os.path.exists(path):
        save_json(path, record)
        S.baseline_note = "This run was saved as the first baseline. It is only as trustworthy as the machine was today."
        return
    old = json.loads(read(path, 256 << 20))
    S.baseline_note = "Compared with the baseline from %s." % old["created"]
    if old.get("version", 1) < 2:
        S.baseline_note += " An older version made it, so areas it did not cover are not compared. Run --accept to renew it."
        for name in ("Files with special rights", "Auto-starting files outside packages"):
            old["sections"].pop(name, None)  # These now list more than they used to.
    if old["root"] != record["root"] or old.get("disk", False) != record["disk"]:
        partial("the two runs were not made the same way, so differences may be false")
    added = {}
    for c in compare(old["sections"], now):
        if c["change"] == "Added":
            added.setdefault(c["section"], []).append(c["item"])
        elif c["change"] == "Not compared" and old["sections"].get(c["section"], {}).get("status", "NOT RUN") != "NOT RUN":
            partial(c["section"] + " not compared")
        yield c
    for name, items in added.items():
        finding(parts[name][1], "Changed since baseline", "%d new: %s" % (len(items), name), "\n".join(items[:5]),
                "Full list under Changes. Expected after installs and updates")
    if ARGS.update_baseline:
        shutil.copyfile(path, os.path.join(S.run_dir, "previous-baseline.json"))
        save_json(path, record)
        S.baseline_note += " The baseline was then replaced with this run."


def finding_id(f):
    """The same finding keeps its ID from run to run, unless the file behind it changes."""
    parts = (f["category"], re.sub(r" ?\(PID \d+\)|\b\d+ (?=folder|failed|hits|eBPF)", "", f["title"]), f["target"], f.get("sha256", ""))
    return hashlib.sha256("\0".join(parts).encode("utf-8", "backslashreplace")).hexdigest()[:24]


def set_reviewed_aside():
    """Findings you accepted earlier are still listed, but no longer counted. One that got worse comes back."""
    try:
        known = json.loads(read(store("reviewed"), 64 << 20))["findings"]
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError) as e:
        log("the list of reviewed findings could not be read: %s" % e, "WARN")
        return
    keep = []
    for f in S.findings:
        seen = known.get(f["id"])
        if seen and f["score"] <= seen["score"] + 4 and f["category"] != "Changed since baseline":
            S.reviewed.append(dict(f, reviewed=seen["when"]))
        else:
            keep.append(f)
    S.findings = keep


def accept_last_run():
    """Mark everything in the newest report as reviewed, and make that run the baseline."""
    pattern = "run-%s-*/report.json" % re.sub(r"[^\w.\-]", "_", S.host)
    runs = sorted(glob.glob(os.path.join(ARGS.output, pattern)), key=os.path.getmtime)
    if not runs:
        print("There is no finished run for %s in %s%s" % (S.host, ARGS.output, "" if ARGS.disk else ". For a mounted disk, add --disk as well"), file=sys.stderr)
        return 3
    result = json.loads(read(runs[-1], 256 << 20))
    try:
        known = json.loads(read(store("reviewed"), 64 << 20))["findings"]
    except (OSError, ValueError, KeyError):
        known = {}
    fresh = [f for f in result["findings"] if f["category"] != "Changed since baseline" and f.get("id")]
    for f in fresh:
        known[f["id"]] = {"title": f["title"], "score": f["score"], "when": when(time.time())}
    save_json(store("reviewed"), {"findings": known})
    snapshot_file = os.path.join(os.path.dirname(runs[-1]), "snapshot.json")
    if os.path.exists(snapshot_file):
        save_json(store("baseline"), json.loads(read(snapshot_file, 256 << 20)))
    print("Accepted %d findings of %s and the baseline from %s." % (len(fresh), S.host, result["finished"]))
    print("Later runs only count what is new or has got worse. To undo this, delete %s" % store("reviewed"))
    give_to_user(False)
    return 0


# ---------------------------------------------------------------- reports
STYLE = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2024;--mut:#5b6570;--line:#d9dee3;--high:#b42318;--med:#8a5a00;--low:#2c5f9e;--ok:#1f7a3d}
@media(prefers-color-scheme:dark){:root{--bg:#15181b;--fg:#e6e9ec;--mut:#9aa5b0;--line:#30363c;--high:#ff8a7a;--med:#f0b849;--low:#8fbcf0;--ok:#6fcf8e}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:24px;margin:0}h2{font-size:18px;margin:32px 0 8px}p{margin:4px 0}.mut{color:var(--mut)}
.verdict{border:1px solid var(--line);border-radius:8px;padding:16px;margin:16px 0}.verdict strong{font-size:18px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:6px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600}td.p{font-family:monospace;font-size:13px;word-break:break-all;white-space:pre-wrap;min-width:260px}
.High,.FAILED{color:var(--high);font-weight:600}.Medium,.PARTIAL,.SKIPPED{color:var(--med);font-weight:600}.Low{color:var(--low);font-weight:600}.OK{color:var(--ok);font-weight:600}
summary{cursor:pointer;margin:8px 0}
"""


def verdict():
    def count(number, one, many):
        return "%d %s" % (number, one if number == 1 else many)
    high = sum(f["severity"] == "High" for f in S.findings)
    medium = sum(f["severity"] == "Medium" for f in S.findings)
    gaps = sum(c["gap"] for c in S.coverage)
    if high:
        line = count(high, "high-severity finding needs review", "high-severity findings need review")
    elif medium:
        line = "No high-severity findings, %d medium to review" % medium
    else:
        line = "Nothing above low severity in the checks that completed"
    if S.reviewed:
        line += ". " + count(len(S.reviewed), "accepted earlier is not counted", "accepted earlier are not counted")
    cover = (count(gaps, "check was incomplete, so problems could have been missed.", "checks were incomplete, so problems could have been missed.") if gaps
             else "All requested checks completed. That does not prove the machine is clean.")
    return {"text": line, "coverage": cover, "high": high, "medium": medium, "gaps": gaps, "exit_code": 1 if high else 2 if gaps else 0}


def table(headers, rows, limit=300):
    """rows hold plain values, or (css class, value) pairs."""
    out = ['<div class="scroll"><table><tr>'] + ["<th>%s</th>" % html.escape(h) for h in headers] + ["</tr>"]
    for row in rows[:limit]:
        out.append("<tr>")
        for cell in row:
            css, value = cell if isinstance(cell, tuple) else ("", cell)
            value = html.escape(str(value))
            if css != "p":
                value = re.sub(r"([\\/])(?=\w)", r"\1<wbr>", value)  # Long paths may wrap there, or they push the other columns away.
            out.append("<td%s>%s</td>" % (' class="%s"' % css if css else "", value))
        out.append("</tr>")
    out.append("</table></div>")
    if len(rows) > limit:
        out.append('<p class="mut">Showing %d of %d. The rest are in the files next to this report.</p>' % (limit, len(rows)))
    return "".join(out)


def build_timeline():
    """Everything with a time, oldest first, without repeats."""
    since = S.now - ARGS.timeline_days * 86400
    for r in S.evidence.get("File ranking", []):
        if r["score"] >= 30:
            event(r["changed"], "suspicious file changed", "%s (score %d)" % (r["path"], r["score"]))
    ranked = {r["path"] for r in S.evidence.get("File ranking", [])}
    for p in S.evidence.get("Processes", []):
        if p["exe"] in ranked or p["exe"].endswith(" (deleted)"):
            event(p["epoch"], "program outside packages started", "%s (PID %d, %s)" % (p["exe"], p["pid"], p["user"]))
    rows = sorted({(int(t), what, " ".join(detail.split())) for t, what, detail in S.events if t and since <= t <= S.now + 86400})
    return [(when(t), what, detail) for t, what, detail in rows]


def by_folder(findings):
    """Low findings about files with the same score and reason become one line per folder. Otherwise one unpacked
    program with hundreds of files buries everything else."""
    groups = {}
    for f in findings:
        mark = "\\" if S.windows else "/"
        parts = f["target"].split(mark)
        depth = 6 if parts[1:2] in (["home"], ["Users"]) else 3 if S.windows else 4
        same = (mark.join(parts[:depth]), f["score"], f["reason"]) if f["category"] == "File" else id(f)
        groups.setdefault(same, []).append(f)
    for same, files in groups.items():
        if len(files) < 4:
            for f in files:
                yield f
            continue
        shown = [f["target"] for f in files[:8]]
        if len(files) > 8:
            shown.append("and %d more, listed in findings.csv" % (len(files) - 8))
        yield dict(files[0], title="%d files in %s" % (len(files), same[0]), target="\n".join(shown), sha256="")


def report(v, findings, timeline=()):
    system = (S.evidence.get("System") or [{}])[0]
    css = "High" if v["high"] else "Medium" if v["medium"] or v["gaps"] else "OK"
    order = {"FAILED": 0, "PARTIAL": 1, "SKIPPED": 2, "OK": 3}
    kind = "Windows" if S.windows else "Linux"
    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
           '<meta name="viewport" content="width=device-width, initial-scale=1"><title>%s triage report</title><style>' % kind, STYLE, "</style></head><body>",
           "<h1>%s triage report: %s</h1>" % (kind, html.escape(S.host)),
           '<p class="mut">%s</p>' % html.escape("%s  |  %s  |  %s %s  |  Secure Boot %s%s" % (
               when(time.time()), system.get("os", "?"), "build" if S.windows else "kernel", system.get("kernel", "?"), system.get("secure_boot", "?"),
               "  |  mounted disk, last used %s, times in UTC" % when(S.now) if ARGS.disk else "")),
           '<div class="verdict"><p><strong class="%s">%s</strong></p><p>%s</p></div>' % (css, html.escape(v["text"]), html.escape(v["coverage"])),
           "<h2>Findings</h2>"]
    if not findings:
        out.append("<p>None from the checks that completed.</p>")
    headers = ["Score", "Type", "Finding", "Where", "Why", "ATT&CK"]
    for level in ("High", "Medium", "Low"):
        these = [f for f in findings if f["severity"] == level]
        rows = [(f["score"], f["category"], f["title"], ("p", f["target"] + ("\nSHA256 " + f["sha256"] if f.get("sha256") else "")), f["reason"], f["attack"])
                for f in (by_folder(these) if level == "Low" else these)]
        if rows:
            out.append('<details%s><summary><span class="%s">%s</span> (%d)</summary>%s</details>' % (
                "" if level == "Low" else " open", level, level, len(these), table(headers, rows)))
    if S.reviewed:
        rows = [(f["score"], f["category"], f["title"], ("p", f["target"]), f["reviewed"]) for f in S.reviewed]
        out.append("<details><summary>Accepted earlier, not counted (%d)</summary>%s</details>" % (
            len(rows), table(["Score", "Type", "Finding", "Where", "Accepted"], rows)))
    steps = [(c, ADVICE[c]) for c in ADVICE if any(f["category"] == c and f["severity"] != "Low" for f in findings)]
    if steps:
        out.append("<h2>What to do next</h2><p>Keep this folder and copy it to another computer before you change anything.</p>" + table(["Type", "Next step"], steps))
    changes = S.evidence.get("Baseline") or []
    out.append("<h2>Changes</h2><p>%s</p>" % html.escape(S.baseline_note))
    if changes:
        out.append("<details><summary>Show changes (%d)</summary>%s</details>" % (
            len(changes), table(["Area", "Change", "Item"], [(c["section"], c["change"], ("p", redact(c["item"]))) for c in changes], 1000)))
    if timeline:
        out.append('<h2>Timeline</h2><p>The last %d days, newest first. File times are when the file last changed, which a program cannot fake easily.</p>'
                   "<details><summary>Show timeline (%d)</summary>%s</details>" % (
                       ARGS.timeline_days, len(timeline), table(["Time", "What", "Detail"], [(t, w, ("p", d)) for t, w, d in reversed(timeline)], 500)))
    looked = [r for r in S.evidence.get("File ranking", []) if r["vt"]]
    if looked:
        out.append("<h2>VirusTotal</h2><details><summary>Show results (%d)</summary>%s</details>" % (
            len(looked), table(["Engines", "File", "Link"], [(r["vt"], ("p", r["path"]), ("p", r["vt_link"])) for r in looked])))
    out += ["<h2>What was checked</h2>",
            table(["Check", "Result", "Items", "Seconds", "Notes"],
                  [(c["check"], (c["status"] if c["gap"] or c["status"] == "OK" else "mut", c["status"]), c["items"], c["seconds"], c["detail"])
                   for c in sorted(S.coverage, key=lambda c: (not c["gap"], order[c["status"]]))]),
            "<h2>Limits</h2><p>%s This folder can contain secrets from command lines and logs.</p></body></html>" % (S.windows.LIMITS if S.windows else LIMITS)]
    return "".join(out)


def csv_safe(value):
    value = str(value)
    return "'" + value if value[:1] in "=+-@\t\r" and value else value


def give_to_user(made_output):
    """sudo leaves files owned by root. Hand this run to the person who started it.

    Only our own files are touched, and links are never followed: the output
    folder belongs to that user, who could otherwise point it at /etc."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() != 0 or not uid or not gid:
        return
    uid, gid = int(uid), int(gid)

    def give(name, folder):
        info = os.stat(name, dir_fd=folder, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            os.chown(name, uid, gid, dir_fd=folder, follow_symlinks=False)
    try:
        output = os.open(ARGS.output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for name in os.listdir(output):
                if re.match(r"(vt-cache|(baseline|reviewed)-[\w.\-]+)\.json$", name):
                    give(name, output)
            if S.run_dir:
                run_name = os.path.basename(S.run_dir)
                for _, folders, files, fd in os.fwalk(run_name, topdown=False, follow_symlinks=False, dir_fd=output):
                    for name in files + folders:
                        give(name, fd)
                give(run_name, output)
            if made_output:
                os.fchown(output, uid, gid)
        finally:
            os.close(output)
    except OSError as e:  # USB sticks often cannot store owners.
        log("results still belong to root: %s" % e, "WARN")


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Linux triage. Run as root on the PC you want to check.")
    p.add_argument("--accept", action="store_true", help="mark the last report as reviewed, so later runs only count what is new")
    p.add_argument("--disk", metavar="FOLDER", help="check a mounted Linux or Windows disk instead of this PC")
    p.add_argument("--iocs", metavar="FILE", help="your own hashes, IP addresses and domains, one per line (a folder of lists works too)")
    p.add_argument("--output", default=os.path.join(HERE, "triage-linux"), help="where results and baselines are kept")
    p.add_argument("--thor", action="store_true", help="also run THOR Lite (can take hours)")
    p.add_argument("--thor-dir", default=os.path.join(HERE, "thor-linux"), help="folder with thor-lite-linux-64")
    p.add_argument("--thor-args", default="", help='extra THOR options, e.g. --thor-args="--deep"')
    p.add_argument("--update-baseline", action="store_true", help="replace the saved baseline with this run")
    p.add_argument("--no-root", action="store_true", help="run without root; many checks will be incomplete")
    p.add_argument("--event-days", type=int, default=14)
    p.add_argument("--recent-days", type=int, default=14)
    p.add_argument("--timeline-days", type=int, default=30)
    p.add_argument("--walk-minutes", type=int, default=15)
    p.add_argument("--pid-seconds", type=int, default=30)
    p.add_argument("--max-files", type=int, default=5000)
    p.add_argument("--max-vt", type=int, default=60, help="VirusTotal lookups per run, 0 turns it off")
    p.add_argument("--vt-per-minute", type=float, default=4)
    p.add_argument("--vt-per-day", type=int, default=500)
    return p.parse_args(argv)


def holds_windows(folder):
    """Windows ignores upper and lower case, so its folders can be written in any way."""
    for part in ("windows", "system32", "config", "system"):
        folder = next((os.path.join(folder, n) for n in os.listdir(folder) if n.lower() == part), None)
        if not folder or part != "system" and not os.path.isdir(folder):
            return False
    return True


def load_windows():
    """The checks for a Windows disk are in a file of their own next to this one."""
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("windows_disk", os.path.join(HERE, "windows-disk.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.t = sys.modules[__name__]
    for mine, theirs in ((ADVICE, module.ADVICE), (ATTACK, module.ATTACK)):
        mine.clear()
        mine.update(theirs)
    return module


def prepare_disk():
    """Check the --disk folder and find out whose disk it is and when it was last in use."""
    ARGS.disk = os.path.realpath(ARGS.disk)
    if ARGS.disk == "/" or not os.path.isdir(ARGS.disk):
        return "%s is not a mounted disk" % ARGS.disk
    if holds_windows(ARGS.disk):
        try:
            S.windows = load_windows()
        except OSError:
            return "This is a Windows disk. Put windows-disk.py next to linux-triage.py to check it"
    elif not os.path.isdir(os.path.join(ARGS.disk, "etc")):
        return "%s holds neither Linux nor Windows. Mount its main partition there first" % ARGS.disk
    if not ctypes and not hasattr(os, "chroot"):
        return "this Python cannot look into another disk"
    os.environ["TZ"] = "UTC"  # Its own time zone would shift some times and not others.
    time.tzset()
    flags = os.statvfs(ARGS.disk).f_flag
    if not flags & os.ST_RDONLY:
        log("%s is mounted writable. Mount it with -o ro to protect the evidence" % ARGS.disk, "WARN")
    S.root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    with contextlib.suppress(OSError, AttributeError):
        ctypes.CDLL("libgcc_s.so.1")  # Linux loads it when a thread ends. Do that now, or it would come from the disk.
    if S.windows:
        return S.windows.prepare()
    with on_disk():
        try:
            S.host = re.sub(r"[^\w.\-]", "_", read("/etc/hostname").split()[0])[:64]
        except (OSError, IndexError):
            S.host = "disk"
        stamps = [os.lstat(p).st_mtime for p in glob.glob("/var/log/*") + glob.glob("/var/log/journal/*/*") + glob.glob("/etc/*")]
        S.now = min(time.time(), max(stamps or [time.time()]))
    return None


LIMITS = ("A rootkit can hide things from any program that runs on the same system. If you suspect one, start another system and check this disk "
          "from there with --disk. The package check trusts the checksums stored on the disk itself.")


def check_linux():
    # Short-lived evidence first, because it disappears.
    check("Processes", get_processes, scope="live")
    check("Network", get_network, scope="live")
    check("Hidden processes", get_hidden_processes, scope="live")
    check("System", get_system)
    check("Kernel modules", get_kernel_modules, scope="live")
    check("Rootkit cross-checks", get_cross_checks, scope="live")
    check("Services", get_services)
    check("Cron jobs", get_cron)
    check("Startup files", get_startup)
    check("Other autostart places", get_autostart)
    check("Sign-in modules", get_pam)
    check("Accounts", get_accounts)
    check("SSH", get_ssh)
    check("Hosts file", get_hosts)
    check("Shell history", get_history)
    check("Sign-in logs", get_logs, scope="mixed")
    check("Package log", get_installs)
    check("Browser extensions", get_browser_extensions)
    check("Containers", get_containers)
    check("Web server files", get_web_files)
    check("Package check", get_packages, minutes=40)
    check("File search", find_files, minutes=ARGS.walk_minutes + 2)
    check("File ranking", rank_files, minutes=30)


def new_folder():
    """Make the folder for the results of this run."""
    for last in (False, False, True):
        path = os.path.join(ARGS.output, "run-%s-%s" % (re.sub(r"[^\w.\-]", "_", S.host), time.strftime("%Y%m%d-%H%M%S")))
        try:
            os.mkdir(path, 0o700)
            return path
        except FileExistsError:
            if last:
                raise
            time.sleep(1)  # Another run began in this second.


def main():
    global ARGS
    ARGS = parse_args()
    if not sys.platform.startswith("linux"):
        print("This script is for Linux.", file=sys.stderr)
        return 3
    if os.geteuid() != 0 and (ARGS.disk or not ARGS.no_root):
        print("Run this with sudo%s." % ("" if ARGS.disk else ", or add --no-root for an incomplete check"), file=sys.stderr)
        return 3
    # As root, never trust the caller's PATH.
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["LC_ALL"] = "C"
    os.umask(0o077)
    ARGS.output = os.path.abspath(ARGS.output)
    ARGS.thor_dir = os.path.abspath(ARGS.thor_dir)
    signal.signal(signal.SIGALRM, ring_bell)
    OWN_FILES.add(plain_hash(os.path.realpath(__file__)))
    S.vt_key = os.environ.get("VT_API_KEY") or saved_key()  # Now, because later / can be the disk that is checked.
    problem = prepare_disk() if ARGS.disk else None
    if problem:
        print(problem, file=sys.stderr)
        return 3
    if ARGS.accept:
        return accept_last_run()
    if ARGS.iocs:
        try:
            S.iocs, S.ioc_lines_skipped = load_iocs(ARGS.iocs)
        except OSError as e:
            print("Cannot read your indicators: %s" % e, file=sys.stderr)
            return 3
    try:
        made_output = not os.path.isdir(ARGS.output)
        os.makedirs(ARGS.output, 0o700, exist_ok=True)
        S.run_dir = new_folder()
        S.evidence_dir = os.path.join(S.run_dir, "evidence")
        os.mkdir(S.evidence_dir, 0o700)
        S.log_handle = open(os.path.join(S.run_dir, "triage.log"), "w", encoding="utf-8", errors="backslashreplace")
    except OSError as e:
        print("Cannot write to %s: %s" % (ARGS.output, e), file=sys.stderr)
        return 3
    log("Linux triage %s, output: %s" % (VERSION, S.run_dir))
    for name in [os.path.abspath(__file__)] + ([S.windows.__file__] if S.windows else []):
        log("SHA256 of %s: %s" % (os.path.basename(name), file_hash(name)))
    S.mounts = get_mounts()

    (S.windows.run_checks if S.windows else check_linux)()
    check("Your indicators", match_iocs, scope="results")
    check("VirusTotal", virustotal, minutes=None, scope="results")
    for r in S.evidence["File ranking"]:
        if r["score"] >= 30:
            finding(r["score"], "File", re.split(r"[\\/]" if S.windows else "/", r["path"])[-1], r["path"], "; ".join(r["reasons"]), sha256=r["sha256"])
    check("THOR", run_thor, minutes=None, scope="live")
    check("Baseline", baseline, scope="results")
    if status_of("File ranking") in ("OK", "PARTIAL"):  # VirusTotal changed some scores.
        save_json(os.path.join(S.evidence_dir, "file-ranking.json"), S.evidence["File ranking"])

    for f in S.findings:
        f["id"] = finding_id(f)
    set_reviewed_aside()
    findings = sorted(S.findings, key=lambda f: (-f["score"], f["category"], f["title"]))
    timeline = build_timeline()
    v = verdict()
    page = os.path.join(S.run_dir, "report.html")
    write_file(page, report(v, findings, timeline))
    save_json(os.path.join(S.run_dir, "report.json"), {
        "tool": "linux-triage " + VERSION, "computer": S.host, "disk": ARGS.disk or "", "finished": when(time.time()), "verdict": v,
        "coverage": S.coverage, "findings": findings, "accepted": S.reviewed})
    write_csv("findings.csv", ["severity", "score", "category", "title", "target", "reason", "attack"],
              [[f[k] for k in ("severity", "score", "category", "title", "target", "reason", "attack")] for f in findings])
    write_csv("timeline.csv", ["time", "what", "detail"], timeline)

    for f in [f for f in findings if f["severity"] != "Low"][:15]:
        log("%s (%d) %s: %s" % (f["severity"], f["score"], f["title"], f["target"].split("\n")[0][:160]), "ERROR" if f["severity"] == "High" else "WARN")
    log(v["text"], "ERROR" if v["high"] else "WARN" if v["medium"] else "OK")
    log(v["coverage"], "WARN" if v["gaps"] else "OK")
    log("Report: " + page)

    # Hash the evidence last, so later changes to it can be noticed.
    S.log_handle.close()
    S.log_handle = None
    lines = []
    for base, _, files in os.walk(S.run_dir):
        for name in sorted(files):
            path = os.path.join(base, name)
            lines.append("%s  %s" % (file_hash(path), os.path.relpath(path, S.run_dir)))
    manifest = os.path.join(S.run_dir, "manifest.sha256")
    write_file(manifest, "\n".join(lines) + "\n")
    log("Manifest SHA256 (note it down somewhere else): " + file_hash(manifest))
    give_to_user(made_output)
    return v["exit_code"]


def write_csv(name, headers, rows):
    with open(os.path.join(S.run_dir, name), "w", newline="", encoding="utf-8", errors="backslashreplace") as f:
        w = csv.writer(f)
        w.writerow(headers)
        for row in rows:
            w.writerow([csv_safe(x) for x in row])


if __name__ == "__main__":
    sys.exit(main())
