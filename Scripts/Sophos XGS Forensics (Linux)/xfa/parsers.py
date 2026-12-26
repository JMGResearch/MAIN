"""Readers for the section files written by xgs_collect.sh and xgs_disk.py. Every reader copes with
missing, cut-off or damaged input: a line that does not parse is skipped."""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

HEADER = re.compile(r"^==> (.*) <==$")


class Block(NamedTuple):
    """One file shown under a "==> path <==" header."""
    path: str
    line: int              # line number of the first content line
    lines: List[str]


def blocks(text: str) -> List[Block]:
    out: List[Block] = []
    cur: Optional[Block] = None
    for n, line in enumerate(text.split("\n"), 1):
        m = HEADER.match(line)
        if m:
            cur = Block(m.group(1), n + 1, [])
            out.append(cur)
        elif cur is not None:
            cur.lines.append(line)
    return out


def parts(text: str) -> Dict[str, List[str]]:
    """Output split by "--- title" lines."""
    out: Dict[str, List[str]] = {}
    cur: List[str] = out.setdefault("", [])
    for line in text.split("\n"):
        if line.startswith("--- "):
            cur = out.setdefault(line[4:].strip(), [])
        else:
            cur.append(line)
    return out


def kv(text: str) -> Dict[str, str]:
    """name=value lines"""
    out: Dict[str, str] = {}
    for line in text.split("\n"):
        k, sep, v = line.partition("=")
        if sep and re.match(r"^[\w ./-]+$", k):
            out.setdefault(k.strip(), v.strip())
    return out


def fields(line: str) -> Dict[str, str]:
    """`disk name=sda sectors=1 model=A B` -> dict; a value runs up to the next name=."""
    out: Dict[str, str] = {}
    for m in re.finditer(r"(\w+)=(.*?)(?=\s+\w+=|$)", line):
        out.setdefault(m.group(1), m.group(2).strip())
    return out


# ------------------------------------------------------------------ processes
class Proc(NamedTuple):
    pid: int
    ppid: int
    uid: str
    state: str
    start: int             # clock ticks after boot
    threads: str
    exe: str
    cwd: str
    root: str
    comm: str
    cmdline: str
    line: int

    @property
    def deleted(self) -> bool:
        return self.exe.endswith(" (deleted)")

    @property
    def exe_path(self) -> str:
        return self.exe[:-10] if self.deleted else self.exe

    def name(self) -> str:
        return self.cmdline.strip()[:160] or "[%s]" % self.comm


def processes(text: str) -> Dict[int, Proc]:
    out: Dict[int, Proc] = {}
    for n, line in enumerate(text.split("\n"), 1):
        c = line.split("\t")
        if len(c) < 11 or not c[0].isdigit():
            continue
        try:
            out[int(c[0])] = Proc(int(c[0]), int(c[1] or 0), c[2], c[3], int(c[4] or 0), c[5], c[6], c[7], c[8], c[9],
                                  "\t".join(c[10:]), n)
        except ValueError:
            continue
    return out


def ps_pids(text: str) -> Dict[int, int]:
    """PIDs of a ps listing (first number of each line) with their line numbers."""
    out: Dict[int, int] = {}
    for n, line in enumerate(text.split("\n"), 1):
        m = re.match(r"^\s*(\d+)\s", line)
        if m:
            out[int(m.group(1))] = n
    return out


class Fd(NamedTuple):
    pid: int
    fd: int
    target: str
    line: int


def fds(text: str) -> List[Fd]:
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        c = line.split("\t", 2)
        if len(c) == 3 and c[0].isdigit() and c[1].isdigit():
            out.append(Fd(int(c[0]), int(c[1]), c[2], n))
    return out


# ------------------------------------------------------------------ network
class Sock(NamedTuple):
    proto: str
    lip: str
    lport: int
    rip: str
    rport: int
    state: str
    uid: str
    inode: int
    line: int


TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
              "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def hex_ip(h: str) -> str:
    """Address as /proc/net prints it: 32-bit words in host (little-endian) byte order."""
    try:
        raw = bytes.fromhex(h)
    except ValueError:
        return h
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return h
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def proc_net(text: str) -> Dict[str, List]:
    """tcp, tcp6, udp, udp6, raw, raw6, icmp, icmp6 -> [Sock]; packet, unix -> [dict]"""
    out: Dict[str, List] = {}
    for b in blocks(text):
        name = b.path.rsplit("/", 1)[-1]
        rows = out.setdefault(name, [])
        for i, line in enumerate(b.lines):
            c = line.split()
            if name in ("tcp", "tcp6", "udp", "udp6", "raw", "raw6", "icmp", "icmp6"):
                if len(c) < 10 or not c[0].endswith(":") or ":" not in c[1]:
                    continue
                try:
                    (la, lp), (ra, rp) = c[1].split(":"), c[2].split(":")
                    st = TCP_STATES.get(c[3], c[3]) if name.startswith("tcp") else c[3]
                    rows.append(Sock(name, hex_ip(la), int(lp, 16), hex_ip(ra), int(rp, 16), st, c[7], int(c[9]), b.line + i))
                except ValueError:
                    continue
            elif name == "packet":
                if len(c) >= 9 and c[8].isdigit():
                    rows.append({"type": c[2], "proto": c[3], "iface": c[4], "inode": int(c[8]), "line": b.line + i})
            elif name == "unix":
                if len(c) >= 7 and c[0].endswith(":") and c[6].isdigit():
                    rows.append({"inode": int(c[6]), "path": c[7] if len(c) > 7 else "", "line": b.line + i})
    return out


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ------------------------------------------------------------------ kernel
class Module(NamedTuple):
    name: str
    size: int
    state: str
    flags: str
    line: int


def modules(text: str) -> Dict[str, Module]:
    out = {}
    for n, line in enumerate(text.split("\n"), 1):
        c = line.split()
        if len(c) >= 6 and c[1].isdigit():
            m = re.search(r"\(([A-Z]+)\)\s*$", line)
            out[c[0]] = Module(c[0], int(c[1]), c[4], m.group(1) if m else "", n)
    return out


# ------------------------------------------------------------------ files
class FileRec(NamedTuple):
    mode: int              # permission bits, -1 when unknown
    uid: str
    gid: str
    size: int
    mtime: int
    ctime: int
    ftype: str
    path: str
    line: int

    @property
    def regular(self) -> bool:
        return self.ftype.startswith("regular") or self.ftype == "?"


def file_line(line: str, n: int = 0) -> Optional[FileRec]:
    c = line.split("|", 7)
    if len(c) != 8:
        return None

    def num(s: str, base: int = 10) -> int:
        try:
            return int(s, base)
        except ValueError:
            return -1
    return FileRec(num(c[0], 8), c[1], c[2], num(c[3]), num(c[4]), num(c[5]), c[6], c[7], n)


def file_list(text: str) -> Iterator[FileRec]:
    for n, line in enumerate(text.split("\n"), 1):
        r = file_line(line, n)
        if r is not None:
            yield r


def hashes(text: str) -> Dict[str, Tuple[str, int]]:
    """path -> (hash, line) from sha256sum/md5sum/sha1sum output"""
    out = {}
    for n, line in enumerate(text.split("\n"), 1):
        m = re.match(r"^\\?([0-9a-f]{32,64})  (.*)$", line)
        if m:
            out[m.group(2)] = (m.group(1), n)
    return out


def file_types(text: str) -> Dict[str, Tuple[str, int]]:
    """path -> (elf | script:INTERPRETER | zip | class, line)"""
    out = {}
    for n, line in enumerate(text.split("\n"), 1):
        kind, sep, path = line.partition("\t")
        if sep:
            out[path] = (kind, n)
    return out


# ------------------------------------------------------------------ accounts and keys
class Key(NamedTuple):
    file: str
    kind: str
    fingerprint: str
    options: str
    comment: str
    line: int


KEY = re.compile(r"((?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.-]+)) (AAAA[A-Za-z0-9+/=]+)(?: +(.*))?")


def ssh_keys(text: str) -> List[Key]:
    out = []
    for b in blocks(text):
        for i, line in enumerate(b.lines):
            m = KEY.search(line)
            if not m:
                continue
            try:
                raw = base64.b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4))
            except (ValueError, binascii.Error):
                continue
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
            out.append(Key(b.path, m.group(1), fp, line[:m.start()].strip(), (m.group(3) or "").strip(), b.line + i))
    return out


class Account(NamedTuple):
    name: str
    uid: int
    gid: int
    home: str
    shell: str
    file: str
    line: int


def accounts(text: str) -> List[Account]:
    out = []
    for b in blocks(text):
        if not b.path.endswith("/passwd"):
            continue
        for i, line in enumerate(b.lines):
            c = line.split(":")
            if len(c) >= 7 and c[2].isdigit() and c[3].isdigit():
                out.append(Account(c[0], int(c[2]), int(c[3]), c[5], c[6], b.path, b.line + i))
    return out


# ------------------------------------------------------------------ firmware version
class Version(NamedTuple):
    major: int
    minor: int
    mr: int
    build: str
    text: str

    def short(self) -> str:
        return "%d.%d %s" % (self.major, self.minor, "MR%d" % self.mr if self.mr else "GA")


VERSION = re.compile(r"(?i)(?<![a-z])SFOS[ _:v-]*(\d{2})\.(\d{1,2})(?:\.(\d{1,2}))?(?:[ _.-]*(?:(MR)[ _-]?(\d{1,2})|(GA)|(EAP)[ _-]?(\d*)))?"
                     r"(?:[ _.,(-]*build[ _:.-]*(\d{1,4}))?")


def find_version(text: str) -> Optional[Version]:
    """The first SFOS version in the text, such as "SFOS 21.5.1 MR-1-Build261" or "SFOS 22.0 GA"."""
    best = None
    for m in VERSION.finditer(text):
        mr = int(m.group(5) or m.group(3) or 0)
        v = Version(int(m.group(1)), int(m.group(2)), mr, m.group(9) or "", m.group(0).strip(" -_(,"))
        if v.build:
            return v
        best = best or v
    return best


# ------------------------------------------------------------------ UEFI
def efi_load_option(data: bytes) -> Dict[str, str]:
    """Boot#### variable (4 bytes of attributes, then EFI_LOAD_OPTION): description and file path."""
    out = {"active": "", "description": "", "path": ""}
    if len(data) < 12:
        return out
    body = data[4:]
    out["active"] = "yes" if body[0] & 1 else "no"
    plen = int.from_bytes(body[4:6], "little")
    end = 6
    while end + 1 < len(body) and body[end:end + 2] != b"\0\0":
        end += 2
    out["description"] = body[6:end].decode("utf-16-le", "replace")
    p = body[end + 2:end + 2 + plen]
    names = []
    while len(p) >= 4:
        kind, sub, n = p[0], p[1], int.from_bytes(p[2:4], "little")
        if n < 4 or kind == 0x7F:
            break
        if kind == 4 and sub == 4:      # media device path: file path
            names.append(p[4:n].decode("utf-16-le", "replace").rstrip("\0"))
        elif kind == 5:                 # legacy BIOS boot
            names.append("legacy: " + p[8:n].split(b"\0")[0].decode("latin-1"))
        p = p[n:]
    out["path"] = "".join(names)
    return out


NVRAM_GUIDS = ("fff12b8d-7696-4c8b-a985-2747075b4f50", "00504624-8a59-4eeb-bd0f-6b36e96128e0")


def firmware_volumes(data: bytes) -> List[Dict[str, object]]:
    """UEFI firmware volumes in a flash image, each with its own hash. The volumes that hold UEFI
    variables change all the time and are marked."""
    out: List[Dict[str, object]] = []
    pos = 0
    while True:
        i = data.find(b"_FVH", pos)
        if i < 0:
            return out
        pos = i + 4
        start = i - 40
        if start < 0:
            continue
        size = int.from_bytes(data[start + 32:start + 40], "little")
        hlen = int.from_bytes(data[start + 48:start + 50], "little")
        if not 0x48 <= hlen <= 0x400 or size < hlen or start + size > len(data):
            continue
        g = data[start + 16:start + 32]
        guid = "%08x-%04x-%04x-%s-%s" % (int.from_bytes(g[0:4], "little"), int.from_bytes(g[4:6], "little"),
                                         int.from_bytes(g[6:8], "little"), g[8:10].hex(), g[10:].hex())
        out.append({"offset": start, "size": size, "guid": guid, "variables": guid in NVRAM_GUIDS,
                    "sha256": hashlib.sha256(data[start:start + size]).hexdigest()})
        pos = start + size
