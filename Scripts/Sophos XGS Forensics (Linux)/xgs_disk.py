#!/usr/bin/env python3
"""xgs_disk.py - makes the copy of a firewall's disk readable and searches what is not in any file.

xgs_forensic.sh runs this for you (as root, in a mount namespace of its own, so that the mounts
vanish when it ends). Steps:

  verify   compare the image files with the hashes the boot stick wrote down
  prepare  find the file systems, also those the partition table does not mention, mount them
           read-only, and build one tree that looks like the firewall
  search   look for indicators on the whole disk, and recover deleted programs and scripts
  pull     copy the files the checks find suspicious into the case

Nothing is written to an image or to the stick. The images are data from a possibly compromised
machine: use a workstation, or better a virtual machine, that you can wipe.
"""
from __future__ import annotations

import argparse
import bisect
import bz2
import errno
import gzip
import hashlib
import json
import lzma
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterator, List, Optional, Tuple

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from xfa import triage  # noqa: E402
from xfa.iocs import IOCSet, load_ioc_paths  # noqa: E402
from xfa.util import MiB, human_bytes, parse_colon_kv, read_text, sanitize  # noqa: E402

MOUNTABLE = ("ext", "xfs", "btrfs", "squashfs", "erofs", "f2fs", "vfat", "iso9660")
MAX_CARVED, MAX_CARVED_BYTES, MAX_ELF = 4000, 4 << 30, 64 * MiB
MAX_NESTED, MAX_UNLISTED = 6, 64
# where a file system has its mark, counted from its first byte
MARKS = (("ext", 1080, b"\x53\xef"), ("vfat", 82, b"FAT32   "), ("vfat", 54, b"FAT16   "), ("vfat", 54, b"FAT12   "),
         ("xfs", 0, b"XFSB"), ("squashfs", 0, b"hsqs"), ("erofs", 1024, b"\xe2\xe1\xf5\xe0"), ("f2fs", 1024, b"\x10\x20\xf5\xf2"),
         ("btrfs", 65600, b"_BHRfS_M"), ("iso9660", 32769, b"CD001"), ("luks", 0, b"LUKS\xba\xbe"), ("swap", 4086, b"SWAPSPACE2"))
# folders of a running firewall that are file systems of their own
PLACES = ("boot", "conf", "content", "var", "static", "sdisk")


def say(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def run(cmd: List[str], **kw) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


class Progress:
    def __init__(self, what: str, total: int):
        self.what, self.total, self.t0, self.shown = what, max(total, 1), time.monotonic(), 0.0

    def __call__(self, done: int) -> None:
        now = time.monotonic()
        if now - self.shown < 20 or now - self.t0 < 5:
            return
        self.shown = now
        rate = done / (now - self.t0)
        say("  %s: %d%% of %s, %s/s, about %d min left" % (self.what, 100 * done // self.total, human_bytes(self.total), human_bytes(int(rate)),
                                                          round((self.total - done) / max(rate, 1) / 60)))


# ---------------------------------------------------------------------- the stick's evidence.txt
def fields(line: str) -> Dict[str, str]:
    return dict(re.findall(r"(\w+)=(\S*)", line))


def evidence_disks(folder: str) -> List[Dict[str, str]]:
    text = read_text(os.path.join(folder, "evidence.txt"), 4 * MiB)
    return [fields(line) for line in text.split("\n") if line.startswith("disk: ")]


def sector_size(folder: str, disk: str) -> int:
    """The disk's sector size as dc3dd found it when it made the copy, or 0. A partition table counts in it."""
    m = re.search(r"^sector size: (\d+) bytes", read_text(os.path.join(folder, disk + ".dc3dd.log"), MiB), re.M) if folder else None
    return int(m.group(1)) if m and int(m.group(1)) in (512, 1024, 2048, 4096) else 0


def cmd_verify(a) -> int:
    disks = evidence_disks(a.folder)
    if not disks:
        say("no evidence.txt with disk entries in %s" % a.folder)
        return 1
    bad = 0
    for d in disks:
        path = os.path.join(a.folder, os.path.basename(d.get("file", "")))
        if not os.path.isfile(path):
            say("  MISSING: %s" % d.get("file"))
            bad += 1
            continue
        h, n, size = hashlib.sha256(), 0, int(d.get("size") or 0)
        prog = Progress("checking " + os.path.basename(path), size)
        proc = None
        if path.endswith(".zst"):
            proc = subprocess.Popen(["zstd", "-q", "-dc", "--", path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            fh = proc.stdout
        else:
            fh = open(path, "rb")
        for b in iter(lambda: fh.read(4 * MiB), b""):
            h.update(b)
            n += len(b)
            prog(n)
        fh.close()
        ok = h.hexdigest() == d.get("sha256") and (proc is None or proc.wait() == 0) and n == size
        bad += not ok
        print("%s\t%s\t%s\t%s" % ("ok" if ok else "MISMATCH", os.path.basename(path), h.hexdigest(), d.get("sha256")))
        say("  %s: %s" % (os.path.basename(path), "matches the hash taken when the disk was copied" if ok else "DOES NOT MATCH the hash taken when the disk was copied"))
    return 1 if bad else 0


# ---------------------------------------------------------------------- partition tables
class Part:
    def __init__(self, disk: str, name: str, start: int, size: int, ptype: str = "", label: str = ""):
        self.disk, self.name, self.start, self.size, self.ptype, self.label = disk, name, start, size, ptype, label
        self.kind, self.detail, self.role, self.mnt, self.dev = "", "", "", "", ""
        self.fs_start = start       # differs from start when the file system sits behind a RAID header
        self.used, self.written, self.last, self.ident = "", 0, "", b""         # what its header says


def at(fh, off: int, n: int) -> bytes:
    """n bytes from this place, or nothing: numbers from a damaged header can lead to places no file can have"""
    try:
        fh.seek(off)
    except (OSError, ValueError, OverflowError):
        return b""
    return fh.read(n)


def le(b: bytes, off: int, n: int) -> int:
    return int.from_bytes(b[off:off + n], "little")


def read_table(fh, disk: str, size: int, unit: int = 0) -> Tuple[str, List[Part]]:
    """(scheme, partitions). A disk without a table is returned as one partition. unit: the disk's sector size,
    if known. A GPT shows it by where it lies; an MBR does not, so the size with which more partitions make
    sense is taken."""
    out: List[Part] = []

    def add(n: int, start: int, length: int, ptype: str, label: str = "") -> None:
        if start > 0 and length > 0 and start < size and len(out) < 128:
            out.append(Part(disk, "%s%s%d" % (disk, "p" if disk[-1:].isdigit() else "", n), start, min(length, size - start), ptype, label))

    def read_mbr(sector: int) -> List[Part]:
        n_log = 5
        out.clear()
        for i in range(4):
            e = mbr[446 + 16 * i:462 + 16 * i]
            kind, first, count = e[4], le(e, 8, 4), le(e, 12, 4)
            if kind in (5, 0x0F, 0x85):
                base = nxt = first
                for _ in range(64):                 # chain of logical partitions
                    b = at(fh, nxt * sector, 512)
                    if b[510:512] != b"\x55\xaa":
                        break
                    add(n_log, (nxt + le(b, 454, 4)) * sector, le(b, 458, 4) * sector, "%02x" % b[450])
                    n_log += 1
                    if le(b, 470, 4) == 0 or b[466] not in (5, 0x0F, 0x85):
                        break
                    nxt = base + le(b, 470, 4)
            elif kind:
                add(i + 1, first * sector, count * sector, "%02x" % kind)
        return list(out)
    for sector in (512, 4096):
        for hdr_at in (sector, size - sector):      # the second one is the backup at the end of the disk
            h = at(fh, hdr_at, 92) if size >= 3 * sector else b""
            if h[:8] != b"EFI PART":
                continue
            lba, count, esize = le(h, 72, 8), le(h, 80, 4), le(h, 84, 4)
            if not 0 < count <= 1024 or not 128 <= esize <= 4096:
                continue
            table = at(fh, lba * sector, count * esize)
            for i in range(count):
                e = table[i * esize:(i + 1) * esize]
                if len(e) == esize and e[:16] != bytes(16):
                    first, last = le(e, 32, 8), le(e, 40, 8)
                    add(i + 1, first * sector, (last - first + 1) * sector, e[:16].hex(), e[56:128].decode("utf-16-le", "replace").rstrip("\0"))
            if out:
                return "GPT%s" % ("" if hdr_at == sector else " (backup copy)"), out
    mbr = at(fh, 0, 512)
    if mbr[510:512] == b"\x55\xaa" and mbr[54:57] != b"FAT" and mbr[82:85] != b"FAT":
        tries = [read_mbr(x) for x in ((unit,) if unit else (512, 4096))]
        best = max(tries, key=lambda t: sum(identify(fh, p.start, p.size)[0] not in ("unknown", "empty", "encrypted") for p in t))
        if best:
            return "MBR", best
    return "none", [Part(disk, disk, 0, size)]


# ---------------------------------------------------------------------- what a partition or file holds
def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    return -sum(c / len(b) * math.log2(c / len(b)) for c in (b.count(i) for i in range(256)) if c)


def identify(fh, off: int, size: int, deep: bool = True) -> Tuple[str, str]:
    """(kind, detail) from the content alone"""
    h = at(fh, off, 4096)
    if len(h) < 512:
        return "empty", ""
    ext = at(fh, off + 1024, 1024)
    if ext[56:58] == b"\x53\xef" and le(ext, 24, 4) < 7:
        compat, incompat = le(ext, 92, 4), le(ext, 96, 4)
        v = "ext4" if incompat & 0x3C0 else "ext3" if compat & 4 else "ext2"
        return "ext", v + (" " + repr(ext[120:136].split(b"\0")[0].decode("latin-1")) if ext[120:121] != b"\0" else "")
    for kind, where, magic in MARKS[4:] + (
            ("ntfs", 3, b"NTFS    "), ("cramfs", 0, b"\x45\x3d\xcd\x28"), ("cpio", 0, b"070701"), ("cpio", 0, b"070702"),
            ("gzip", 0, b"\x1f\x8b\x08"), ("xz", 0, b"\xfd7zXZ\0"), ("bzip2", 0, b"BZh"), ("zstd", 0, b"\x28\xb5\x2f\xfd"),
            ("lz4", 0, b"\x02\x21\x4c\x18"), ("lz4", 0, b"\x04\x22\x4d\x18"), ("lzma", 0, b"\x5d\0\0")):
        if where + len(magic) <= size and at(fh, off + where, len(magic)) == magic:
            return kind, ""
    if h[510:512] == b"\x55\xaa" and (h[82:87] == b"FAT32" or h[54:58] == b"FAT1"):
        return "vfat", (h[82:90] if h[82:87] == b"FAT32" else h[54:62]).decode("latin-1").strip()
    for i in range(4):
        if h[512 * i:512 * i + 8] == b"LABELONE":
            return "lvm", ""
    for sb in (4096, 0, (size & ~0xFFF) - 8192):    # RAID metadata 1.2, 1.1, 1.0
        b = at(fh, off + sb, 256) if sb >= 0 else b""
        if b[:4] == b"\xfc\x4e\x2b\xa9":
            return "raid", "level=%d data=%d" % (int.from_bytes(b[72:76], "little", signed=True), le(b, 128, 8) * 512)
    if not deep:
        return "", ""
    samples = [at(fh, off + size * i // 9 // 4096 * 4096, 65536) for i in range(9)]
    if all(x.count(0) == len(x) for x in samples):
        return "empty", "only zeros where checked"
    full = [x for x in samples if x.count(0) != len(x)]
    if len(full) >= 5 and all(entropy(x) > 7.97 for x in full):
        return "encrypted", "no known content; looks encrypted or compressed"
    return "unknown", "content not recognized"


class Header:
    """What the header of a file system says. size 0 = it makes no sense, so these are only bytes that look like
    one. gone = the header is there, but the file system is not: a copy, or a leftover."""
    def __init__(self, fh, kind: str, off: int):
        self.size, self.ident, self.gone, self.used, self.written, self.last = 0, b"", False, "", 0, ""
        h = at(fh, off, 4096)
        if len(h) == 4096:
            getattr(self, kind)(fh, off, h)

    def ext(self, fh, off: int, h: bytes) -> None:
        s = h[1024:]
        shift, wide = le(s, 24, 4), le(s, 96, 4) & 0x80
        # the number at 90 is not 0 in the spare copies of this header, which lie in the middle of the file system
        if shift > 6 or not le(s, 0, 4) or not le(s, 32, 4) or not le(s, 40, 4) or le(s, 20, 4) > 1 or le(s, 76, 4) > 1 or le(s, 90, 2):
            return
        bs = 1024 << shift
        self.size, self.ident = (le(s, 4, 4) | (le(s, 336, 4) << 32 if wide else 0)) * bs, s[104:120]
        # inode 2 is the top folder; a copy of the header, such as those in the journal, has none at that distance
        group = at(fh, off + (le(s, 20, 4) + 1) * bs, 64).ljust(64, b"\0")
        table = le(group, 8, 4) | (le(group, 40, 4) << 32 if wide and le(s, 254, 2) >= 64 else 0)
        self.gone = le(at(fh, off + table * bs + (le(s, 88, 2) if le(s, 76, 4) else 128), 2), 0, 2) & 0xF000 != 0x4000
        self.written = le(s, 48, 4)
        self.last = s[136:200].split(b"\0")[0].decode("latin-1")
        self.used = ", ".join(x for x in ("created " + day(le(s, 264, 4)) if le(s, 264, 4) else "", "last used as " + self.last if self.last else "",
                                          "last written " + day(self.written) if self.written else "") if x)

    def xfs(self, fh, off: int, h: bytes) -> None:
        self.size, self.ident = int.from_bytes(h[4:8], "big") * int.from_bytes(h[8:16], "big"), h[32:48]

    def squashfs(self, fh, off: int, h: bytes) -> None:
        if le(h, 28, 2) == 4 and le(h, 22, 2) <= 20 and le(h, 12, 4) == 1 << le(h, 22, 2):
            self.size, self.written, self.used = le(h, 40, 8), le(h, 8, 4), "created " + day(le(h, 8, 4))

    def erofs(self, fh, off: int, h: bytes) -> None:
        self.size, self.ident = (le(h, 1060, 4) << h[1036] if h[1036] <= 16 else 0), h[1072:1088]

    def f2fs(self, fh, off: int, h: bytes) -> None:
        self.size, self.ident = (le(h, 1060, 8) << le(h, 1040, 4) if le(h, 1040, 4) <= 16 else 0), h[1132:1148]

    def btrfs(self, fh, off: int, h: bytes) -> None:
        s = at(fh, off + 65536, 4096)
        self.size, self.ident = (le(s, 112, 8) if le(s, 48, 8) == 65536 else 0), s[32:48]     # its copies say where they lie

    def iso9660(self, fh, off: int, h: bytes) -> None:
        self.size = le(at(fh, off + 32768, 2048), 80, 4) * 2048

    def vfat(self, fh, off: int, h: bytes) -> None:
        if h[510:512] == b"\x55\xaa" and le(h, 11, 2) in (512, 1024, 2048, 4096):
            self.size, self.ident = (le(h, 19, 2) or le(h, 32, 4)) * le(h, 11, 2), h[:512]

    def swap(self, fh, off: int, h: bytes) -> None:
        self.size = (le(h, 1028, 4) + 1) * 4096 if le(h, 1024, 4) == 1 else 0

    def luks(self, fh, off: int, h: bytes) -> None:
        self.size = 4096 if h[6:8] in (b"\0\1", b"\0\2") else 0        # it does not say how long it is


def day(epoch: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(epoch))


def next_data(fh, pos: int, end: int) -> int:
    """The next place of an image file that was ever written; everything before it reads as zeros"""
    try:
        return min(os.lseek(fh.fileno(), pos, os.SEEK_DATA), end)
    except OSError as e:
        return end if e.errno == errno.ENXIO else pos


def scan(image: str, regions: List[Tuple[int, int]], prog, piece: int = 32 * MiB) -> Tuple[List[Tuple[int, str]], List[Tuple[int, int, str]]]:
    """Looks at every byte of these regions. Returns (offset, kind) of each sector that could be the start of a
    file system, and what the regions hold: (start, end, "zeros", "random-looking data" or "other data")."""
    reach = max(where + len(mark) for _, where, mark in MARKS)
    found: List[Tuple[int, str]] = []
    cells: List[Tuple[int, int, str]] = []

    def cell(lo: int, hi: int, what: str) -> None:
        if cells and cells[-1][1:] == (lo, what):
            cells[-1] = (cells[-1][0], hi, what)
        elif lo < hi:
            cells.append((lo, hi, what))
    done = 0
    with open(image, "rb", buffering=0) as fh:
        for lo, end in regions:
            while lo < end:
                skip = max(lo, (next_data(fh, lo, end) - reach) // 512 * 512) if next_data(fh, lo, end) < end else end
                cell(lo, skip, "zeros")
                done, lo = done + skip - lo, skip
                prog(done)
                n = min(piece, end - lo)
                if not n:
                    break
                buf = at(fh, lo, n + reach)
                for i in range(0, n, MiB):
                    j = min(i + MiB, n)
                    if buf.count(0, i, j) == min(j, len(buf)) - i:
                        what = "zeros"
                    elif j - i >= 4096 and all(entropy(buf[k:k + 4096]) > 7.9 for k in range(i, j - 4095, max((j - i) // 4, 1))):
                        what = "random-looking data"
                    else:
                        what = "other data"
                    cell(lo + i, lo + j, what)
                here = []
                for kind, where, mark in MARKS:
                    # only the bytes in question are looked at: the first two of the mark, once per sector
                    one, two = buf[where:where + n:512], buf[where + 1:where + 1 + n:512]
                    i = one.find(mark[:1])
                    while i >= 0:
                        if two[i:i + 1] == mark[1:2] and buf.startswith(mark, i * 512 + where):
                            here.append((lo + i * 512, kind))
                        i = one.find(mark[:1], i + 1)
                found += sorted(here)
                done, lo = done + n, lo + n
    return found, cells


def rest(ranges: List[Tuple[int, int]], lo: int, hi: int) -> List[Tuple[int, int]]:
    """What the ranges leave free between lo and hi"""
    out = []
    for a, b in merge(ranges):
        if a > lo:
            out.append((lo, min(a, hi)))
        lo = max(lo, b)
        if lo >= hi:
            break
    if lo < hi:
        out.append((lo, hi))
    return [(a, b) for a, b in out if a < b]


def overlap(cells: List[Tuple[int, int, str]], gaps: List[Tuple[int, int]], most: int = 40) -> List[Tuple[int, int, str]]:
    """The cells inside the gaps. If there are many, short ones are counted with the one before them."""
    out = [(max(a, lo), min(b, hi), what) for lo, hi in gaps for a, b, what in cells if a < hi and lo < b]
    least = MiB
    while len(out) > most and least < 1 << 50:
        short: List[Tuple[int, int, str]] = []
        for lo, hi, what in out:
            if short and short[-1][1] == lo and (what == short[-1][2] or hi - lo < least):
                short[-1] = (short[-1][0], hi, short[-1][2])
            else:
                short.append((lo, hi, what))
        out, least = short, least * 2
    return out


def role_of(root: str, last: str = "") -> Optional[str]:
    """Where a file system belongs in the firewall's tree, judged by what is in it, or by the folder it was last
    used as. Only the folder names that were published for Sophos Firewall are used; anything else gets a folder
    of its own."""
    def has(*names: str) -> int:
        return sum(os.path.lexists(os.path.join(root, n)) for n in names)
    if has("etc/passwd") or (has("etc") and has("bin", "sbin", "usr", "lib") >= 2):
        return ""
    if last.rstrip("/").rpartition("/")[2] in PLACES:
        return last.rstrip("/").rpartition("/")[2]
    if has("tslog", "newdb") or has("log", "lib", "spool", "cache", "tmp", "run") >= 3:
        return "var"
    if has("nest_hotfix_status", "certificate", "certs", "sshd_config", "networkconf"):
        return "conf"
    if has("EFI") and not has("grub", "grub2"):
        return "efi"
    if has("grub", "grub2", "extlinux", "syslinux") or any(re.match(r"(vmlinu|bzImage|kernel|initr)", n) for n in os.listdir(root)):
        return "boot"
    if has("tslog.old", "reports", "avira", "sasi", "savi", "ips", "webcat"):
        return "content"
    return None


# ---------------------------------------------------------------------- initramfs archives
def open_archive(path: str, kind: str):
    if kind == "cpio":
        return open(path, "rb")
    if kind in ("gzip", "xz", "lzma", "bzip2"):
        return {"gzip": gzip.open, "xz": lzma.open, "lzma": lzma.open, "bzip2": bz2.open}[kind](path, "rb")
    tool = {"zstd": "zstd", "lz4": "lz4"}[kind]
    if not shutil.which(tool):
        raise OSError("%s is not installed" % tool)
    return subprocess.Popen([tool, "-q", "-dc", "--", path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def extract_cpio(fh, dest: str, limit: int = 2 << 30) -> int:
    """Files, folders and links of a cpio archive (the kernel's initramfs format). Names that lead out of
    dest are refused, links are made last, and devices are left out."""
    links, count, used = [], 0, 0
    waiting: Dict[Tuple[int, ...], List[Tuple[str, int, int]]] = {}
    top = os.path.realpath(dest)

    def put(path: str, data: bytes, mode: int, mtime: int) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as out:
            out.write(data)
        os.chmod(path, stat.S_IMODE(mode))
        os.utime(path, (mtime, mtime))

    def need(n: int) -> bytes:
        b = fh.read(n)
        if len(b) != n:
            raise EOFError("archive ends early")
        return b
    while True:
        h = need(110)
        if h[:6] not in (b"070701", b"070702"):
            break
        f = [int(h[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, mtime, size, namesize = f[1], f[5], f[6], f[11]
        if namesize > 4096:
            break
        name = need(namesize + (-(110 + namesize) % 4))[:namesize].rstrip(b"\0").decode("utf-8", "surrogateescape")
        if name == "TRAILER!!!":
            break
        used += size
        if used > limit or count > 200000:
            raise EOFError("archive is larger than expected")
        parts = [x for x in name.split("/") if x not in ("", ".")]
        body = need(size + (-size % 4))[:size]
        if ".." in parts or not parts:
            continue
        path = os.path.join(top, *parts)
        if stat.S_ISDIR(mode):
            os.makedirs(path, exist_ok=True)
        elif stat.S_ISREG(mode):
            ident = (f[0], f[7], f[8])
            if f[4] > 1 and not size:       # one of several names of a file; the content comes with the last one
                waiting.setdefault(ident, []).append((path, mode, mtime))
            for other in waiting.pop(ident, []) if size else []:
                put(other[0], body, other[1], other[2])
            put(path, body, mode, mtime)
        elif stat.S_ISLNK(mode):
            links.append((path, body.decode("utf-8", "surrogateescape")))
        count += 1
    for path, target in links:      # no link existed while files were written, so none could redirect them
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.lexists(path):
            os.symlink(target, path)
    return count


# ---------------------------------------------------------------------- mounting
class Case:
    def __init__(self, case: str):
        self.case = os.path.realpath(case)
        self.dir = os.path.join(self.case, "disk")
        os.makedirs(self.dir, exist_ok=True)

    def note(self, status: str, area: str, detail: str) -> None:
        with open(os.path.join(self.dir, "notes.txt"), "a", encoding="utf-8") as fh:
            fh.write("%s\t%s\t%s\n" % (status, area, sanitize(detail, 500)))
        if status != "ok":
            say("  note: %s: %s" % (area, detail))


def mount(src: str, kind: str, where: str, offset: int = 0, size: int = 0) -> str:
    """Mount read-only; returns an error text or ''. An ext header can demand that the kernel stops (panics) at the
    first damaged block; errors=continue overrules that."""
    os.makedirs(where, exist_ok=True)
    # not with mount's own "loop" option: it refuses file systems that overlap, as a leftover of an older layout does
    r = run(["losetup", "--find", "--show", "--read-only", "--offset", str(offset)] + (["--sizelimit", str(size)] if size else []) + ["--", src])
    dev = r.stdout.decode().strip()
    if r.returncode or not dev:
        os.rmdir(where)
        return sanitize(r.stderr.decode("utf-8", "replace").strip(), 200) or "no loop device"
    tries = {"ext": [("ext4", "noload,errors=continue")], "xfs": [("xfs", "norecovery,nouuid")], "btrfs": [("btrfs", "rescue=nologreplay"), ("btrfs", "nologreplay")],
             "f2fs": [("f2fs", "norecovery"), ("f2fs", "")]}.get(kind, [(kind, "")])
    err = ""
    for fstype, extra in tries:
        r = run(["mount", "-t", fstype, "-o", "ro,noexec,nodev,nosuid" + ("," + extra if extra else ""), "--", dev, where])
        if r.returncode == 0:
            break
        err = sanitize(r.stderr.decode("utf-8", "replace").strip().split("\n")[0], 200)
    run(["losetup", "--detach", dev])       # while it is mounted, this only makes the kernel free it afterwards
    if r.returncode == 0:
        return ""
    os.rmdir(where)
    return err or "mount failed"


def loop_of(where: str) -> str:
    for line in read_text("/proc/self/mounts").split("\n"):
        c = line.split(" ")
        if len(c) > 1 and c[1].replace("\\040", " ") == where:
            return c[0]
    return ""


def bind(src: str, dst: str) -> None:
    r = run(["mount", "--bind", "--", src, dst])
    if r.returncode:
        raise OSError(r.stderr.decode("utf-8", "replace").strip())


def compose(trees: List[Tuple[str, Optional[str], str]], root: str) -> Dict[str, str]:
    """Build one tree from several: [(name, role, folder)] -> {name: place in the tree}. The first tree
    with role "" supplies the top level; the others are attached where they belong."""
    os.makedirs(root, exist_ok=True)
    places: Dict[str, str] = {}
    taken = set()
    ordered = sorted(trees, key=lambda t: 0 if t[1] == "" else 1)
    for name, role, folder in ordered:
        if role == "" and "" not in taken:
            taken.add("")
            places[name] = "/"
            busy = {r for _, r, _ in trees if r}
            for entry in sorted(os.listdir(folder)):
                src, dst = os.path.join(folder, entry), os.path.join(root, entry)
                try:
                    if os.path.islink(src):
                        os.symlink(os.readlink(src), dst)
                    elif os.path.isdir(src):
                        os.mkdir(dst)
                        if entry not in busy or os.listdir(src):    # an empty folder is the place where the partition gets mounted
                            bind(src, dst)
                    elif os.path.isfile(src):
                        open(dst, "w").close()
                        bind(src, dst)
                except OSError as e:
                    say("  %s of %s is damaged: %s" % (sanitize("/" + entry, 100), name, e.strerror))
            continue
        where = role if role and role not in taken else name
        taken.add(where)
        dst = os.path.join(root, where)
        if os.path.islink(dst):
            os.unlink(dst)      # only the link in the scratch tree
        os.makedirs(dst, exist_ok=True)
        bind(folder, dst)
        places[name] = "/" + where
    return places


def nested_images(folder: str, skip: str) -> Iterator[Tuple[str, str]]:
    """Large files that hold a file system or an initramfs of their own."""
    dev = os.lstat(folder).st_dev
    for d, dirs, files in os.walk(folder):
        dirs[:] = sorted(x for x in dirs if not os.path.islink(os.path.join(d, x)))
        for fn in sorted(files):
            p = os.path.join(d, fn)
            try:
                st = os.lstat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_size < 512 * 1024 or st.st_dev != dev:
                    continue
                with open(p, "rb") as fh:
                    kind, _ = identify(fh, 0, st.st_size, deep=False)
                if kind in ("ext", "squashfs", "erofs", "xfs", "btrfs", "iso9660", "cpio"):
                    yield p, kind
                elif kind in ("gzip", "xz", "lzma", "bzip2", "zstd", "lz4"):
                    try:
                        z = open_archive(p, kind)
                        inner = z.read(6)
                        z.close()
                    except (OSError, EOFError, zlib.error, lzma.LZMAError):
                        continue
                    if inner in (b"070701", b"070702"):
                        yield p, kind
            except OSError:
                continue


def owners(dev: str, start: int, offsets: List[int]) -> Dict[int, str]:
    """{offset: path} for the places that belong to a file of this ext file system; "" is its journal. All are
    looked up at once, because each look-up reads all inodes and folders."""
    m = re.search(rb"^Block size:\s+(\d+)", run(["dumpe2fs", "-h", "--", dev], timeout=600).stdout, re.M)
    if not m or not offsets:
        return {}

    def ask(what: str, numbers: List[int], answer: str) -> List[Tuple[str, str]]:
        got: List[Tuple[str, str]] = []
        for i in range(0, len(numbers), 5000):
            r = run(["debugfs", "-R", what + " " + " ".join(map(str, numbers[i:i + 5000])), dev], timeout=3600)
            got += re.findall(answer, r.stdout.decode("utf-8", "replace"), re.M)
        return got
    block = {o: (o - start) // int(m.group(1)) for o in offsets}
    inode = {int(b): int(i) for b, i in ask("icheck", sorted(set(block.values())), r"^(\d+)\t(\d+)$")}
    names = {8: ""}
    for i, path in ask("ncheck", sorted(set(inode.values()) - {8}), r"^(\d+)\t(/.*)$"):
        names.setdefault(int(i), path.replace("//", "/"))
    return {o: names[inode[b]] for o, b in block.items() if inode.get(b) in names}


def unlisted(image: str, disk: str, size: int, parts: List[Part], folder: str, c: Case) -> List[Part]:
    """Find and mount the file systems that the partition table does not mention, newest first. Leftovers of an
    older layout can overlap the ones in use, so being inside of another one is no reason to skip one."""
    known = [(p.start, p.start + p.size) for p in parts if p.mnt or p.kind == "swap"]
    regions = rest(known, 0, size)
    total = sum(hi - lo for lo, hi in regions)
    if not total:
        return []
    say("  searching %s of %s for file systems outside the partition table" % (human_bytes(total), disk))
    found, cells = scan(image, regions, Progress("searching " + disk, total))
    out: List[Part] = []
    rows: List[Tuple] = []
    with open(image, "rb") as fh:
        heads = [(off, kind, Header(fh, kind, off)) for off, kind in found]
        heads = [(off, kind, h) for off, kind, h in heads if h.size]
        inner: Dict[str, Dict[int, str]] = {}

        def look(n: int, off: int, kind: str, h: Header) -> str:
            around = [p for p in out if p.start < off < p.start + p.size]
            why = "does not fit on the disk" if off + h.size > size else ""
            for p in around:        # the start of an image file; it is opened with the other files
                path = inner.get(p.name, {}).get(off)
                if path and kind in ("swap", "luks"):
                    why = "in file %s of %s" % (path, p.name)
                try:
                    if path and os.path.getsize(p.mnt + path) >= h.size:
                        with open(p.mnt + path, "rb") as f:
                            if f.read(4096) == at(fh, off, 4096):
                                why = "file %s of %s" % (path, p.name)
                except OSError:
                    pass
            if why:
                pass
            elif h.gone:
                why = "only the header is here: a copy or a leftover"
            elif any(p.kind == kind and h.ident and p.ident == h.ident for p in around):
                why = "copy of a header"
            elif any(off in (p.start, p.fs_start) and p.kind == kind for p in parts):
                why = "listed partition"
            elif any(p.start == off and p.mnt for p in out):
                why = "another file system starts here"
            if not why and len(out) >= MAX_UNLISTED:
                why = "not opened: more than %d" % MAX_UNLISTED
            if not why:
                p = Part(disk, "%s_unlisted%d" % (disk, len(out) + 1), off, h.size)
                p.kind, p.ident, p.used, p.written, p.last = kind, h.ident, h.used, h.written, h.last
                p.detail = identify(fh, off, h.size)[1]
                if kind in MOUNTABLE:
                    where = os.path.join(folder, p.name)
                    err = mount(image, kind, where, off, h.size)
                    try:
                        os.listdir(where if not err else folder)
                    except OSError as e:        # a leftover whose top folder was overwritten
                        err = "its top folder is damaged: %s" % e.strerror
                        run(["umount", "--", where])
                        os.rmdir(where)
                    if err:
                        why, p.role = "cannot be mounted: " + err, "unreadable"
                        p.detail += ("; " if p.detail else "") + why
                    else:
                        p.mnt, p.dev = where, loop_of(where)
                if not why or not around:       # one that fails inside another is most likely a leftover
                    out.append(p)
                if p.mnt and kind == "ext":
                    try:
                        inner[p.name] = owners(p.dev, off, [o for o, _, _ in heads[n + 1:] if off < o < off + h.size][:20000])
                    except subprocess.SubprocessError as e:
                        c.note("partial", "file system %s" % p.name, "its files could not be assigned to places on the disk: %s" % e)
            return why or "opened as " + p.name

        for n, (off, kind, h) in enumerate(heads):
            try:
                result = look(n, off, kind, h)
            except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as e:      # go on with the others
                traceback.print_exc()
                result = "failed: %s" % e
                c.note("partial", "%s file system at %d of %s" % (kind, off, disk), "it could not be examined: %s" % sanitize(str(e), 200))
            rows.append((disk, off, kind, h.size, h.used, result))
    # the length of an encrypted volume is not in its header: it ends where the next file system starts
    starts = sorted([p.start for p in parts if p.mnt or p.kind == "swap"] + [p.start for p in out] + [size])
    for p in out:
        if p.kind == "luks":
            p.size = next(x for x in starts if x > p.start) - p.start
    with open(os.path.join(c.dir, "signatures.tsv"), "a", encoding="utf-8") as sig:
        same = {p.ident for p in out if p.mnt}
        rows = [r for r, (_, _, h) in zip(rows, heads) if not (h.gone and h.ident in same)]      # not the hundreds of copies in a journal
        sig.writelines("\t".join(sanitize(str(x), 300) for x in r) + "\n" for r in rows[:5000])
    gaps = rest(known + [(p.start, p.start + p.size) for p in out if p.role != "unreadable"], 0, size)
    left = overlap(cells, gaps)
    with open(image, "rb") as fh, open(os.path.join(c.dir, "unread_areas.tsv"), "a", encoding="utf-8") as areas:
        for lo, hi, what in left:
            head = at(fh, lo, min(MiB, hi - lo))
            zeros = len(head) - len(head.lstrip(b"\0")) if what != "zeros" else 0
            areas.write("%s\t%d\t%d\t%s\t%d\t%s\n" % (disk, lo, hi - lo, what, lo + zeros, head[zeros:zeros + 32].hex() if what != "zeros" else ""))
    dark, other = (sum(hi - lo for lo, hi, what in left if what == w) for w in ("random-looking data", "other data"))
    if dark + other >= 16 * MiB:
        c.note("missing", "areas of %s outside every readable file system" % disk, "%s that look encrypted or compressed and %s of other data (disk/unread_areas.tsv)" % (
            human_bytes(dark), human_bytes(other)))
    return sorted(out, key=lambda p: -p.written)


def cmd_prepare(a) -> int:
    c = Case(a.case)
    parts_dir, root = os.path.join(a.mnt, "parts"), os.path.join(a.mnt, "root")
    layout, trees, rows, boot_rows, damaged = [], [], [], [], 0
    for name, head in (("signatures", "disk\toffset\tkind\tbytes\tpast\tresult"), ("unread_areas", "disk\tstart\tbytes\tcontent\tfirst_data_at\tfirst_bytes")):
        with open(os.path.join(c.dir, name + ".tsv"), "w", encoding="utf-8") as out_file:
            out_file.write(head + "\n")
    by_name = {d.get("file", ""): d for d in evidence_disks(a.evidence)} if a.evidence else {}
    for image in a.image:
        image = os.path.realpath(image)
        info = by_name.get(os.path.basename(image), {})
        disk = info.get("name") or re.sub(r"\.(img|raw|dd|bin)?(\.zst)?$", "", os.path.basename(image)) or "disk"
        disk = re.sub(r"[^A-Za-z0-9_-]", "_", disk)[:40]
        if image.endswith(".zst"):
            out = os.path.join(a.work, disk + ".img")
            need = int(info.get("size") or 0)
            free = shutil.disk_usage(a.work).free
            if need > free:
                say("not enough space in %s to unpack %s: %s needed, %s free. Choose another folder with --work." % (
                    a.work, os.path.basename(image), human_bytes(need), human_bytes(free)))
                return 1
            say("  unpacking %s%s" % (os.path.basename(image), " (%s)" % human_bytes(need) if need else ""))
            with open(out, "wb") as fh:
                r = subprocess.run(["zstd", "-q", "-d", "--sparse", "-c", "--", image], stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.PIPE)
            got = os.path.getsize(out)
            if r.returncode:        # cut off or damaged: go on with what is there
                damaged += 1
                why = sanitize(r.stderr.decode("utf-8", "replace").rsplit(" : ", 1)[-1].strip(), 200)
                c.note("partial" if got else "missing", "disk %s" % disk, "%s is cut off or damaged (%s). %s" % (
                    os.path.basename(image), why, "Only its first %s could be examined; the rest counts as empty" % human_bytes(got) if got else "Nothing of it could be read"))
                if not got:
                    continue
                if need > got:
                    os.truncate(out, need)
            image = out
        size = os.path.getsize(image)
        with open(image, "rb") as fh:
            unit = sector_size(a.evidence, str(info.get("name") or ""))
            scheme, parts = read_table(fh, disk, size, unit)
            say("%s: %s, partition table: %s, %d partition(s)%s" % (disk, human_bytes(size), scheme, len(parts), ", %d-byte sectors" % unit if unit else ""))
            with open(os.path.join(c.dir, disk + "_first_MiB.bin"), "wb") as first:
                first.write(at(fh, 0, MiB))
            edges = sorted([(p.start, p.start + p.size) for p in parts])
            gap_end = edges[0][0] if edges else 0
            if scheme != "none":
                for name, off, n in (("boot code", 0, 440), ("before the first partition", 512, min(gap_end, 8 * MiB) - 512)):
                    if n > 0:
                        boot_rows.append((disk, name, off, n, hashlib.sha256(at(fh, off, n)).hexdigest()))
            for p in parts:
                p.kind, p.detail = identify(fh, p.start, p.size)
                if p.kind == "raid" and "level=1 " in p.detail + " ":
                    shift = int(p.detail.rsplit("=", 1)[1])
                    inner, detail = identify(fh, p.start + shift, p.size - shift)
                    if inner in MOUNTABLE:
                        p.kind, p.detail, p.fs_start = inner, detail + " in a mirrored RAID", p.start + shift
                if p.kind == "ext":
                    h = Header(fh, "ext", p.fs_start)
                    p.used, p.written, p.last = h.used, h.written, h.last
        for p in parts:
            if p.kind in MOUNTABLE:
                where = os.path.join(parts_dir, p.name)
                err = mount(image, p.kind, where, p.fs_start, p.size - (p.fs_start - p.start))
                if err:
                    p.detail, p.role = (p.detail + "; " if p.detail else "") + "cannot be mounted: " + err, "unreadable"
                else:
                    p.mnt, p.dev = where, loop_of(where)
        try:
            parts += unlisted(image, disk, size, parts, parts_dir, c)
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as e:      # go on with what the partition table lists
            traceback.print_exc()
            c.note("partial", "file systems outside the partition table", "the search stopped early: %s" % e)
        trees += [(p.name, role_of(p.mnt, p.last), p.mnt) for p in parts if p.mnt]
        layout.append({"disk": disk, "image": image, "size": size, "scheme": scheme,
                       "parts": [dict(vars(p), ident=p.ident[:16].hex(), listed="_unlisted" not in p.name) for p in parts]})
    # file systems inside files: firmware images and the start-up archive
    nested = 0
    for name, role, folder in list(trees):
        for path, kind in nested_images(folder, a.mnt):
            if nested >= MAX_NESTED:
                c.note("partial", "images inside files", "more than %d found; the rest was not opened, for example %s" % (MAX_NESTED, path[len(folder):]))
                break
            nested += 1
            label = "%s_file%d" % (name, nested)
            where, err = os.path.join(parts_dir, label), ""
            if kind in MOUNTABLE:
                err = mount(path, kind, where)
            else:
                where = os.path.join(a.work, label)
                os.makedirs(where)
                try:
                    with open_archive(path, kind) as fh:
                        extract_cpio(fh, where)
                except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError) as e:
                    err = str(e)
            text = "%s:%s" % (name, path[len(folder):])
            if err and not (os.path.isdir(where) and os.listdir(where)):
                rows.append((name, label, "", os.path.getsize(path), kind + " file", "unreadable", "%s: %s" % (text, err)))
                continue
            sub = role_of(where)
            trees.append((label, sub, where))
            rows.append((name, label, "", os.path.getsize(path), kind + " file", label, text + (" (partly unpacked: %s)" % err if err else "")))
    places = compose(trees, root) if trees else {}
    os.makedirs(root, exist_ok=True)
    state = {"empty": "empty", "swap": "swap", "encrypted": "encrypted", "luks": "encrypted", "unknown": "unknown", "lvm": "unreadable", "raid": "unreadable"}
    explain = {"luks": "LUKS encryption: the key is needed", "lvm": "LVM volumes are not opened automatically",
               "raid": "RAID member that cannot be read on its own"}
    table = []
    for d in layout:
        for p in sorted(d["parts"], key=lambda x: x["start"]):
            p["role"] = places.get(p["name"]) or p["role"] or state.get(p["kind"], "unreadable")
            kind = p["detail"].split(" ")[0].rstrip(";") if p["kind"] == "ext" else p["kind"]
            note = explain.get(p["kind"], p["detail"] if p["kind"] != "ext" or "cannot" in p["detail"] or "RAID" in p["detail"] else
                               " ".join(x for x in (p["label"], p["detail"].partition(" ")[2]) if x))
            note = "; ".join(x for x in (note, p["used"], "" if p["listed"] else "not in the partition table") if x)
            table.append((d["disk"], p["name"], p["start"], p["size"], kind, p["role"], sanitize(note, 200)))
    table += [(x[0], x[1], x[2], x[3], x[4], places.get(x[1], x[5]), sanitize(x[6], 300)) for x in rows]
    with open(os.path.join(c.dir, "partitions.tsv"), "w", encoding="utf-8") as fh:
        fh.write("disk\tpartition\tstart\tbytes\tcontent\tin_tree\tnote\n")
        fh.writelines("\t".join(str(x) for x in r) + "\n" for r in table)
    for r in table:
        say("  %-14s %10s  %-10s %-12s %s" % (r[1], human_bytes(int(r[3])), r[4], r[5], r[6]))
    with open(os.path.join(c.dir, "boot_areas.tsv"), "w", encoding="utf-8") as fh:
        fh.write("disk\tarea\toffset\tbytes\tsha256\n")
        fh.writelines("\t".join(str(x) for x in r) + "\n" for r in boot_rows)
    with open(os.path.join(c.dir, "layout.json"), "w", encoding="utf-8") as fh:
        json.dump({"mnt": a.mnt, "disks": layout, "trees": [(n, places.get(n, ""), f) for n, _, f in trees]}, fh, indent=1)
    if not trees:
        c.note("missing", "files", "no partition of this disk could be read")
    elif "/" not in places.values():
        c.note("missing", "system files", "no partition holds the firewall's system files (/etc, /bin) in readable form: accounts, start scripts and "
                                          "programs could not be checked from the disk. Collect from the running firewall as well.")
    return 0 if not damaged else 3 if layout else 1


# ---------------------------------------------------------------------- searching the raw disk
def free_ranges(p: Dict[str, object]) -> Optional[Tuple[int, List[Tuple[int, int]]]]:
    """(block size, byte ranges of the image that an ext file system does not use); None when it cannot be told"""
    if p["kind"] != "ext" or not p["dev"]:
        return None
    try:
        r = run(["dumpe2fs", "--", str(p["dev"])], timeout=600)
    except subprocess.SubprocessError:
        return None
    text = r.stdout.decode("utf-8", "replace")
    m = re.search(r"^Block size:\s+(\d+)", text, re.M)
    if r.returncode or not m:
        return None
    bs, out = int(m.group(1)), []
    for line in re.findall(r"^  Free blocks: (.+)$", text, re.M):
        for item in line.split(", "):
            lo, _, hi = item.partition("-")
            if lo.isdigit():
                out.append((int(p["fs_start"]) + int(lo) * bs, int(p["fs_start"]) + (int(hi or lo) + 1) * bs))
    return bs, merge(out)


def merge(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return out


def inside(ranges: List[Tuple[int, int]], x: int) -> bool:
    i = bisect.bisect_right(ranges, (x, 1 << 62)) - 1
    return i >= 0 and ranges[i][0] <= x < ranges[i][1]


def locate(parts: List[Dict[str, object]], free: Dict[str, List[Tuple[int, int]]], offsets: List[int]) -> Dict[int, str]:
    """What these places of the disk belong to: a file, free space, or only a file system. The file systems in
    use come first in parts; a leftover of an older layout only counts where they use nothing."""
    best: Dict[int, Tuple[int, str]] = {}
    for p in parts:
        name, start = str(p["name"]), int(p["start"])
        mine = [o for o in offsets if start <= o < start + int(p["size"])]
        used = {o for o in mine if name in free and not inside(free[name], o)}
        try:
            files = owners(str(p["dev"]), int(p["fs_start"]), sorted(used)) if used else {}
        except subprocess.SubprocessError:
            files = {}
        for o in mine:
            if o in files:
                rank, text = 0, "file " + str(p["role"]).rstrip("/") + files[o] if files[o] else "journal of " + name
            elif name in free:
                rank, text = (0, "in use on " + name) if o in used else (1, "free space of " + name)
            else:
                rank, text = 2, "%s (%s)" % (name, p["kind"])
            if o not in best or rank < best[o][0]:
                best[o] = (rank, text)
    return {o: best[o][1] if o in best else "outside every known file system" for o in offsets}


def patterns(iocs: IOCSet) -> List[str]:
    out = []
    for kind in ("domain", "ip", "url", "sha256", "sha1", "md5", "email", "file_path"):
        out += list(iocs.values[kind])
    out += [v for v in iocs.values["file_name"] if len(v) >= 8]
    return sorted({v for v in out if len(v) >= 7 and "\n" not in v and v.isascii()})


def piece_matches(image: str, plist: str, pos: int, piece: int, lap: int) -> List[Tuple[int, str, bytes, int]]:
    """Indicators in one piece of the image. grep finds out which values the piece holds; where they are is
    looked up here, because the offsets that "grep -z -b" prints are wrong after stretches of zeros."""
    with open(image, "rb") as fh:
        buf = at(fh, pos, piece + lap)
    if buf.count(0) == len(buf):
        return []
    with tempfile.TemporaryFile() as res:
        # one large write: subprocess's own input= option sends 4 KiB at a time
        g = subprocess.Popen(["grep", "-aoziF", "-f", plist], stdin=subprocess.PIPE, stdout=res, stderr=subprocess.PIPE, bufsize=0, env=dict(os.environ, LC_ALL="C"))
        view = memoryview(buf)
        while view:
            view = view[g.stdin.write(view):]
        g.stdin.close()
        err = g.stderr.read().decode("utf-8", "replace").strip()
        g.stderr.close()
        if g.wait() > 1:
            raise OSError("grep: " + err)
        res.seek(0)
        values = {v.lower() for v in res.read().split(b"\0") if v}
    if not values:
        return []
    low, found = buf.lower(), []
    for value in values:
        i = low.find(value)
        while i >= 0:
            end = i + len(value)
            part_of_word = (value[:1] != b"/" and i and re.match(rb"[a-z0-9_-]", low[i - 1:i])) or re.match(rb"[a-z0-9_-]", low[end:end + 1])
            # a hit in the overlap comes with the next piece; the first byte of a piece was seen with the one before
            if not part_of_word and i < piece and (i or not pos):
                found.append((i, -end, value))
            i = low.find(value, end)
    out, last = [], 0
    for i, end, value in sorted(found):
        if -end > last:         # not inside a longer value, such as /run/x in /var/run/x
            last = -end
            out.append((pos + i, value.decode("latin-1"), buf[max(0, i - 200):last + 200], min(i, 200)))
    return out


def raw_matches(image: str, plist: str, longest: int, prog: Progress, piece: int = 64 * MiB) -> Iterator[Tuple[int, str, bytes, int]]:
    """(offset, value, surrounding bytes, position of the value in them) for every indicator on the disk"""
    size, workers = os.path.getsize(image), min(4, os.cpu_count() or 1)
    with ThreadPoolExecutor(workers) as pool:
        waiting: List = []
        for pos in range(0, size, piece - 1):       # one byte of overlap at the front: what stands before a hit matters
            waiting.append(pool.submit(piece_matches, image, plist, pos, piece, longest + 1))
            if len(waiting) > workers:
                yield from waiting.pop(0).result()
                prog(pos)
        for w in waiting:
            yield from w.result()


def elf_size(h: bytes) -> int:
    """Length of an ELF file from its headers, or 0"""
    if len(h) < 64 or h[4] not in (1, 2) or h[5] != 1 or h[6] != 1:
        return 0
    wide = h[4] == 2
    if le(h, 16, 2) not in (1, 2, 3, 4):
        return 0
    phoff, shoff = (le(h, 32, 8), le(h, 40, 8)) if wide else (le(h, 28, 4), le(h, 32, 4))
    phsize, phnum, shsize, shnum = (le(h, x + (12 if wide else 0), 2) for x in (42, 44, 46, 48))
    end = shoff + shsize * shnum if shoff else 0
    for i in range(min(phnum, 64)):
        e = h[phoff + i * phsize:phoff + (i + 1) * phsize]
        if len(e) == phsize and phsize >= 32:
            end = max(end, (le(e, 8, 8) + le(e, 32, 8)) if wide else (le(e, 4, 4) + le(e, 16, 4)))
    return end if 64 < end <= MAX_ELF else 0


def carve(image: str, disk: str, ranges: List[Tuple[int, int, int]], out_dir: str, known: Dict[str, str], rows: List[Tuple]) -> Dict[str, int]:
    """Recover programs and scripts whose first block lies in free space. ranges: (start, end, block size)"""
    n = {"saved": 0, "same": 0, "limit": 0}
    seen: Dict[str, str] = {}
    used = sum(r[4] for r in rows)
    total = sum(hi - lo for lo, hi, _ in ranges)
    prog, done = Progress("recovering deleted files from " + disk, total), 0
    starts = (b"\x7fELF", b"#!", b"<%", b"<?ph")
    with open(image, "rb") as fh, open(image, "rb") as body:
        for lo, hi, bs in ranges:
            pos = lo
            while pos < hi:
                buf = at(fh, pos, min(8 * MiB, hi - pos))
                if not buf:
                    break
                if buf.count(0) != len(buf):
                    for i in range(0, len(buf), bs):
                        if buf[i] not in b"\x7f#<":
                            continue
                        head = buf[i:i + 4]
                        if not head.startswith(starts):
                            continue
                        off, room = pos + i, hi - pos - i
                        if head == b"\x7fELF":
                            size, kind = elf_size(at(body, off, 8192)), "elf"
                            if not size:
                                continue
                            data = at(body, off, min(size, room))
                        else:
                            data, kind = at(body, off, min(MiB, room)).split(b"\0")[0], "script"
                            if len(data) < 16 or sum(b < 9 or 13 < b < 32 for b in data[:512]) > 2 or (head[:2] == b"#!" and not re.match(rb"#! ?/\S", data)):
                                continue
                        h = hashlib.sha256(data).hexdigest()
                        if h in known or h in seen:
                            n["same"] += 1
                            continue
                        if n["saved"] >= MAX_CARVED or used + len(data) > MAX_CARVED_BYTES:
                            n["limit"] += 1
                            continue
                        name = "%s_%012x.%s" % (disk, off, "elf" if kind == "elf" else "txt")
                        with open(os.path.join(out_dir, name), "wb") as w:
                            w.write(data)
                        os.chmod(os.path.join(out_dir, name), 0o400)
                        seen[h] = name
                        used += len(data)
                        n["saved"] += 1
                        rows.append((name, disk, off, kind, len(data), h, "" if kind != "elf" or len(data) == size else "cut off: %d of %d bytes" % (len(data), size)))
                pos += len(buf)
                done += len(buf)
                prog(done)
    return n


def cmd_search(a) -> int:
    c = Case(a.case)
    with open(os.path.join(c.dir, "layout.json"), encoding="utf-8") as fh:
        layout = json.load(fh)
    iocs = load_ioc_paths(a.ioc)
    pats = patterns(iocs)
    plist = os.path.join(a.work, "patterns.txt")
    with open(plist, "w", encoding="ascii") as fh:
        fh.write("\n".join(pats) + "\n")
    known = {}
    for line in read_text(os.path.join(c.case, "collected", "files", "sha256.txt")).split("\n"):
        m = re.match(r"^\\?([0-9a-f]{64})  (.*)$", line)
        if m:
            known[m.group(1)] = m.group(2)
    carved = os.path.join(c.case, "carved")
    os.makedirs(carved, exist_ok=True)
    rows: List[Tuple] = []
    hits_file = open(os.path.join(c.dir, "raw_hits.tsv"), "w", encoding="utf-8")
    hits_file.write("image\toffset\tvalue\tplace\ttext\n")
    n_hits, counts = 0, {"saved": 0, "same": 0, "limit": 0}
    for d in layout["disks"]:
        free: Dict[str, List[Tuple[int, int]]] = {}
        carve_from, unsure, newer, hits = [], [], [], []
        for p in d["parts"]:
            found = free_ranges(p)
            if found is not None:
                bs, free[p["name"]] = found
                for lo, hi in found[1]:     # what a leftover calls free can be in use by a newer file system
                    carve_from += [(x + (p["fs_start"] - x) % bs, y, bs) for x, y in rest(newer, lo, hi)]
            elif p["mnt"]:
                unsure.append(p["name"])
            if p["mnt"]:
                newer.append((p["start"], p["start"] + p["size"]))
        if pats:
            say("  searching all of %s for %d indicators" % (d["disk"], len(pats)))
            prog = Progress("searching " + d["disk"], d["size"])
            try:
                for off, value, around, at_ in raw_matches(d["image"], plist, max(map(len, pats)), prog):
                    n_hits += 1
                    if n_hits > 20000:
                        continue
                    # the text around it, up to the nearest unprintable byte on both sides
                    before = re.search(rb"[\x20-\x7e]*\Z", around[:at_])
                    after = re.match(rb"[\x20-\x7e]*", around[at_:])
                    hits.append((off, value, ((before.group(0) if before else b"") + (after.group(0) if after else b"")).decode("ascii").strip()))
            except (OSError, subprocess.SubprocessError) as e:
                c.note("partial", "raw disk search", "%s: %s" % (d["disk"], e))
            places = locate(d["parts"], free, [h[0] for h in hits])
            hits_file.writelines("%s\t%d\t%s\t%s\t%s\n" % (d["disk"], off, value, sanitize(places[off], 300), text) for off, value, text in hits)
        if not a.no_carve and carve_from:
            n = carve(d["image"], d["disk"], carve_from, carved, known, rows)
            counts = {k: counts[k] + n[k] for k in counts}
        if free:
            c.note("ok", "free space of %s" % d["disk"], "%s of free space examined" % human_bytes(sum(max(0, hi - lo) for lo, hi, _ in carve_from)))
        else:
            c.note("missing", "free space of %s" % d["disk"], "no file system was found whose free space is known, so no deleted files could be looked for")
        if unsure:
            c.note("partial", "free space of %s" % d["disk"], "deleted files are only recovered from ext file systems, not from: %s" % ", ".join(unsure))
    hits_file.close()
    with open(os.path.join(carved, "index.tsv"), "w", encoding="utf-8") as fh:
        fh.write("file\tdisk\toffset\tkind\tbytes\tsha256\tnote\n")
        fh.writelines("\t".join(str(x) for x in r) + "\n" for r in rows)
    if counts["limit"]:
        c.note("partial", "recovered files", "%d more were found than the limit allows" % counts["limit"])
    c.note("ok", "raw disk search", "%d place(s) with an indicator; %d deleted programs and scripts recovered, %d more are copies of files that still exist"
           % (n_hits, counts["saved"], counts["same"]))
    say("  indicators found at %d place(s); deleted files recovered: %d (%d more match existing files)" % (n_hits, counts["saved"], counts["same"]))
    return 0


# ---------------------------------------------------------------------- copies of suspicious files
def cmd_pull(a) -> int:
    case, root = os.path.realpath(a.case), os.path.realpath(a.root)
    out = os.path.join(case, "pulled")
    os.makedirs(out, exist_ok=True)
    rows, budget = [], a.pull_mb * MiB
    for path, why in triage.choose(case, load_ioc_paths(a.ioc)):
        real = os.path.realpath(root + path)
        if not real.startswith(root + os.sep) or not os.path.isfile(real) or path.startswith("/proc/"):
            continue
        st = os.stat(real)
        if st.st_size > min(budget, 64 * MiB):
            rows.append(("", path, why, st.st_size, "%o" % stat.S_IMODE(st.st_mode), st.st_uid, int(st.st_mtime), "", "", "skipped: too large"))
            continue
        name = "%03d_%s" % (len(rows) + 1, re.sub(r"[^A-Za-z0-9._-]", "_", path.strip("/").replace("/", "_"))[-80:])
        with open(real, "rb") as fh:
            data = fh.read()
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(data)
        os.chmod(os.path.join(out, name), 0o400)
        budget -= len(data)
        h = hashlib.sha256(data).hexdigest()
        rows.append((name, path, why, st.st_size, "%o" % stat.S_IMODE(st.st_mode), st.st_uid, int(st.st_mtime), h, h, "complete"))
    with open(os.path.join(out, "index.tsv"), "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write("file\tpath_on_firewall\treason\tsize\tmode\tuid\tmtime\thash_on_firewall\tsha256_of_copy\tstate\n")
        fh.writelines("\t".join(str(x) for x in r) + "\n" for r in rows)
    say("  suspicious files copied into the case: %d" % sum(bool(r[0]) for r in rows))
    return 0


def cmd_info(a) -> int:
    """evidence.txt values for case_info.txt"""
    e = parse_colon_kv(read_text(os.path.join(a.folder, "evidence.txt"), 4 * MiB))
    for k in ("started_utc", "machine", "serial", "status", "imager_version", "method", "boot"):
        if e.get(k):
            print("%s: %s" % (k, sanitize(e[k], 200)))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="xgs_disk.py", description=__doc__.split("\n\n")[0], epilog="xgs_forensic.sh runs this for you.")
    sub = ap.add_subparsers(dest="cmd")
    v = sub.add_parser("verify")
    v.add_argument("folder")
    v.set_defaults(func=cmd_verify)
    i = sub.add_parser("info")
    i.add_argument("folder")
    i.set_defaults(func=cmd_info)
    p = sub.add_parser("prepare")
    p.add_argument("--case", required=True)
    p.add_argument("--mnt", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--evidence", default="")
    p.add_argument("image", nargs="+")
    p.set_defaults(func=cmd_prepare)
    s = sub.add_parser("search")
    s.add_argument("--case", required=True)
    s.add_argument("--work", required=True)
    s.add_argument("--ioc", action="append", default=[])
    s.add_argument("--no-carve", action="store_true")
    s.set_defaults(func=cmd_search)
    q = sub.add_parser("pull")
    q.add_argument("--case", required=True)
    q.add_argument("--root", required=True)
    q.add_argument("--ioc", action="append", default=[])
    q.add_argument("--pull-mb", type=int, default=1024)
    q.set_defaults(func=cmd_pull)
    a = ap.parse_args(argv)
    if not getattr(a, "func", None):
        ap.print_help()
        return 2
    os.umask(0o077)
    try:
        return a.func(a)
    except (OSError, subprocess.SubprocessError) as e:
        traceback.print_exc()
        say("error: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
