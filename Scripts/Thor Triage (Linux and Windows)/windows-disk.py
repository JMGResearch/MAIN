#!/usr/bin/env python3
"""Check a mounted Windows disk. linux-triage.py loads this file by itself:

    sudo python3 -I linux-triage.py --disk /mnt/disk

Windows is switched off meanwhile and nothing on its disk is run, so malware on
it cannot hide anything. The registry, event logs, scheduled tasks, accounts,
WMI, shortcuts and signatures are read straight from their files.
"""
import base64
import calendar
import codecs
import ipaddress
import hashlib
import json
import os
import re
import stat
import struct
import sys
import time
import zlib

for name in ("utf-16-le", "utf-16-be", "utf-16", "utf-8-sig", "latin-1", "cp1252", "rot13"):
    codecs.lookup(name)  # Python loads these when they are first used. Later that could come from the disk.

t = None      # linux-triage.py, which holds everything that both kinds of disk share
ROOT = "/"    # the mounted disk. Every check runs with the disk as its root folder.


class Disk(object):
    """What is known about the Windows on this disk."""
    def __init__(self):
        self.folders = {}      # folder -> {name in lower case: real name}
        self.hives = {}        # name -> Hive
        self.people = []       # {"name", "sid", "folder", "hive", "classes"}
        self.candidates = {}   # file -> set of places that mention it
        self.listed = {}       # hash of a file -> who signed the list that names it
        self.roots = {}        # name of a root certificate -> [certificate]
        self.root_keys = set() # SHA1 of the public keys of all root certificates that Microsoft trusts
        self.facts = {}        # file -> (SHA256, state of its signature, signer)
        self.compressed = set()  # programs that ntfs-3g cannot read, because Windows compressed them
        self.online = set()    # programs that are only in the cloud
        self.damage = {}       # registry file or event log -> number of places in it that cannot be read
        self.own_script = ""   # the sister script for Windows, which contains the patterns it looks for


D = Disk()

EPOCH = 11644473600


def moment(filetime):
    """A Windows time as a Unix time, or 0."""
    seconds = filetime / 1e7 - EPOCH
    return seconds if 0 < seconds < 4102444800 else 0


# ---------------------------------------------------------------- files and folders
def listing(folder):
    if folder not in D.folders:
        try:
            D.folders[folder] = {n.lower(): n for n in os.listdir(folder)}
        except OSError:
            D.folders[folder] = {}
    return D.folders[folder]


def locate(path):
    """The place of C:\\Windows\\x.dll on the mounted disk, or None. Windows ignores upper and lower case, Linux does not."""
    here = ROOT
    for part in re.split(r"[\\/]+", re.sub(r"^[A-Za-z]:", "", path)):
        if part in ("", "."):
            continue
        if part == "..":
            here = os.path.dirname(here.rstrip("/")) or ROOT
            continue
        name = listing(here).get(part.lower()) or long_name(here, part)
        if name is None:
            return None
        here = os.path.join(here, name)
    return here


def long_name(folder, part):
    """The real name behind one like PROGRA~1. Windows still accepts those."""
    if "~" not in part:
        return None
    try:
        # In this order: the ntfs3 driver only finds the short name of a file that it has just looked at.
        numbers = {os.lstat(os.path.join(folder, n)).st_ino: n for n in listing(folder).values()}
        return numbers.get(os.lstat(os.path.join(folder, part.upper())).st_ino)
    except OSError:
        return None


def win(path):
    """The name that Windows uses for a file on the mounted disk."""
    return "C:\\" + path[len(ROOT):].lstrip("/").replace("/", "\\")


def is_there(path):
    """Whether this is a file that can be read. ntfs-3g shows others as links to a number that tells why it cannot read them."""
    if os.path.isfile(path):
        return True
    try:
        m = re.match(r"unsupported reparse tag 0x\w+(\w\w)$", os.readlink(path))
    except OSError:
        return False
    if m and m.group(1) == "1a":
        D.online.add(path)
    elif m and m.group(1) != "1b":  # Those are empty placeholders of Store apps.
        D.compressed.add(path)
    return False


def files_in(folder, pattern=r"."):
    place = locate(folder)
    for name in sorted(listing(place).values()) if place else ():
        full = os.path.join(place, name)
        if re.search(pattern, name, re.I) and is_there(full):
            yield full


def read_any_text(path, limit=8 << 20):
    data = t.read_bytes(path, limit)
    coding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le" if data[1:2] == b"\0" else "utf-8-sig"
    return t.ODD_BREAKS.sub(" ", data.decode(coding, "replace").replace("\0", ""))


def text_of(path, limit=8 << 20):
    """The same, or nothing and a note. One file that cannot be read must not stop a whole check."""
    try:
        return read_any_text(path, limit)
    except OSError as e:
        t.partial("%s could not be read: %s" % (win(path), e.strerror))
        return ""


# ---------------------------------------------------------------- registry
class Damaged(Exception):
    """A registry or log file that does not follow its format."""


def marvin(data):
    """The checksum that Windows puts on each entry of a registry log."""
    low, high = 0x7a4e55c5, 0x82ef4d88
    data = data + b"\x80"
    for (value,) in struct.iter_unpack("<I", data + b"\0" * (-len(data) % 4 + 4)):
        low = low + value & 0xffffffff
        high ^= low
        low = ((low << 20 | low >> 12) & 0xffffffff) + high & 0xffffffff
        high = (high << 9 | high >> 23) & 0xffffffff ^ low
        low = ((low << 27 | low >> 5) & 0xffffffff) + high & 0xffffffff
        high = (high << 19 | high >> 13) & 0xffffffff
    return high << 32 | low


def log_entries(log):
    """(number, [(place in the file, content)]) of each complete entry in a registry log."""
    at = 512
    while log[at:at + 4] == b"HvLE" and at + 40 <= len(log):
        size, _, number, _, count = struct.unpack("<5I", log[at + 4:at + 24])
        if size < 40 + 8 * count or at + size > len(log) or struct.pack("<2Q", marvin(log[at + 40:at + size]), marvin(log[at:at + 32])) != log[at + 24:at + 40]:
            return  # Windows was cut off while it wrote this.
        pages, body = [], at + 40 + 8 * count
        for where, length in struct.iter_unpack("<II", log[at + 40:body]):
            pages.append((4096 + where, log[body:body + length]))
            body += length
        yield number, pages
        at += size


def old_log(log, data):
    """Windows 7 and older: a list of bits, one for every 512 bytes that changed, then their content."""
    bits = log[516:516 + (len(data) - 4096) // 4096]
    at, count = (516 + len(bits) + 511) // 512 * 512, 0
    for i in range(8 * len(bits)):
        if bits[i // 8] >> i % 8 & 1 and at + 512 <= len(log):
            data[4096 + 512 * i:4608 + 512 * i] = log[at:at + 512]
            at, count = at + 512, count + 1
    return count


class Hive(object):
    """A registry file. Only reads, and never trusts an offset or a size in it."""

    def __init__(self, path):
        self.data = t.read_bytes(path, 2 << 30)
        self.name = win(path)
        self.note = ""
        if self.data[:4] != b"regf" or len(self.data) < 8192:
            raise Damaged("%s is not a registry file" % self.name)
        first, second, self.written = struct.unpack("<IIQ", self.data[4:20])
        if first != second:
            self.apply_logs(path, second)
        first = struct.unpack("<I", self.data[36:40])[0]
        self.placed = {first}  # Every key has one place. A second one would send us around in circles.
        self.root = Key(self, first, "")

    def apply_logs(self, path, expected):
        """Windows writes changes to a log first. Add those that did not make it into the main file."""
        entries, data, count, self.data = {}, bytearray(self.data), 0, b""  # They can be large, so keep only one copy.
        for name in (os.path.basename(path) + ".LOG1", os.path.basename(path) + ".LOG2", os.path.basename(path) + ".LOG"):
            real = listing(os.path.dirname(path)).get(name.lower())
            log = t.read_bytes(os.path.join(os.path.dirname(path), real), 1 << 30) if real else b""
            if log[512:516] == b"DIRT":
                count += old_log(log, data)
            for number, pages in log_entries(log):
                entries.setdefault(number, pages)
        number = min([n for n in entries if n >= expected] or [0])
        while number in entries:
            for where, page in entries.pop(number):
                if where + len(page) > len(data):
                    if where + len(page) > len(data) + (64 << 20):
                        break  # No real change is that far outside.
                    data.extend(b"\0" * (where + len(page) - len(data)))
                data[where:where + len(page)] = page
            number, count = number + 1, count + 1
        self.data = bytes(data)
        self.note = "%d changes added from its log" % count if count else "the last changes are missing, because its log could not be used"

    def cell(self, offset):
        """The content of one cell, or nothing if the offset leads nowhere."""
        at = 4096 + offset
        size = abs(struct.unpack("<i", self.data[at:at + 4])[0]) if at + 4 <= len(self.data) else 0
        return self.data[at + 4:at + size] if 8 <= size <= 64 << 20 else b""

    def broken(self):
        """Something is missing here. The check that needed it will say so."""
        D.damage[self.name] = D.damage.get(self.name, 0) + 1

    def get(self, path):
        return self.root.get(path)

    def value(self, path, name, default=None):
        key = self.get(path)
        return key.value(name, default) if key else default


class Key(object):
    def __init__(self, hive, offset, path):
        self.hive, self.path = hive, path
        self.cell = hive.cell(offset)
        if self.cell[:2] != b"nk" or len(self.cell) < 76:
            hive.broken()
            self.cell = b"nk" + b"\0" * 74
        flags, self.written = struct.unpack("<HQ", self.cell[2:12])
        raw = self.cell[76:76 + struct.unpack("<H", self.cell[72:74])[0]]
        self.name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le", "replace")
        self._values = self._keys = None

    @property
    def time(self):
        return moment(self.written)

    def offsets(self, offset, depth=0):
        cell = self.hive.cell(offset)
        kind, count = cell[:2], struct.unpack("<H", cell[2:4])[0] if len(cell) >= 4 else 0
        step = 8 if kind in (b"lf", b"lh") else 4
        for i in range(count if kind in (b"lf", b"lh", b"li", b"ri") and 4 + count * step <= len(cell) else 0):
            found = struct.unpack("<I", cell[4 + i * step:8 + i * step])[0]
            if kind == b"ri":
                if depth < 2:
                    for x in self.offsets(found, depth + 1):
                        yield x
            else:
                yield found

    def keys(self):
        if self._keys is None:
            self._keys, self._names = [], {}
            count, _, offset = struct.unpack("<III", self.cell[20:32])
            listed = 0
            for x in self.offsets(offset) if count else ():
                listed += 1
                if listed > count or listed > 1 << 20:
                    break
                if x not in self.hive.placed:
                    self.hive.placed.add(x)
                    k = Key(self.hive, x, self.path)
                    k.path = (self.path + "\\" + k.name).lstrip("\\")
                    self._keys.append(k)
                    self._names.setdefault(k.name.lower(), k)
            if not len(self._keys) == listed == count:
                self.hive.broken()
        return self._keys

    def get(self, path):
        key = self
        for part in path.split("\\"):
            if part:
                key.keys()
                key = key._names.get(part.lower())
                if key is None:
                    return None
        return key

    def values(self):
        """{name: value}. Text is str, numbers are int, lists are list and anything else is bytes."""
        if self._values is None:
            self._values = {}
            count, offset = struct.unpack("<II", self.cell[36:44])
            cell = self.hive.cell(offset) if count else b""
            for i in range(min(count, len(cell) // 4, 1 << 20)):
                v = self.hive.cell(struct.unpack("<I", cell[4 * i:4 * i + 4])[0])
                if v[:2] != b"vk" or len(v) < 20:
                    continue
                length, size, where, kind, flags = struct.unpack("<HIIIH", v[2:18])
                raw = v[20:20 + length]
                name = raw.decode("latin-1") if flags & 1 else raw.decode("utf-16-le", "replace")
                self._values.setdefault(name, self.decode(kind, self.content(size, where, v[8:12])))
            if len(self._values) != count:
                self.hive.broken()
        return self._values

    def content(self, size, where, inline):
        if size & 0x80000000:
            return inline[:min(4, size & 0x7fffffff)]
        data = self.hive.cell(where) if size else b""
        if size > 16344 and data[:2] == b"db" and len(data) >= 8:  # Long ones come in pieces.
            count, offset = struct.unpack("<HI", data[2:8])
            index = self.hive.cell(offset)
            data = b"".join(self.hive.cell(struct.unpack("<I", index[4 * i:4 * i + 4])[0])[:16344] for i in range(min(count, len(index) // 4, size // 16344 + 1)))
        if len(data) < size:
            self.hive.broken()
        return data[:size]

    @staticmethod
    def decode(kind, data):
        if kind in (1, 2, 6, 7):
            parts = data[:len(data) & -2].decode("utf-16-le", "replace").split("\0")
            return [x for x in parts if x] if kind == 7 else parts[0]
        if kind == 4 and len(data) >= 4:  # Windows ignores what comes after a number.
            return struct.unpack("<I", data[:4])[0]
        if kind == 5 and len(data) >= 4:
            return struct.unpack(">I", data[:4])[0]
        if kind == 11 and len(data) >= 8:
            return struct.unpack("<Q", data[:8])[0]
        return data

    def value(self, name, default=None):
        values = self.values()
        if name in values:
            return values[name]
        return next((v for k, v in values.items() if k.lower() == name.lower()), default)

    def text(self, name=""):
        """A value as text, whatever its type."""
        v = self.value(name)
        return "" if v is None else " | ".join(v) if isinstance(v, list) else v.hex() if isinstance(v, bytes) else str(v)

    def number(self, name):
        """A value as a number, or None if it is missing or of another type."""
        v = self.value(name)
        return v if isinstance(v, int) and v < 1 << 32 else None


def hive(name):
    """SYSTEM, SOFTWARE and the like. Opened once."""
    if name not in D.hives:
        path = locate("Windows\\System32\\config\\" + name)
        if not path:
            raise t.Skip("the registry file %s is missing" % name)
        D.hives[name] = Hive(path)
        if D.hives[name].note:
            t.log("%s: %s" % (name, D.hives[name].note), "WARN" if "missing" in D.hives[name].note else "INFO")
    return D.hives[name]


def control():
    """The settings that Windows used last, for example ControlSet001."""
    key = hive("SYSTEM").get("Select")
    return "ControlSet%03d" % (key and key.number("Current") or 1)


def software(path):
    """A key in the 64-bit and the 32-bit part of SOFTWARE."""
    for part in ("", "WOW6432Node\\"):
        key = hive("SOFTWARE").get(part + path)
        if key:
            yield key


# ---------------------------------------------------------------- signatures
# The public keys of Microsoft's root certificates. Whatever is signed by Microsoft leads up to one of the first four.
# They are part of this script, so that nothing on the disk has to be trusted for them. They are the same on every Windows.
MICROSOFT_KEYS = {
    "Microsoft Root Authority": (
        "qQK9wXDmO/JOGyifl3heMOqiqY0lX/j+lUyjt/6doiA+fFGim6KPYDJr0UJkee6sdslU2vLrnIYcj5+EZrPFa3piI9YdPN4PAZLolsS/LWaammgmmdA6LL8MtVgmwUbnCj44liypKDmo"
        "7EmDQuOED7uabFVhrIJ8oWAtd0zpmbRkO5pQHDEIJBSfqeeRKxjmPZhjFGBYBWWfHTdSh/en75QCxhvTv1VFs4mAvzrsVJROrv2nem10Tq8YzJYJKCEAV5BgaTe7SxIHPFb/W/ukZgoI"
        "ptKBVlfvtjteFoF3BNr2vq6Alf6wzX/WpxpyXDzKvPAIoyIwswaFybMgdxOF3w=="),
    "Microsoft Root Certificate Authority": (
        "8136gGfUWqepDCyQINA1CDx1hM23B4mcidrezsNg+pFoWp6UcSkYdnzC4MgldpQOWPoENDbm36/3gLrpWAsrk+WdBeN3IpH3NGQ8IpEdXuEJkLwU/vx1WBnhebcHkqOuiFkI2J8HygNY"
        "/GgpbTLX0qjLS/zhC0gyT+bruK1P5FxvE5SZ25XVdduoGreUkbR3W/VIDI9qeX0UcAR9ba+Q9dpw2Ee3v5svbOcFt+ERYKx5kRR8xdam5OF+1cN+5ZLSPAC1NoLeeeFt87Vu+J8zyctS"
        "fXOYNtuLoWuilZebo97CTSb/BpZnJQbI56zk7hIzlTGZyDUITjTKeVPVtb5jMllANsClTgRNPdtbBzPkWL/vP1Nk2EJZNVf9D0V8JARNntY4dBGXIpDOaER0km/VS2+whuPHNkKg0PzB"
        "wFr5o2G5MEdxlgoWsJHAQpXvEH8oauMqH7HkzQM/d3EExyD8SQ8dRYik18t+iK2OLexF28RRBMkq/OyGnpoRl1vezlOI5uK3/ayVwihA2+8EkN+BMznZskWlI4cGpVWJMbsGLWAOQRh9"
        "Hy61l8sR6xXVJKWU7xUUif1Lc/oyW/zRMwD5WWJwBzLqLqtALXvK3SFnGzCZjxaqI6hB0bBuEZs2xN5AdJzhWGXBYB56WzjIj7sEJnzUFkDltmtsqob9AL/OwTU="),
    "Microsoft Root Certificate Authority 2010": (
        "uQieKOTk7AZOUGizQcV76662jq+BuiJEH2U0aUy+cEAX8hZ74nn9hu0NOfQbqK2SkB7LPXaPWtm1kRAuPAWNim0kVOcf7Vatg7RQnBWlF3SIWSD8CMWEdtNo1G8oeM5cuPNQkET/42Nf"
        "vqGaLJYVBNYH/h6EIeBCMRHEKDaUz1CkYp7J1qtxALJbDOaW1AoklvX/xtW3G9fLtyFirxLcoV034xr7GkaYwJvA52MfKgiTAn4eao7ynxiJ5CKForGEV0D/9Q7Yb5zt4kUxAc0X6X+w"
        "gUXjqiFAJqFyqqdPPAEFfu6DWLFeBmOZYpF4grcNkwwkarQb2yfsX5UEP5NKMPWXGLOn+RmnkzMdAcjbIlJc1yXJRvmi+4dZQ76bYrGNLYZEGkaseGF+MAn6ronEQSoiZgOROUWcx4sM"
        "qMoNL/tS6gz3YzMjnf6wH61n1qdQA8YEcGO1LLGGWkO3+675biluISFBJgaMycPusMKFk6G5hdnmMmxLTD/WXaPltZ13w5zAVbd0AOO4OKuDl1DhmkIkHcbAozDRGlrIUjT3c/HHGB8z"
        "rXrsy0Fg8yOUIMJIRaxcUcYugMLidxW9hYftNp2Wke4AtaNw7J/jjYBog3a6r11wUiIW4mb7urPFwvc+L3emyt7BpsZITMM3USPTJ9e4TnCW8KFEdq94z5rhZhM="),
    "Microsoft Root Certificate Authority 2011": (
        "soBBqjU4TRNyMmgiTbiy8f/VUrxsx/XSSow27tHCXH6Miq6vEyhvwHPjOs7QJahaOm3vqLhZqxMjaM0MKYfRb4Bcj0R/XZABUlisUcVfKofc3NgKHcEDuXuwVuij3mRhwp7483y57A21"
        "VP5MtmVPiPCcSJkMQgsJfDFZF3kGeCiNiTpMAyW+cWpcC+eEYKSZIuPSr4Skp/vRmO0Mqd6UieEOoNzAzpk96ghSu1Z55B+Euh64tMRJXE8xS4fd3QVnJpmA4HERo7ilQeKkU7n3MimD"
        "DBO/Nl4Es0tDRy9r4pEe05hP3UIHyOgdEvyZqWs+kn7I1mk6/GS9tgmdyv0MC6Kbd2BLA5SkMGkS1kItwUFMytyq/Y9bg0aa2fyx0eOzyX9Ies0k8EGPXHTQrLAQIAZJt8ctIchX49CG"
        "8wNo+9DOccGJmUpkAWz97DCRz0E8ksfluoYdYYTHX4M5Yq60ki9H8wv4VeugH1nQu3SbHtB25vLpBtcQ6Ppk3mnGNZaIAvBGuD8nmW/LcYkpNfdIFgI1j9V5fE0Cz1/rioNPRXGI+akN"
        "TnLpwpwHz0kbTgQOY1GMXtgAwVUstsbgwmVOyTQ59ZyzxH7oYW4TXxXEX9l+7R3O7kTsyy6Gsew49nDtq1wTwdkPDceAslXtNPesm+TD2udHPKa1jzHfxUuv6/E="),
    "Microsoft Identity Verification Root Certificate Authority 2020": (
        "s5EqB4MGZ/2eneDHwLek5kIEfw+m21/71VrXRaD7dwvwgPOmbVpNeVPYoIaEV0Ugx6JU+8eiv4rHbjXzohXEL07jSoWWSQ3/vpnYFPa8JwfuQpsr9QuSBuT9aRNlqJFy8piE64M9DuTX"
        "cRJIIcsN7fZHSbeb+cnHF7aET/+4rJrXc2dJheOGvTdA0CWG1N61wm1iatWpeLwtb0n55WwUFP0Ux9NlFjfey268XimN/WKbFSzWBea5iTIzo2LH19ZSZwjELvRWK54Lh8zsp7SmqusF"
        "zRlXpToLBCcckWeeLWItLx6+2sAgywQZyjP7ib6Y4nKgcjW+eeGcg2/kbRdvkPM9AIZ1OI7Q4Emau9vT+DDK1VeIaE1y079tf3HY/b0NrpJkSLdbb3kmtc2blSGE0e8PMj17V4zzRQdM"
        "fOBeGA41dottnss2dKsF+OBzXTJWlGeXJQrGNT2Ul+fBRIuA/cH49HQZ5TD2BvshVz4GHItrFYYnSXuCk8pZ6HVH6D849MdTeaC2tOJcUe+9XzjBE+Z4DJVaLsVAWSjMDyTA7LoJdyOZ"
        "OKa2HNrHuiC21zfYfzevCOM7cdtucxt9mXKw5IYzWXS1FgB7UG3GhhPa/cQ5gj0kAJpg2rqUwAVRLDSsUJkTh7uzBYCyTTACXLgmg120Y3PvriOVT2AovjfVW6U="),
}
MICROSOFT_KEYS = {name: int.from_bytes(base64.b64decode(key), "big") for name, key in MICROSOFT_KEYS.items()}
FOR_ANYONE = "Microsoft Identity Verification Root Certificate Authority 2020"  # Leads to companies that Microsoft checked.
# Microsoft signs these for hardware makers and antivirus companies. The program itself is not from Microsoft.
SIGNED_FOR_OTHERS = re.compile(r"Hardware Compatibility|Early Launch|UEFI", re.I)
KNOWN_ISSUERS = re.compile(r"microsoft|digicert|sectigo|comodo|usertrust|globalsign|entrust|certum|asseco|ssl\.com|verisign|symantec|thawte|godaddy|starfield|"
                           r"geotrust|trustwave|securetrust|quovadis|swisssign|identrust|harica|telesec|t-systems|actalis|certigna|e-tugra|globaltrust|a-trust|buypass|izenpe", re.I)
HASHES = {"2b0e03021a": "sha1", "608648016503040201": "sha256", "608648016503040202": "sha384", "608648016503040203": "sha512", "2a864886f70d0205": "md5"}
RSA_WITH = {"2a864886f70d010105": "sha1", "2a864886f70d01010b": "sha256", "2a864886f70d01010c": "sha384", "2a864886f70d01010d": "sha512", "2a864886f70d010104": "md5",
            "2b0e03021d": "sha1", "2b0e030203": "md5"}   # The last two are older names, still found in files from before 2011.
# A hash of a file as signatures and signed lists store it, with its type in front: SHA1, SHA256, SHA384 or SHA512.
LISTED_HASH = re.compile(b"\x06\x05" + re.escape(bytes.fromhex("2b0e03021a")) + b"(?:\x05\x00)?\x04\x14(.{20})|" + b"|".join(
    b"\x06\x09" + re.escape(bytes.fromhex("6086480165030402" + kind)) + b"(?:\x05\x00)?\x04" + bytes([size]) + b"(.{%d})" % size for kind, size in (("01", 32), ("02", 48), ("03", 64))), re.S)
CP1252 = {n: ord(c) for n in range(0x80, 0xa0) for c in bytes([n]).decode("cp1252", "ignore")}
# The public key of a root certificate in Microsoft's signed list of them, as a SHA1.
LISTED_KEY = re.compile(re.escape(bytes.fromhex("060a2b060104018237" "0a0b143116" "0414")) + b"(.{20})", re.S)


class Der(object):
    """One element of the format that signatures use."""
    def __init__(self, data, at=0, end=None):
        end = len(data) if end is None else end
        if at + 2 > end:
            raise Damaged("signature is cut off")
        self.data, self.start, self.tag = data, at, data[at]
        size, at = data[at + 1], at + 2
        if size & 0x80:
            n = size & 0x7f
            if not 0 < n <= 4 or at + n > end:
                raise Damaged("signature has a bad length")
            size, at = int.from_bytes(data[at:at + n], "big"), at + n
        self.at, self.end = at, at + size
        if self.end > end:
            raise Damaged("signature is cut off")

    @property
    def body(self):
        return self.data[self.at:self.end]

    @property
    def raw(self):
        return self.data[self.start:self.end]

    def parts(self):
        out, at = [], self.at
        while at < self.end:
            out.append(Der(self.data, at, self.end))
            at = out[-1].end
        return out


def rsa_ok(certificate, digest_name, message, signature):
    """Check an RSA signature with the public key of a certificate."""
    modulus, exponent = certificate["key"]
    size = (modulus.bit_length() + 7) // 8
    if not digest_name or not modulus or exponent > 1 << 33 or len(signature) != size or size > 1024:
        return False
    block = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    digest = hashlib.new(digest_name, message).digest()
    return block[:2] == b"\0\1" and re.match(b"\0\1\xff{8,}\0", block) is not None and block.endswith(digest) and len(block) - block.index(b"\0", 2) - 1 <= len(digest) + 19


def is_authority(certificate):
    """Whether this certificate may sign others. A stolen or bought one for programs may not."""
    return re.search(b"\x06\x03\x55\x1d\x13(\x01\x01\xff)?\x04.\x30.\x01\x01\xff", certificate["signed"], re.S) is not None


FOR_PROGRAMS, FOR_STAMPS = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x03", b"\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x08"


def is_for(certificate, use):
    """Whether it may sign programs or time stamps. Certificates for websites are free, and may not."""
    uses = certificate["signed"].find(b"\x06\x03\x55\x1d\x25")
    return certificate["signed"].find(use, uses) >= 0 if uses >= 0 else use != FOR_STAMPS


def der_time(der):
    """A date in a certificate or signature as a Unix time."""
    text = re.match(r"\d{10,14}|", der.body.decode("latin-1")).group(0)
    if der.tag == 0x17:
        text = ("19" if text[:2] >= "50" else "20") + text
    if len(text) < 12:
        raise Damaged("a date cannot be read")
    text = text.ljust(14, "0")
    return calendar.timegm(tuple(int(text[a:b]) for a, b in ((0, 4), (4, 6), (6, 8), (8, 10), (10, 12), (12, 14))))


def read_certificate(der):
    outer = der.parts()
    fields = outer[0].parts()
    if fields[0].tag == 0xa0:
        fields = fields[1:]
    names = {}
    for key, field in (("issuer", fields[2]), ("subject", fields[4])):
        found = {}
        for group in field.parts():
            for pair in group.parts():
                oid, text = pair.parts()[:2]
                kind = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O"}.get(oid.body)
                if kind:
                    found[kind] = text.body.decode("utf-16-be" if text.tag == 0x1e else "utf-8", "replace")
        names[key] = found
    key = (0, 0)
    algorithm, bits = fields[5].parts()[:2]
    if algorithm.parts()[0].body.hex() == "2a864886f70d010101":
        numbers = Der(bits.body, 1).parts()
        key = (int.from_bytes(numbers[0].body, "big"), int.from_bytes(numbers[1].body, "big"))
    return {"serial": fields[0].body, "issuer_raw": fields[2].raw, "subject_raw": fields[4].raw, "issuer": names["issuer"], "subject": names["subject"],
            "valid": [der_time(x) for x in fields[3].parts()[:2]], "key": key, "key_id": hashlib.sha1(bits.body[1:]).digest(), "signed": outer[0].raw, "signature": outer[2].body[1:],
            "method": RSA_WITH.get(outer[1].parts()[0].body.hex()), "sha1": hashlib.sha1(der.raw).hexdigest()}


def check_signature(blob, use=FOR_PROGRAMS):
    """Read one signature block. Returns (state, signer, hashes of the files it is for).

    microsoft  signed by Microsoft, checked up to its root certificate
    signed     signed by someone else, checked up to a root certificate that Windows or this Linux trusts
    claimed    intact, and the issuer has a well-known name, but its root certificate is not here to check it
    expired    as above, but nothing proves that it was made while its certificate was valid
    odd        anything else, with the reason in place of the signer"""
    content = Der(blob).parts()[1].parts()[0].parts()
    inner = content[2].parts()
    if len(inner) < 2:
        return "odd", "it does not say what it is for", set()
    signed = inner[1].parts()[0]
    certificates = [read_certificate(c) for field in content[3:] if field.tag == 0xa0 for c in field.parts() if c.tag == 0x30]
    info = content[-1].parts()[0].parts()
    state, name, signer = check_signer(info, signed.body, certificates, use)
    if use == FOR_PROGRAMS and state in ("signed", "claimed") and signer["valid"][1] < t.S.now:
        # Stolen certificates are used long after they ran out. Only a time stamp from another company proves that it was in time.
        stamps = time_stamps(info, certificates)
        good = [s for when, s in stamps if signer["valid"][0] <= when <= signer["valid"][1]]
        if not good:
            return "expired", "the certificate of %s %s" % (name, "was not valid when this was signed" if stamps else "ran out, and nothing proves that this was signed before"), listed_hashes(signed.raw)
        state = "claimed" if "claimed" in (state, min(good, key=lambda s: s == "claimed")) else state
    return state, name, listed_hashes(signed.raw)


def time_stamps(info, certificates):
    """[(time, state)] of the time stamps of a signature that can be believed."""
    found = []
    rest = info[4:] if info[3].tag == 0xa0 else info[3:]
    for extra in rest[2].parts() if len(rest) > 2 else ():
        kind, values = extra.parts()[:2]
        for value in values.parts():
            try:
                if kind.body.hex() == "2a864886f70d010906":        # The old kind is a second signature of the signature.
                    fields = value.parts()
                    state = check_signer(fields, rest[1].body, certificates, FOR_STAMPS)[0]
                    when = next(a.parts()[1].parts()[0] for a in fields[3].parts() if a.parts()[0].body.hex() == "2a864886f70d010905")
                elif kind.body.hex() == "2b060104018237030301":    # The new kind is a signed document of its own.
                    state, _, hashes = check_signature(value.raw, FOR_STAMPS)
                    document = Der(value.parts()[1].parts()[0].parts()[2].parts()[1].parts()[0].body)
                    when = next(x for x in document.parts() if x.tag == 0x18)
                    if not hashes & {hashlib.new(n, rest[1].body).digest() for n in ("sha1", "sha256", "sha384", "sha512")}:
                        continue
                else:
                    continue
                if state != "odd":
                    found.append((der_time(when), state))
            except (Damaged, IndexError, ValueError, StopIteration):
                continue
    return found


def check_signer(info, content, certificates, use):
    """(state, signer, certificate) for one signature of this content."""
    issuer, serial = info[1].parts()[:2]
    signer = next((c for c in certificates if c["serial"] == serial.body and c["issuer_raw"] == issuer.raw), None)
    if not signer:
        return "odd", "its certificate is missing", None
    digest_name = HASHES.get(info[2].parts()[0].body.hex())
    if not digest_name:
        return "odd", "unknown kind of hash", signer
    if info[3].tag == 0xa0:
        claimed = [a.parts()[1].parts()[0].body for a in info[3].parts() if a.parts()[0].body.hex() == "2a864886f70d010904"]
        if hashlib.new(digest_name, content).digest() not in claimed:
            return "odd", "the signature does not fit its content", signer
        message, rest = b"\x31" + info[3].raw[1:], info[4:]
    else:
        message, rest = content, info[3:]
    name = signer["subject"].get("O") or signer["subject"].get("CN") or "?"
    if use and not is_for(signer, use):
        return "odd", "the certificate of %s is not for %s" % (name, "programs" if use == FOR_PROGRAMS else "time stamps"), signer
    checked = signer["key"][0] != 0   # Only RSA can be checked here. Nearly all signatures of programs use it.
    if checked and not rsa_ok(signer, digest_name, message, rest[1].body):
        return "odd", "the signature is not valid", signer
    full_name = "%s (%s)" % (name, signer["subject"].get("CN")) if name == "Microsoft Corporation" else name
    # Follow the certificates up. Each one must have signed the one before.
    top = signer
    for _ in range(8):
        def made_by(maker):
            return rsa_ok(maker, top["method"], top["signed"], top["signature"])
        above = top["issuer"].get("CN", "")
        if above in MICROSOFT_KEYS and made_by({"key": (MICROSOFT_KEYS[above], 65537)}):
            if not checked:
                break
            if name == "Microsoft Corporation" and above != FOR_ANYONE and not SIGNED_FOR_OTHERS.search(signer["subject"].get("CN", "")):
                return "microsoft", name, signer
            return "signed", full_name, signer
        root = next((r for r in D.roots.get(top["issuer_raw"], ()) if r["sha1"] == top["sha1"] or made_by(r)), None)
        if root:
            if not checked:
                break
            if root["added"]:
                return "odd", "%s, trusted only because %s was added on this PC" % (name, root["subject"].get("CN") or "a certificate"), signer
            return "signed", full_name, signer
        above = next((c for c in certificates if c["subject_raw"] == top["issuer_raw"] and c["sha1"] != top["sha1"]), None)
        if not above:
            break
        if checked and above["key_id"] in D.root_keys and made_by(above):
            return "signed", full_name, signer   # Another certificate for the same key as one that Windows trusts.
        if not is_authority(above):
            if above["subject_raw"] == above["issuer_raw"]:
                break   # A root certificate from the time before they said so.
            return "odd", "%s is not allowed to sign for others" % (above["subject"].get("CN") or "?"), signer
        if above["key"][0] and top["method"]:
            if not made_by(above):
                return "odd", "its certificates do not belong together", signer
        else:
            checked = False
        top = above
    if signer["subject_raw"] == signer["issuer_raw"]:
        return "odd", "%s made its own certificate" % name, signer
    above = ("%s %s" % (top["issuer"].get("O", ""), top["issuer"].get("CN", ""))).strip() or "?"
    if checked and top["method"] and (top["issuer_raw"] in D.roots or re.search(r"microsoft(?!.*code verification root)", above, re.I)):
        return "odd", "issued to %s by someone who only uses the name %s" % (name, above), signer   # The real one is known, and did not sign this.
    return ("claimed", name, signer) if KNOWN_ISSUERS.search(above) else ("odd", "issued to %s by the unknown %s" % (name, above), signer)


def listed_hashes(data):
    return {h for found in LISTED_HASH.findall(data) for h in found if h}


def read_program(path):
    """Layout of a program file: what to leave out of its hash, and its signature block."""
    with open(path, "rb", opener=t.opener) as f:
        head = f.read(4096)
        size = os.fstat(f.fileno()).st_size
        if head[:2] != b"MZ" or len(head) < 64:
            return None
        pe = struct.unpack("<I", head[60:64])[0]
        if pe + 300 > len(head):
            f.seek(pe)
            head = b"\0" * pe + f.read(4096) if pe < 1 << 20 else b""
        if head[pe:pe + 4] != b"PE\0\0" or len(head) < pe + 200:
            return None
        optional = pe + 24
        wide = head[optional:optional + 2] == b"\x0b\x02"
        table = optional + (144 if wide else 128)
        where, length = struct.unpack("<II", head[table:table + 8])
        known = struct.unpack("<I", head[optional + (108 if wide else 92):optional + (112 if wide else 96)])[0]
        blob = b""
        if known > 4 and where and length > 8 and where + length <= size and length < 16 << 20:
            f.seek(where)
            blob = f.read(length)
        else:
            where, table = size, table if known > 4 else None
        return {"checksum": optional + 64, "table": table, "end": where, "blob": blob, "size": size}


def program_hashes(path, layout, kinds=("sha1", "sha256")):
    """SHA256 of the whole file, and the hashes that signatures use, which leave the signature itself out."""
    full, one, two = hashlib.sha256(), hashlib.new(kinds[0]), hashlib.new(kinds[1])
    cuts = []
    if layout:
        cuts = [(layout["checksum"], layout["checksum"] + 4), (layout["end"], layout["end"] + len(layout["blob"]))]
        if layout["table"]:
            cuts.insert(1, (layout["table"], layout["table"] + 8))
    with open(path, "rb", opener=t.opener) as f:
        at = 0
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            full.update(block)
            done, view = 0, memoryview(block)
            for start, stop in cuts + [(at + len(block), 0)]:
                start = min(max(start - at, done), len(block))
                one.update(view[done:start])
                two.update(view[done:start])
                done = max(start, min(stop - at, len(block)))
            at += len(block)
    hashes = {one.digest(), two.digest()}
    if layout and not layout["blob"] and layout["size"] % 8:
        # Some lists count the file as if it were filled up to a multiple of 8.
        for h in (one, two):
            h.update(b"\0" * (8 - layout["size"] % 8))
            hashes.add(h.digest())
    return full.hexdigest(), hashes


def script_hashes(path):
    """The hashes of a PowerShell script as its signature counts them, and the signature at its end."""
    raw, hashes, blob = t.read_bytes(path, 16 << 20), set(), b""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        bodies = [raw.decode("utf-16-le" if raw[:1] == b"\xff" else "utf-16-be", "replace")]
    else:  # A mark at the start says that it is UTF-8, and is part of the hash. Without it, Windows reads the old way.
        bodies = [raw.decode("utf-8", "replace")] + ([] if raw[:3] == b"\xef\xbb\xbf" else [raw.decode("latin-1").translate(CP1252)])
    for body in bodies:
        m = re.search(r"\r?\n(#|<!--) SIG # Begin signature block(?: -->)?\r?\n(.*?)\1 SIG # End signature block", body, re.S)
        plain = (body[:m.start()] if m else body).encode("utf-16-le", "surrogatepass")
        hashes |= {hashlib.sha1(plain).digest(), hashlib.sha256(plain).digest()}
        try:
            blob = base64.b64decode(re.sub(r"[#\s]|<!--|-->", "", m.group(2))) if m else b""
        except ValueError:
            blob = b"?"
    return hashes, blob


def hidden_data(table):
    """How much there is besides the signature in the part of a program that holds it. Windows does not check that part, so malware hides there."""
    try:
        end = 8 + Der(table[8:]).end
    except Damaged:
        end = 8
    return len(table[end:].strip(b"\0"))


def signature_of(path):
    """(SHA256 of the file, state, signer). The states of check_signature, and:

    changed  the file is not the one that was signed
    stuffed  the part that holds its signature also holds other data
    none     a program without a signature
    unknown  a kind of file that cannot be checked here"""
    layout = read_program(path)
    sha256, hashes = program_hashes(path, layout)
    blob = b""
    if layout and layout["blob"]:
        size, _, kind = struct.unpack("<IHH", layout["blob"][:8])
        blob = layout["blob"][8:size] if kind == 2 else b""
    elif re.search(r"\.(ps1|psm1|psd1|ps1xml)$", path, re.I):
        more, blob = script_hashes(path)
        hashes |= more
    hidden = hidden_data(layout["blob"]) if layout and layout["blob"] else 0
    if hidden > 4096:  # Some installers keep a short note there.
        return sha256, "stuffed", "%d KB of other data" % (hidden // 1024)
    for h in hashes:
        if h in D.listed:
            return (sha256,) + D.listed[h]
    if not blob:
        return sha256, "none" if layout else "unknown", ""
    try:
        state, signer, expected = check_signature(blob)
    except (Damaged, IndexError, ValueError, struct.error) as e:
        return sha256, "odd", "damaged signature (%s)" % e
    if state == "odd":
        return sha256, state, signer
    if not expected:
        return sha256, "odd", "it does not say which file it is for"
    if not hashes & expected and layout and any(len(h) > 32 for h in expected):  # Rare, so only worked out when it is needed.
        hashes |= program_hashes(path, layout, ("sha384", "sha512"))[1]
    if not hashes & expected:
        return sha256, "changed", signer
    return sha256, state, signer


def add_roots(pairs):
    """Remember root certificates: (certificate, whether it was added on this PC)."""
    for data, added in pairs:
        try:
            c = read_certificate(Der(data))
        except (Damaged, IndexError, ValueError):
            continue
        c["added"] = added
        same = D.roots.setdefault(c["subject_raw"], [])
        if c["key"][0] and not any(r["sha1"] == c["sha1"] and not r["added"] for r in same):
            same.append(c)


def linux_roots():
    """The root certificates that the Linux running this trusts. Nobody can have changed them from the disk."""
    for path in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.pem"):
        try:
            body = t.read(path)
        except OSError:
            continue
        return [(base64.b64decode(b), False) for b in re.findall(r"-----BEGIN CERTIFICATE-----([\w+/=\s]+)-----END CERTIFICATE-----", body)]
    return []


def stored_certificate(key):
    """{number: content} of a certificate in the registry. Number 32 is the certificate itself."""
    blob, at, parts = key.value("Blob"), 0, {}
    while isinstance(blob, bytes) and at + 12 <= len(blob):
        number, _, size = struct.unpack("<3I", blob[at:at + 12])
        parts[number] = blob[at + 12:at + 12 + size]
        at += 12 + size
    return parts


def read_catalogs():
    """Windows keeps the hashes of its own files in signed lists. Only lists with a valid signature count."""
    stores = hive("SOFTWARE").get("Microsoft\\SystemCertificates")
    # Microsoft keeps a signed list of the root certificates that Windows may trust. Malware can add certificates, but not change the list.
    place = stores.get("AuthRoot\\AutoUpdate") if stores else None
    signed_list = place.value("EncodedCtl") if place else None
    try:
        known = set(re.findall(b"\x04\x14(.{20})", signed_list, re.S)) if isinstance(signed_list, bytes) and check_signature(signed_list, None)[0] == "microsoft" else None
    except (Damaged, IndexError, ValueError, struct.error):
        known = None
    if known is None:
        t.partial("the list of trusted root certificates could not be checked")
    else:
        D.root_keys = set(LISTED_KEY.findall(signed_list))
    for name in ("ROOT", "AuthRoot"):
        key = stores.get(name + "\\Certificates") if stores else None
        found = [stored_certificate(k).get(32, b"") for k in (key.keys() if key else ())]
        # Without the list, those that Windows adds by itself are believed. They have a place of their own.
        add_roots((c, name == "ROOT" if known is None else hashlib.sha1(c).digest() not in known) for c in found)
    folder = locate("Windows\\System32\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}")
    if not folder:
        raise t.Skip("no signed file lists on this disk")

    def one(path):
        try:
            return (path,) + check_signature(t.read_bytes(path, 64 << 20))
        except (OSError, Damaged, IndexError, ValueError, struct.error) as e:
            return path, "odd", str(e), ()
    states = {}
    for path, state, signer, hashes in filter(None, t.parallel(one, list(files_in(folder[len(ROOT):], r"\.cat$")))):
        states[state] = states.get(state, 0) + 1
        if state != "odd":
            for h in hashes:
                if state == "microsoft" or D.listed.get(h, ("expired",))[0] == "expired":
                    D.listed[h] = (state, signer)
        if state in ("odd", "expired"):
            yield {"file": win(path), "signature": state, "signer": signer}
    t.log("%d file hashes from signed lists (%s)" % (len(D.listed), ", ".join("%d %s" % (n, s) for s, n in sorted(states.items()))))
    if not states.get("microsoft"):
        t.partial("no list is signed by Microsoft as far as this can tell, so Windows files may look foreign")


# ---------------------------------------------------------------- shortcuts, tasks and event logs
def id_list(data):
    """The path in the first part of a shortcut, where every folder on the way is one entry."""
    parts, at = [], 0
    while at + 2 <= len(data):
        size = struct.unpack("<H", data[at:at + 2])[0]
        if size < 3 or at + size > len(data):
            break
        item, at = data[at + 2:at + size], at + size
        if item[0] & 0x70 == 0x20:
            parts = [item[1:].split(b"\0")[0].decode("latin-1").rstrip("\\")]
        elif item[0] & 0x70 == 0x30 and len(item) > 14:
            name = item[12:].decode("utf-16-le", "replace").split("\0")[0] if item[0] & 4 else item[12:].split(b"\0")[0].decode("latin-1")
            more = item.find(b"\x04\0\xef\xbe")  # Newer versions add the long name in a block of its own.
            if more >= 4:
                version = struct.unpack("<H", item[more - 2:more])[0]
                skip = {3: 16, 7: 34, 8: 38}.get(version, 42 if version > 8 else 0)
                name = item[more + skip:].decode("utf-16-le", "replace").split("\0")[0] if skip else name
            parts.append(name)
    return "\\".join(parts) if parts and re.match(r"[A-Za-z]:$", parts[0]) else ""


def read_shortcut(path):
    """(every program that a .lnk file names, its arguments). They should all be the same. Malware makes them differ."""
    data = t.read_bytes(path, 1 << 20)
    if len(data) < 76 or data[:4] != b"\x4c\0\0\0":
        raise Damaged("not a shortcut")
    flags = struct.unpack("<I", data[20:24])[0]
    at, listed, linked = 76, "", ""
    if flags & 1:
        size = struct.unpack("<H", data[at:at + 2])[0]
        listed = id_list(data[at + 2:at + 2 + size])
        at += 2 + size
    if flags & 2:
        size, header, kind, _, base, _, rest = struct.unpack("<7I", data[at:at + 28])
        if kind & 1 and base < size:
            linked = data[at + base:at + size].split(b"\0")[0].decode("latin-1")
            if header >= 0x24:
                wide = struct.unpack("<I", data[at + 28:at + 32])[0]
                linked = data[at + wide:at + size].decode("utf-16-le", "replace").split("\0")[0] or linked
        at += size
    if listed and all(re.search(r"[^\x00-\x7f]", x) for x in (listed, linked)):
        linked = ""   # The same name in the old alphabet of another country, which cannot be compared.
    texts = {}
    for bit, name in ((4, "name"), (8, "relative"), (16, "folder"), (32, "arguments"), (64, "icon")):
        if flags & bit:
            count = struct.unpack("<H", data[at:at + 2])[0]
            width = 2 if flags & 128 else 1
            texts[name] = data[at + 2:at + 2 + count * width].decode("utf-16-le" if width == 2 else "latin-1", "replace")
            at += 2 + count * width
    # An extra block can name the target with variables in it. Windows then uses that one.
    extra = data.find(struct.pack("<II", 0x314, 0xa0000001), at)
    named = data[extra + 268:extra + 788].decode("utf-16-le", "replace").split("\0")[0].strip('"') if extra >= 0 else ""
    targets = [x for x in ((named, listed, linked) if flags & 0x200 else (listed, linked, named)) if x]
    return list(dict.fromkeys(targets)) or [x for x in (texts.get("relative"),) if x], texts.get("arguments", "").rstrip("\0")


def shortcut(path):
    """What a .lnk file starts, as one command."""
    targets, arguments = read_shortcut(path)
    return ('"%s" %s' % (targets[0] if targets else "", arguments)).strip()


def xml_fields(text, *names):
    """The text of some simple elements. Enough for the files that Windows writes, without following anything they refer to."""
    def plain(value):
        value = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", value, flags=re.S)
        for a, b in (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'")):
            value = value.replace(a, b)
        value = re.sub(r"&#(x?)([0-9a-fA-F]{1,6});", lambda m: chr(min(0x10ffff, int(m.group(2), 16 if m.group(1) else 10))) if m.group(1) or m.group(2).isdigit() else "", value)
        return value.replace("&amp;", "&").strip()
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return [[plain(v) for v in re.findall(r"<%s(?:\s[^>]*)?>(.*?)</%s>" % (n, n), text, re.S)] for n in names]


class EventLog(object):
    """Reads .evtx files. Each event comes back as (number, time, {name: value}, record number)."""

    def __init__(self, path):
        self.file = open(path, "rb", opener=t.opener)
        head = self.file.read(4096)
        if head[:8] != b"ElfFile\0" or len(head) < 4096:
            self.file.close()
            raise Damaged("not an event log")
        self.blocks = struct.unpack("<H", head[42:44])[0]
        self.bad = 0   # number of blocks with damage

    def events(self, wanted):
        """All events whose number is in wanted. Other events are skipped early, which is much faster."""
        self.file.seek(4096)
        while True:
            chunk = self.file.read(65536)
            if not chunk:
                break
            self.blocks -= 1
            if not chunk.strip(b"\0"):
                continue   # not used yet
            chunk = chunk.ljust(65536, b"\0")
            templates, at, (used, checksum) = {}, 512, struct.unpack("<II", chunk[48:56])
            damaged = chunk[:8] != b"ElfChnk\0" or zlib.crc32(chunk[512:used]) != checksum
            while at + 28 <= 65536:
                size, number, when = struct.unpack("<IQQ", chunk[at + 4:at + 24])
                if chunk[at:at + 4] != b"\x2a\x2a\0\0" or size < 28 or at + size > 65536:
                    if at >= used:
                        break
                    damaged, at = True, chunk.find(b"\x2a\x2a\0\0", at + 1)   # Go on behind the damaged place.
                    if at < 0:
                        break
                    continue
                try:
                    event = read_event(chunk, at + 24, at + size - 4, templates, wanted)
                    if event:
                        yield event[0], moment(when), event[1], number
                except (Damaged, IndexError, ValueError, struct.error, RecursionError):
                    damaged = damaged or at < used   # Behind that there can be pieces of older events.
                at += size
            self.bad += damaged
        self.bad += max(0, self.blocks)   # The end of the file is missing.
        self.file.close()


NUMBERS = {3: "<b", 4: "<B", 5: "<h", 6: "<H", 7: "<i", 8: "<I", 9: "<q", 10: "<Q", 11: "<f", 12: "<d", 20: "<I", 21: "<Q"}


def event_value(kind, data):
    if kind == 0 or not data:
        return ""
    if kind == 1:
        return data.decode("utf-16-le", "replace").rstrip("\0")
    if kind == 2:
        return data.decode("latin-1").rstrip("\0")
    if kind in NUMBERS and len(data) == struct.calcsize(NUMBERS[kind]):
        return struct.unpack(NUMBERS[kind], data)[0]
    if kind == 13:
        return any(data)
    if kind == 15 and len(data) == 16:
        return "{%08x-%04x-%04x-%s-%s}" % (struct.unpack("<IHH", data[:8]) + (data[8:10].hex(), data[10:].hex()))
    if kind == 17 and len(data) == 8:
        return t.when(moment(struct.unpack("<Q", data)[0]))
    if kind == 19:
        return sid(data)
    if kind == 0x81:
        return data.decode("utf-16-le", "replace").rstrip("\0").replace("\0", " | ")
    return data.hex()


def sid(data):
    if len(data) < 8 or len(data) < 8 + 4 * data[1]:
        return data.hex()
    return "-".join(["S", str(data[0]), str(int.from_bytes(data[2:8], "big"))] + [str(x) for x in struct.unpack("<%dI" % data[1], data[8:8 + 4 * data[1]])])


class Reader(object):
    """Walks through the packed XML of one event and keeps what stands between or inside named elements."""

    def __init__(self, chunk, templates):
        self.chunk, self.templates, self.steps = chunk, templates, 0

    def name(self, at, here):
        """An element name. It is stored at its first use, right here, and later only referred to."""
        length = struct.unpack("<H", self.chunk[at + 6:at + 8])[0]
        return self.chunk[at + 8:at + 8 + 2 * length].decode("utf-16-le", "replace"), (at + 10 + 2 * length if at == here else here)

    def template(self, at, end):
        """(where its content starts, where it ends, values, where the reader goes on)."""
        where = struct.unpack("<I", self.chunk[at + 6:at + 10])[0]
        at += 10
        if where + 24 > 65536:
            raise Damaged("event layout is missing")
        size = struct.unpack("<I", self.chunk[where + 20:where + 24])[0]
        if where == at:
            at = where + 24 + size
        count = struct.unpack("<I", self.chunk[at:at + 4])[0]
        if count > 4096:
            raise Damaged("too many values")
        kinds = [struct.unpack("<HBB", self.chunk[at + 4 + 4 * i:at + 8 + 4 * i])[:2] for i in range(count)]
        at += 4 + 4 * count
        values = []
        for length, kind in kinds:
            values.append((kind, at, at + length))
            at += length
        if at > end:
            raise Damaged("event is cut off")
        return where + 24, where + 24 + size, values, at

    def walk(self, at, end, values, depth=0):
        """Yields ("open", name), ("attribute", name), ("value", kind, data start, data end) and ("close",)."""
        if depth > 20:
            raise Damaged("nested too deeply")
        chunk = self.chunk
        inside = values is not None
        while at < end:
            self.steps += 1
            if self.steps > 100000:
                raise Damaged("too many parts")  # No real event has that many. This one was built to keep us busy.
            token = chunk[at]
            kind = token & 0x0f if token < 0x80 else token
            if kind == 0:
                return
            if kind == 0x0f:
                at += 4
            elif kind == 0x0c:
                start, stop, new, at = self.template(at, end)
                for x in self.walk(start, stop, new, depth + 1):
                    yield x
            elif kind == 1:
                at += 7 if inside else 5
                where = struct.unpack("<I", chunk[at:at + 4])[0]
                name, at = self.name(where, at + 4)
                yield ("open", name)
                if token & 0x40:
                    at += 4
            elif kind == 6:
                where = struct.unpack("<I", chunk[at + 1:at + 5])[0]
                name, at = self.name(where, at + 5)
                yield ("attribute", name)
            elif kind == 2:
                yield ("content",)
                at += 1
            elif kind in (3, 4):
                yield ("close",)
                at += 1
            elif kind == 5:
                length = struct.unpack("<H", chunk[at + 2:at + 4])[0] * 2
                yield ("value", 1, at + 4, at + 4 + length)
                at += 4 + length
            elif kind in (13, 14):
                number = struct.unpack("<H", chunk[at + 1:at + 3])[0]
                at += 4
                if not inside or number >= len(values):
                    raise Damaged("value is missing")
                what, start, stop = values[number]
                if what == 0x21:
                    for x in self.walk(start, stop, None, depth + 1):
                        yield x
                else:
                    yield ("value", what, start, stop)
            elif kind == 8:
                yield ("value", 1, at + 1, at + 3)
                at += 3
            elif kind == 9:
                where = struct.unpack("<I", chunk[at + 1:at + 5])[0]
                _, at = self.name(where, at + 5)
            elif kind == 7:
                length = struct.unpack("<H", chunk[at + 1:at + 3])[0] * 2
                yield ("value", 1, at + 3, at + 3 + length)
                at += 3 + length
            else:
                raise Damaged("unknown part in an event")


def read_event(chunk, at, end, templates, wanted):
    """(event number, {name: value}), or None if nobody asked for this event."""
    path, attribute, fields, label, number = [], None, {}, None, None
    for x in Reader(chunk, templates).walk(at, end, None):
        if x[0] == "open":
            path.append(x[1])
            attribute = label = None
        elif x[0] == "attribute":
            attribute = x[1]
        elif x[0] == "content":
            attribute = None
        elif x[0] == "close":
            path.pop()
            attribute = label = None
        elif len(path) > 1:
            if path[-1] == "EventID" and not attribute:
                number = event_value(x[1], chunk[x[2]:x[3]])
                if number not in wanted:
                    return None
            elif path[1] in ("EventData", "UserData"):
                if attribute == "Name":
                    label = event_value(x[1], chunk[x[2]:x[3]])
                elif not attribute:
                    name = label or (path[-1] if path[-1] != "Data" else "Data%d" % (1 + sum(k.startswith("Data") for k in fields)))
                    text = event_value(x[1], chunk[x[2]:x[3]])
                    fields[name] = "%s%s" % (fields[name], text) if name in fields else text
            elif path[-1] == "Level" and number == 4104 and not attribute:
                fields["Level"] = event_value(x[1], chunk[x[2]:x[3]])
            elif path[-1] == "Security" and attribute == "UserID":
                fields["User"] = event_value(x[1], chunk[x[2]:x[3]])
    return None if number is None else (number, fields)


# ---------------------------------------------------------------- commands
PROGRAMS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".com", ".pif", ".efi", ".msi", ".xll", ".wll", ".node", ".pyd"}
RARE_PROGRAMS = {".drv", ".acm", ".ax", ".tsp", ".ime", ".mui", ".rll", ".winmd", ".tlb", ".olb"}   # only checked when something uses them
SCRIPTS = {".ps1", ".vbs", ".vbe", ".jse", ".wsf", ".hta", ".bat", ".cmd"}
STARTED = {"autorun", "service", "task", "driver", "wmi", "com"}
# Windows process names that malware likes to copy.
SYSTEM_NAMES = set("svchost.exe lsass.exe csrss.exe winlogon.exe services.exe smss.exe wininit.exe explorer.exe taskhostw.exe spoolsv.exe dllhost.exe "
                   "conhost.exe rundll32.exe regsvr32.exe runtimebroker.exe sihost.exe".split())
SCRIPT_HOSTS = set("powershell.exe pwsh.exe cmd.exe mshta.exe wscript.exe cscript.exe rundll32.exe regsvr32.exe certutil.exe bitsadmin.exe msbuild.exe "
                   "installutil.exe regasm.exe regsvcs.exe".split())
SHARED_LIBRARIES = set("vulkan-1.dll opengl32.dll d3dcompiler_47.dll concrt140.dll msvcp140.dll vcruntime140.dll vcruntime140_1.dll ucrtbase.dll dbghelp.dll "
                       "libcrypto.dll curl.exe tar.exe ssh.exe sftp.exe scp.exe openssl.exe".split())
REMOTE_TOOLS = r'^(anydesk|teamviewer|tv_w32|tv_x64|rustdesk|screenconnect|connectwise ?control|connectwisecontrol|splashtop|srserver|srservice|atera|ateraagent|netsupport|client32|ultraviewer|supremo|logmein|lmi_rescue|gotoassist|g2|dwagent|dwagsvc|meshagent|ngrok|cloudflared|frpc|chisel|ligolo|remotepc|zohoassist|zoho assist|za_connect|action1|simplehelp|simpleservice|tacticalrmm|syncro|ninjarmm|fleetdeck|hoptodesk|getscreen|bomgar|ammyy|aa_v3|winvnc|tvnserver|vncserver|uvnc|radmin|rserver3|remoteutilities|rutserv|rfusclient|playit|bore)'
WEAK_DRIVERS = r'rtcore(32|64)|gdrv\d?|dbutil_2_3|dbutildrv2|winring0(x64)?|zam(64|guard64)?|truesight|iqvw64e?|naldrv|asio\d*|asrdrv\d*|kprocesshacker|mhyprot\d?|aswarpot|rwdrv|hlpdrv|pdfwkrnl|echo_driver|capcom|inpoutx64|glckio2|viragt64|bdapiutil(64)?|wsftprm|k7rkscan|amsdk|throttlestop|ene|msio64|winio(64)?|physmem|procexp152|hwrwdrv|nseckrnl'
RULES = [(re.compile(rule, re.I), reason, score, attack) for rule, reason, score, attack in (
    ('\\b(powershell|pwsh)(\\.exe)?\\b.*\\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\\s+["\']?[A-Za-z0-9+/=]{20,}', "encoded PowerShell command", 40, "T1027"),
    (r'(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|\bcurl\b|\bwget\b).*(\biex\b|invoke-expression)|(\biex\b|invoke-expression).*(downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|\bcurl\b)', "downloads and runs code", 70, "T1059.001"),
    (r'(?m)^(?=.*\b(curl|certutil|bitsadmin|powershell|iwr|wget)\b)(?=.*https?:).*(\\temp\\|\\public\\|\\appdata\\|%temp%|%appdata%|\$env:(temp|appdata|public)).*(&&?|;|\|)\s*("|start\b|cmd\b|call\b|%|\$env)', "downloads a program to a user folder and runs it", 60, "T1105"),
    (r'\bmshta(\.exe)?\b.*(https?:|javascript:|vbscript:)', "mshta runs remote or inline script", 80, "T1218.005"),
    ('\\bregsvr32(\\.exe)?\\b.*/i:\\s*["\']?https?:', "regsvr32 loads a remote scriptlet", 80, "T1218.010"),
    (r'\brundll32(\.exe)?\b.*(javascript:|https?:|\\\\[\w.\-]+@)', "rundll32 runs script or remote content", 80, "T1218.011"),
    (r"\\\\[\w.\-]+@(ssl|\d+)(@\d+)?\\|\\davwwwroot\\", "opens files on a website as if it were a folder", 70, "T1105"),
    (r'\bcertutil(\.exe)?\b.*(-|/)(urlcache|decode|decodehex)\b', "certutil downloads or decodes a file", 60, "T1140"),
    (r'\bbitsadmin(\.exe)?\b.*/transfer\b', "bitsadmin transfers a file", 50, "T1197"),
    (r'\bmsiexec(\.exe)?\b.*[-/](i|package|q\w*)\b.*https?:', "installs a program straight from the internet", 60, "T1218.007"),
    (r'\bconhost(\.exe)?\b.*--headless\b', "hides the window with conhost", 50, "T1564.003"),
    (r'\bfinger(\.exe)?\b.*@.*\|\s*cmd', "fetches commands with finger", 80, "T1105"),
    (r'\bnslookup(\.exe)?\b.*\|\s*(cmd|powershell|findstr)\b', "fetches commands through DNS", 60, "T1071.004"),
    (r'\b(powershell|pwsh)(\.exe)?\b.*\s-(w|wi|win|wind|windo|window|windowstyle)\s+(h|hidden|1)\b', "hidden PowerShell window", 30, "T1564.003"),
    (r'(?m)^(?=.*\b(powershell|pwsh)\b).*(frombase64string|-join\s*\(|\[char\]\s*\d+|-bxor\b|gzipstream|deflatestream|\.replace\()', "PowerShell command that hides its content", 40, "T1027"),
    (r"\b(wscript|cscript)(\.exe)?\b.*\\(temp|public|downloads|appdata)\\", "script host runs a file from a user folder", 50, "T1059.005"),
    (r'\bvssadmin(\.exe)?\b.*\b(delete|resize)\b.*\bshadow|\bwmic(\.exe)?\b.*\bshadowcopy\b.*\bdelete\b|win32_shadowcopy.*(delete|remove)', "deletes shadow copies", 90, "T1490"),
    (r'\bbcdedit(\.exe)?\b.*(recoveryenabled\s+no|ignoreallfailures)|\bwbadmin(\.exe)?\b.*\bdelete\b', "turns off Windows recovery", 80, "T1490"),
    (r'\bcomsvcs(\.dll)?\b.*(minidump|#\+?24)', "dumps process memory with comsvcs.dll", 90, "T1003.001"),
    (r'\bprocdump(64)?(\.exe)?\b.*\blsass\b|\brdrleakdiag(\.exe)?\b.*/fullmemdmp', "dumps the memory that holds passwords", 90, "T1003.001"),
    (r'\breg(\.exe)?\s+save\b.*\b(hklm|hkey_local_machine)\\(sam|security|system)\b|\bntdsutil(\.exe)?\b.*\bifm\b|harddiskvolumeshadowcopy\d*\\\S*\\(sam|security|system|ntds\.dit)\b', "copies the password database", 90, "T1003.002"),
    (r'\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bfsutil(\.exe)?\s+usn\s+deletejournal\b', "clears logs", 80, "T1070.001"),
    (r'\badd-mppreference\b.*-exclusion|\bset-mppreference\b.*-disable\w+\s+(\$?true|1)|windows defender.*disable(antispyware|realtimemonitoring)', "weakens Defender", 80, "T1562.001"),
    (r'\bnet1?(\.exe)?\s+(user\s+\S+\s+.*/add|localgroup\s+\S+\s+.*/add)', "adds an account or administrator", 60, "T1136.001"),
    (r'\bschtasks(\.exe)?\b.*/create\b.*(\\temp\\|\\appdata\\|\\public\\|\\programdata\\|powershell|mshta|https?:)', "creates a scheduled task for a file in a user folder", 50, "T1053.005"),
    ('\\bwmic(\\.exe)?\\b.*(process\\s+call\\s+create|/format:\\s*["\']?https?:)', "starts a program through WMI", 60, "T1047"),
    ('\\.\\w{1,5}:[^\\\\/\\s:"\']+\\.(exe|dll|ps1|vbs|js|bat|cmd|hta)\\b', "runs something hidden inside another file", 70, "T1564.004"),
    (r"\becho\b[^>\r\n]*>\s*\\\\\.\\pipe\\", "takes over a SYSTEM account through a pipe", 95, "T1134.001"),
    (r'\bsc(\.exe)?\s+sdset\b', "hides or locks a service", 60, "T1564"),
    (r'\bodbcconf(\.exe)?\b.*regsvr|\bmsbuild(\.exe)?\b.*\\(temp|appdata|public)\\|\binstallutil(\.exe)?\b.*\\(temp|appdata|public)\\|\bhh(\.exe)?\b.*https?:', "uses a Windows tool to run other code", 60, "T1218"),
    (r'\b(xmrig|cpuminer|nbminer|phoenixminer)\b|stratum\+(tcp|ssl)|--donate-level', "cryptocurrency miner", 80, "T1496"),
    (r'\b(ngrok|chisel|frpc|ligolo\S*)(\.exe)?\b.*\b(tcp|client|http|-c|connect)\b|\bplink(\.exe)?\b.*\s-R\s|\bssh(\.exe)?\b.*\s-\w*R\s*\S*:\S+:\d+', "opens a tunnel into this network", 50, "T1572"),
    (r'api\.telegram\.org/bot|discord(app)?\.com/api/webhooks', "sends data to a chat service", 50, "T1567"),
)]

ADVICE = {
    "Service": "Look at the file the service starts. Copy it before you remove anything.",
    "Scheduled task": "Look at the program the task starts. A task that is hidden from Windows was hidden on purpose.",
    "Autorun": "Look at the program the entry starts. Copy it before you remove anything.",
    "Shortcut": "Do not open it. Delete the shortcut, and find out where it came from.",
    "WMI persistence": "Find out which program installed it. If you cannot, treat the PC as compromised.",
    "Defender": "After the next start, open Windows Security, remove exclusions you did not add and turn protection back on.",
    "Account": "Remove accounts you did not create. Change passwords from another device.",
    "Command history": "If a web page told you to paste this, change your passwords from another device.",
    "Log": "If you did not clear the log yourself, treat the PC as compromised.",
    "Setting": "Change the setting back if you did not make it. Then look for what changed it.",
    "Remote access": "If you did not install it, someone else may be able to use this PC. Keep it off the network.",
    "File": "Look the SHA256 up on VirusTotal. A file nobody has seen is not proof either way.",
    "Sign-in": "Change the password from another device and turn off Remote Desktop if you do not use it.",
    "Hosts file": "Open C:\\Windows\\System32\\drivers\\etc\\hosts and remove lines you did not add.",
}
ATTACK = {"Service": "T1543.003", "Scheduled task": "T1053.005", "Autorun": "T1547.001", "Shortcut": "T1204.002", "WMI persistence": "T1546.003", "Defender": "T1562.001",
          "Hosts file": "T1562", "Account": "T1078.003", "Remote access": "T1219", "Browser": "T1176", "Command history": "T1059.001",
          "Log": "T1070.001", "Setting": "T1112", "Sign-in": "T1110"}


LIMITS = ("Windows was switched off, so malware on it could not hide anything. Only this one drive was checked, not the EFI partition or other drives. "
          "A signature made with a stolen certificate counts as valid here, because this does not ask whether the certificate was withdrawn.")


def hide_windows_secrets(value):
    value = re.sub(r"(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?!/)\S+", r"\1[hidden]", value)
    value = re.sub(r"(?i)(\bnet1?(?:\.exe)?\s+use\s.{0,200}?\s)(?!/|\\\\|[a-z]:)\S+(?=\s+/user)", r"\1[hidden]", value)
    return re.sub(r"(?i)(\s[/-](?:pass|rp|p)[: ]\s*)[^\s/\"]+", r"\1[hidden]", value)


BROKEN = "breaks up its words, so that a search does not find them"
JOINED = re.compile(r"(?<=\w)([\"'])\s*\+\s*\1(?=\w)")
ESCAPED = re.compile(r"[\^`](?=[\w\"'./\\:\-])")
GLUED = re.compile(r"(?<=\w)([\"'])([\w.\-]*)\1|([\"'])([\w.\-]*)\3(?=\w)|(?<=\s)([\"'])([-/]\w+)\5(?=\s|$)")
BROKEN_WORD = re.compile(r"[A-Za-z]([\^`]|[\"']{1,2}|[\"']\s*\+\s*[\"'])[A-Za-z]")


def as_read(command):
    """To Windows p^owershell, pow""ershell and pow`ershell are all powershell, and 'Down'+'load' is one word."""
    return GLUED.sub(lambda m: m.group(2) or m.group(4) or m.group(6) or "", ESCAPED.sub("", JOINED.sub("", command)))


def command_hits(command):
    """[(score, reason, ATT&CK number, text to show)], worst first. Also looks inside Base64."""
    if not command:
        return []
    texts = [command]
    for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", command[:100000]):
        raw = m.group(0)
        try:
            data = base64.b64decode(raw + "=" * (-len(raw) % 4))
        except ValueError:
            continue
        for coding in ("utf-16-le", "utf-8"):
            plain = data.decode(coding, "replace")
            if len(plain) > 8 and sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in plain) > 0.9 * len(plain):
                texts.append(plain)
                break
    hits, seen = [], set()
    for body in texts[:20]:
        for reading in dict.fromkeys((body, as_read(body))):
            for piece in t.pieces(reading):
                for regex, reason, score, attack in RULES:
                    m = None if reason in seen else regex.search(piece)
                    if m:
                        seen.add(reason)
                        part = piece[max(0, m.start() - 200):m.start() + 1000]
                        shown = "%s ... decoded: %s" % (command[:300], part) if body is not command else command if len(command) < 1500 else "... " + part + " ..."
                        hits.append((score, reason, attack, shown))
                        if reading != body and BROKEN not in seen and BROKEN_WORD.search(body):
                            seen.add(BROKEN)
                            hits.append((60, BROKEN, "T1027.010", shown))
    return sorted(hits, reverse=True)


# Our script for Windows and its tests contain the patterns that are looked for here. They are known by their hashes, which tests/own_hashes.py writes.
OWN_TEXTS = {
    "0eafdcb2d212541e9800a45aa6e3b3c20086c9578cb8fca370c6023e80ea883e",  # 1.0 Invoke-ThorTriage.ps1
    "4fa6e77939bb4c8d0f19be312572693359cea1a7d8eeebc0e4c26d68772d4d6d",  # 1.1 Invoke-ThorTriage.ps1
    "75bc2cfc65e7eacea6445541f4d2eb8e0643bb044acbeb6cc8ec373df912c0e1",  # 2.0 Invoke-ThorTriage.ps1
    "90ebc8fb55a00d83fad2e61f3cf3b0058e226e06ca79630c745832a72ef5fdcd",  # 2.0 tests/Test-WindowsTriage.ps1
    "3b904915e76e1cfd7b70056aa283cdbb9067776e33abc12ba30d365fdfe76d50",  # 2.1 windows-disk.py
    "917809d31d353b4e8a28b5530a440de75cff64666b1c020d6a96e20db3650ebd",  # 2.1 Invoke-ThorTriage.ps1
    "3bd9f9c1fff2292bae8432870e69dc4dde2820e24e7b583b6c348f7f4a670895",  # 2.1 tests/Test-WindowsTriage.ps1
    "2c008ff4d9f37d3aa3bfacd576795411b411e77ffb143f89e192234b9de82dbd",  # Invoke-ThorTriage.ps1
    "95a449f45813d08dfe88df91178e4671fb0aaa7f81666dc263d9556e8488c048",  # tests/Test-WindowsTriage.ps1
}


def our_own(text):
    """Whether this is our script for Windows, a part of it, an earlier version or its tests. A name proves nothing, anyone can use it."""
    plain = text.replace("\r", "").strip()
    return len(plain) >= 200 and (plain in D.own_script or hashlib.sha256(plain.encode("utf-8", "replace")).hexdigest() in OWN_TEXTS)


def suspicious(command, category, name, extra=20, attack=""):
    """Report a suspicious command. extra is for places where it runs again by itself."""
    hits = command_hits(command)
    if hits:
        t.finding(min(100, hits[0][0] + 10 * (len(hits) - 1) + extra), category, "Suspicious command: " + name, hits[0][3], "; ".join(h[1] for h in hits), attack or hits[0][2])
    return bool(hits)


VARIABLES = {"systemroot": "C:\\Windows", "windir": "C:\\Windows", "systemdrive": "C:", "programfiles": "C:\\Program Files", "programw6432": "C:\\Program Files",
             "programfiles(x86)": "C:\\Program Files (x86)", "programdata": "C:\\ProgramData", "allusersprofile": "C:\\ProgramData", "public": "C:\\Users\\Public",
             "commonprogramfiles": "C:\\Program Files\\Common Files", "commonprogramfiles(x86)": "C:\\Program Files (x86)\\Common Files", "comspec": "C:\\Windows\\System32\\cmd.exe"}


def expand(value, person=None):
    folder = person["folder"] if person else None
    own = {"userprofile": folder, "appdata": folder + "\\AppData\\Roaming", "localappdata": folder + "\\AppData\\Local", "temp": folder + "\\AppData\\Local\\Temp",
           "tmp": folder + "\\AppData\\Local\\Temp"} if folder else {}
    return re.sub(r"%([^%\s]{2,40})%", lambda m: own.get(m.group(1).lower()) or VARIABLES.get(m.group(1).lower(), m.group(0)), value)


def plain_paths(text):
    """A command with C:\\x.exe in its usual form. Windows accepts several others, which malware uses to look different."""
    text = re.sub(r"(\\\?\?|\\\\[?.])\\(?=[A-Za-z]:)", "", text[:32767])  # Windows cannot start a longer command.
    text = re.sub(r"(?i)\\\\(\?\\UNC\\)?(localhost|127\.0\.0\.1|\.)\\([a-z])\$\\", r"\3:\\", text)
    text = re.sub(r"(?i)(\\\\[?.]\\GLOBALROOT|\\\?\?)?\\Device\\HarddiskVolume\d+\\", lambda _: "C:\\", text)
    cut = text.rfind('"') + 1
    return "".join(re.sub(rx, lambda m: m.group(0).replace("/", "\\"), part) for rx, part in ((r'(?i)\b[a-z]:[\\/][^"]*', text[:cut]), (r"(?i)\b[a-z]:[\\/][^\s,]*", text[cut:])))


def resolve(command, person=None):
    """The file that a command line or a service path starts."""
    c = plain_paths(expand(str(command).strip(), person))
    m = re.match(r'"([^"]+)"', c) or re.match(r'(?i)(.+?\.(?:exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js|hta|cpl|msi))(?=$|[\s,"])', c)
    p = (m.group(1) if m else (c.split() or [""])[0]).strip().strip('"')
    p = re.sub(r"(?i)^\\SystemRoot\\", lambda _: "C:\\Windows\\", p)
    if re.match(r"(?i)(system32|syswow64)\\", p):
        p = "C:\\Windows\\" + p
    if p and not re.search(r"[\\/]", p):
        name = p if re.search(r"\.\w+$", p) else p + ".exe"
        p = ("C:\\Windows\\" if name.lower() == "explorer.exe" else "C:\\Windows\\System32\\") + name
    return p


RUNS = r"\.(?:exe|dll|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|cpl|scr|msi|msc|py|pyw|jar|a3x|au3|ahk|lnk|sys|dat|tmp|bin)"
NAMED_FILE = re.compile(r'(?i)"([a-z]:\\[^"]+%s)"|([a-z]:\\[^\s",]+)' % RUNS)


def mentioned(command, person=None):
    """The started file and any script or library named after it."""
    text = plain_paths(expand(str(command), person))
    found = [resolve(command, person)] + [a or b for a, b in NAMED_FILE.findall(text) if a or re.search("(?i)%s$" % RUNS, b)]
    return list(dict.fromkeys(f for f in found if f))


def candidate(path, origin):
    """Remember a file for the ranking, if it is on this disk."""
    place = locate(path) if re.match(r"[A-Za-z]:\\", path or "") else None
    if place and (is_there(place) or os.path.isdir(place)):
        D.candidates.setdefault(place, set()).add(origin)
    return place


def starts(command, category, name, origin="autorun", person=None, attack="", extra=20):
    """Something that Windows runs by itself: remember its files and test its command."""
    for f in mentioned(command, person):
        candidate(f, origin)
    return suspicious(command, category, name, extra, attack)


def people():
    """Everyone with a folder on this PC, with their own registry files."""
    if not D.people:
        key = hive("SOFTWARE").get("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        for k in key.keys() if key else ():
            folder = expand(k.text("ProfileImagePath"))
            if not re.match(r"S-1-(5-21|12-1)-[\d-]+$", k.name) or not folder:
                continue
            person = {"sid": k.name, "folder": folder, "name": folder.split("\\")[-1], "hive": None, "classes": None}
            for field, name in (("hive", "NTUSER.DAT"), ("classes", "AppData\\Local\\Microsoft\\Windows\\UsrClass.dat")):
                path = locate(folder + "\\" + name)
                try:
                    if path:
                        person[field] = Hive(path)
                    elif field == "hive":
                        t.partial("the settings of %s are missing" % person["name"])
                except (OSError, Damaged, struct.error) as e:
                    t.partial("the settings of %s could not be read: %s" % (person["name"], e))
            D.people.append(person)
    return D.people


def from_internet(address):
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_global
    except ValueError:
        return False


def person_name(value):
    known = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE", "S-1-1-0": "Everyone", "S-1-5-32-544": "Administrators"}
    return known.get(value) or next((p["name"] for p in people() if p["sid"] == value), value)


# ---------------------------------------------------------------- what starts by itself
def prepare():
    """Find out whose disk this is and when Windows was last in use. Returns what is wrong with it, if anything."""
    add_roots(linux_roots())
    try:  # Read it now, not from a folder of the same name on the disk.
        D.own_script = t.read(os.path.join(t.HERE, "Invoke-ThorTriage.ps1")).replace("\r", "")
    except OSError:
        pass
    try:
        with t.on_disk():
            system = hive("SYSTEM")
            key = system.get(control() + "\\Control\\ComputerName\\ComputerName")
            t.S.host = re.sub(r"[^\w.\-]", "_", key.text("ComputerName") if key else "")[:40] or "windows"
            stamps = [moment(system.written), moment(hive("SOFTWARE").written)]
            stamps += [os.stat(p).st_mtime for p in files_in("Windows\\System32\\winevt\\Logs", r"^(System|Security)\.evtx$")]
    except (OSError, Damaged, t.Skip, struct.error, TypeError, ValueError) as e:
        return "The registry on this disk cannot be read: %s" % e
    t.S.now = min(time.time(), max(stamps))
    return None


def get_system():
    v = hive("SOFTWARE").get("Microsoft\\Windows NT\\CurrentVersion")
    if not v:
        raise Damaged("the registry does not say which Windows this is")
    build = int(re.sub(r"\D", "", v.text("CurrentBuild")) or 0)
    name = v.text("ProductName")
    if build >= 22000:
        name = name.replace("Windows 10", "Windows 11")  # Windows 11 never updated this text.
    system, now = hive("SYSTEM"), control()
    stopped = system.value(now + "\\Control\\Windows", "ShutdownTime")
    key = system.get(now + "\\Control\\SecureBoot\\State")
    secure = key.number("UEFISecureBootEnabled") if key else None
    try:
        with open(locate("hiberfil.sys") or "", "rb", opener=t.opener) as f:
            if f.read(4).upper() in (b"HIBR", b"WAKE"):
                t.partial("Windows was only put to sleep (hibernation or fast startup), so its last changes may be missing. Hold Shift while you click Shut down")
    except OSError:
        pass
    row = {"os": ("%s %s" % (name, v.text("DisplayVersion") or v.text("ReleaseId"))).strip(), "kernel": "%d.%s" % (build, v.text("UBR")),
           "secure_boot": {1: "on", 0: "off"}.get(secure, "unknown"), "installed": t.when(v.number("InstallDate") or 0),
           "last_shutdown": t.when(moment(struct.unpack("<Q", stopped)[0])) if isinstance(stopped, bytes) and len(stopped) == 8 else "",
           "people": [p["name"] for p in people()], "registry": {n: h.note or "complete" for n, h in D.hives.items()}}
    if secure == 0:
        t.finding(50, "Setting", "Secure Boot is off", t.S.host, "Unsigned boot code could load before Windows", "T1542")
    for h, name in [(h, n) for n, h in D.hives.items()] + [(p[f], p["name"]) for p in people() for f in ("hive", "classes") if p[f]]:
        if "missing" in h.note:
            t.partial("%s: %s" % (name, h.note))
    yield row


def get_services():
    kinds = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}
    base = hive("SYSTEM").get(control() + "\\Services")
    if not base:
        raise Damaged("no services in the registry")
    for k in base.keys():
        kind, start = k.number("Type"), k.number("Start")
        command = k.text("ImagePath")
        if kind is None or not (command or kind & 3):
            continue
        driver = bool(kind & 3)
        command = command or "System32\\drivers\\%s.sys" % k.name
        details = k.get("Parameters")
        dll = (details.text("ServiceDll") if details else "") or k.text("ServiceDll")
        origin = "driver" if driver else "service"
        file = resolve(command)
        if driver:
            candidate(file, origin)
        else:
            starts(command, "Service", k.name, origin)
        if dll:
            candidate(resolve(dll), origin)
        failure = k.text("FailureCommand")
        if failure:
            starts(failure, "Service", k.name + " (when it fails)", origin)
        if re.match(r"(?i)(%s)\.sys$" % WEAK_DRIVERS, file.split("\\")[-1]):
            t.finding(50, "Service", "Driver with a known hole: " + file.split("\\")[-1], file,
                      "Attackers use it to switch off security programs. Some fan, lighting and overclocking tools install it", "T1068")
        if not driver and k.time > t.S.now - t.ARGS.timeline_days * 86400 and (not re.match(r"(?i)c:\\windows\\", file) or file.split("\\")[-1].lower() in SCRIPT_HOSTS):
            t.event(k.time, "service changed", "%s: %s" % (k.name, command))
        yield {"name": k.name, "kind": origin, "start": kinds.get(start, "?"), "command": command, "library": dll, "failure": failure,
               "account": k.text("ObjectName"), "changed": t.when(k.time)}


def task_actions(blob):
    """What a task starts, from the copy in the registry. This copy is the one that Windows runs."""
    def string(at):
        size = struct.unpack("<I", blob[at:at + 4])[0]
        if at + 4 + size > len(blob):
            raise Damaged("task is cut off")
        return blob[at + 4:at + 4 + size].decode("utf-16-le", "replace"), at + 4 + size
    version, at = struct.unpack("<H", blob[:2])[0], 2
    if version > 1:
        _, at = string(at)
    while at + 2 <= len(blob):
        kind = struct.unpack("<H", blob[at:at + 2])[0]
        _, at = string(at + 2)
        if kind == 0x6666:
            command, at = string(at)
            arguments, at = string(at)
            _, at = string(at)
            at += 2 if version > 2 else 0
            yield "%s %s" % (command, arguments) if arguments else command, ""
        elif kind == 0x7777:
            part = struct.unpack("<IHH", blob[at:at + 8]) + tuple(blob[at + 8:at + 16])
            _, at = string(at + 16)
            yield "", "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}" % part
        else:
            return


def component(number):
    """The library or program behind a component number."""
    for path in ("Classes\\CLSID\\", "Classes\\WOW6432Node\\CLSID\\"):
        for kind in ("InprocServer32", "LocalServer32"):
            key = hive("SOFTWARE").get(path + number + "\\" + kind)
            if key and key.text():
                return resolve(key.text())
    return ""


def get_tasks():
    files = {}
    top = locate("Windows\\System32\\Tasks")
    for base, _, names in os.walk(top or ""):
        for name in names:
            path = os.path.join(base, name)
            task = "\\" + os.path.relpath(path, top).replace("/", "\\")
            try:
                body = read_any_text(path, 4 << 20)
            except OSError as e:
                t.partial("%s: %s" % (task, e.strerror))
                continue
            commands = []
            for part in re.findall(r"<Exec(?:\s[^>]*)?>(.*?)</Exec>", body, re.S):
                command, arguments = [x[0] if x else "" for x in xml_fields(part, "Command", "Arguments")]
                commands.append(("%s %s" % (command, arguments)).strip())
            settings = re.search(r"<Settings>.*?</Settings>", re.sub(r"<IdleSettings>.*?</IdleSettings>", "", body, flags=re.S), re.S)
            numbers, users, made = xml_fields(body, "ClassId", "UserId", "Date")
            files[task.lower()] = {"task": task, "commands": commands, "components": [n.upper() for n in numbers], "user": users[0] if users else "", "made": made[0] if made else "",
                                   "enabled": not (settings and re.search(r"<Enabled>\s*false\s*</Enabled>", settings.group(0))), "file": path}
    cache = hive("SOFTWARE").get("Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache")
    if not cache or not cache.get("Tree"):
        raise Damaged("the task list in the registry is missing")
    details = {k.name.lower(): k for k in cache.get("Tasks").keys()} if cache.get("Tasks") else {}
    waiting = list(cache.get("Tree").keys())
    listed = set()
    while waiting:
        k = waiting.pop()
        waiting += k.keys()
        number = k.text("Id").lower()
        if not number:
            continue
        task = k.path.split("TaskCache\\Tree", 1)[-1]
        listed.add(task.lower())
        blob = details[number].value("Actions") if number in details else None
        if not isinstance(blob, bytes) or len(blob) < 4:
            continue  # Left over from a task that Windows removed.
        try:
            actions = list(task_actions(blob))
        except (Damaged, struct.error, IndexError):
            actions = []
            t.partial("the actions of %s could not be read" % task)
        row = files.get(task.lower())
        hidden = k.value("SD") is None or k.value("Index") == 0
        if hidden:
            t.finding(90, "Scheduled task", "Task is hidden from Windows: " + task, k.path,
                      "Its security setting or index was removed. Attackers do this to keep a task invisible", "T1564")
        commands = [c for c, _ in actions if c]
        if not row:
            t.finding(60, "Scheduled task", "Task has no file: " + task, " ; ".join(commands) or "component %s" % ", ".join(n for _, n in actions),
                      "Windows still runs it, but tools that look at the task files miss it", "T1564")
            row = files[task.lower()] = {"task": task, "commands": commands, "components": [n for _, n in actions if n], "user": "", "made": "", "enabled": True, "file": ""}
        elif actions and [c.lower() for c in commands] != [c.lower() for c in row["commands"]]:
            t.finding(75, "Scheduled task", "Task runs something else than its file says: " + task, "runs: %s\nfile: %s" % (" ; ".join(commands), " ; ".join(row["commands"])),
                      "The registry copy, which Windows uses, was changed on its own", "T1053.005")
            row["commands"] = list(dict.fromkeys(commands + row["commands"]))
        row["changed"] = t.when(k.time)
        if k.time > t.S.now - t.ARGS.timeline_days * 86400 and not task.lower().startswith("\\microsoft\\"):
            t.event(k.time, "scheduled task changed", "%s: %s" % (task, " ; ".join(row["commands"])))
    for key, row in sorted(files.items()):
        for command in row["commands"]:
            starts(command, "Scheduled task", row["task"], "task")
        for number in row["components"]:
            library = component(number)
            if library:
                candidate(library, "task")
        if key not in listed:
            row["note"] = "file only, Windows does not run it"
        yield row


NT = "Microsoft\\Windows NT\\CurrentVersion"
CURRENT = "Microsoft\\Windows\\CurrentVersion"
NORMAL_COMPATIBILITY = {"{11111111-1111-1111-1111-111111111111}", "{22221111-1111-1111-1111-111111111111}", "{08274920-8908-45c2-9258-8ad67ff77b09}", "{ad846bae-d44b-4722-abad-f7420e08bcd9}"}
PASSWORD_PACKAGES = {"Authentication Packages": {"msv1_0"}, "Notification Packages": {"rassfm", "scecli"},
                     "Security Packages": {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp", "negoexts", '""', ""}}
NETWORK_PROVIDERS = {"rdpnp", "lanmanworkstation", "webclient", "p9np", "p9npclient", "vboxsf", "vmhgfs", "hgfs", "nfsnp", "prlsf", "winfsp.np"}


def get_autostarts():
    """Every place in the registry that starts a program or loads a library by itself."""
    rows = []

    def keep(place, name, value, origin="autorun", person=None, on=True, test=True):
        value = value if isinstance(value, str) else " | ".join(value) if isinstance(value, list) else str(value or "")
        if value and on:
            if test:
                starts(value, "Autorun", "%s in %s" % (name or "(Default)", place), origin, person)
            else:
                candidate(resolve(value, person), origin)
        if value:
            rows.append({"place": place, "name": name, "value": value, "on": on, "user": person["name"] if person else ""})
        return value

    soft, system, now = hive("SOFTWARE"), hive("SYSTEM"), control()
    owners = [("HKLM\\SOFTWARE", soft, "", None)] + [("%s\\Software" % p["name"], p["hive"], "Software\\", p) for p in people() if p["hive"]]

    for label, h, prefix, person in owners:
        for part in ("", "WOW6432Node\\"):
            for sub in ("Run", "RunOnce", "RunOnceEx", "RunServices", "RunServicesOnce", "Policies\\Explorer\\Run"):
                key = h.get(prefix + part + CURRENT + "\\" + sub)
                switched = h.get(prefix + CURRENT + "\\Explorer\\StartupApproved\\" + ("Run32" if part else "Run"))
                for k in ([key] + (key.keys() if sub == "RunOnceEx" else [])) if key else ():
                    for name in k.values():
                        state = switched.value(name) if switched and sub == "Run" else None
                        keep("%s\\%s%s\\%s" % (label, part, CURRENT, sub), name, k.text(name), person=person, on=not (isinstance(state, bytes) and state[:1] and state[0] & 1))
        waiting = [h.get(prefix + CURRENT + "\\Group Policy\\Scripts")]
        while waiting:
            k = waiting.pop()
            if k:
                waiting += k.keys()
                if k.text("Script"):
                    v = keep(label + "\\Group Policy\\Scripts", "Group Policy script", "%s %s" % (k.text("Script"), k.text("Parameters")), person=person)
                    t.finding(45, "Autorun", "A script runs at start or sign-in through Group Policy", v, "Normal on a company PC, unusual at home", "T1037.001")
        key = h.get(prefix + NT + "\\Winlogon")
        for name, usual in (("Shell", r"explorer\.exe"), ("Userinit", r"(.*\\)?userinit\.exe,?"), ("VmApplet", r"SystemPropertiesPerformance\.exe( /pagefile)?"), ("Taskman", ""), ("AppSetup", "")):
            v = keep(label + "\\Winlogon", name, key.text(name) if key else "", person=person)
            if v and not re.match("(?i)(%s)$" % usual, v.strip()):
                t.finding(80, "Autorun", "Windows starts something else at sign-in: " + name, "%s = %s" % (name, v), "The normal value is only a Windows program", "T1547.004")
        key = h.get(prefix + NT + "\\Windows")
        v = keep(label + "\\Windows", "Load/Run", (key.text("Load") + key.text("Run")).strip() if key else "", person=person)
        if v:
            t.finding(65, "Autorun", "Old-style autostart entry", v, "Programs have not used this for decades")
        key = h.get(prefix + "Microsoft\\Command Processor")
        v = keep(label + "\\Command Processor", "AutoRun", key.text("AutoRun") if key else "", person=person)
        if v:
            t.finding(55, "Autorun", "A command runs whenever a command window opens (%s)" % (person["name"] if person else "every user"), v,
                      "Tools such as Clink use this. Confirm you added it", "T1546")
        office = h.get(prefix + "Microsoft\\Office")
        for app in office.keys() if office else ():
            key = app.get("Excel\\Options")
            for name in key.values() if key else ():
                if name.upper().startswith("OPEN"):
                    keep(label + "\\Office\\Excel\\Options", name, re.sub(r"^/\w\s+", "", key.text(name)), person=person)
            key = app.get("Outlook")
            if key and key.value("LoadMacroProviderOnBoot") == 1:
                t.finding(60, "Autorun", "Outlook runs macros by itself", key.path, "Hardly anyone uses this", "T1137")
            for k in app.get("Outlook\\WebView").keys() if app.get("Outlook\\WebView") else ():
                if k.text("URL"):
                    t.finding(80, "Autorun", "An Outlook folder opens a web page", k.text("URL"), "Attackers use this to run code whenever Outlook opens", "T1137.004")
        environment = system.get(now + "\\Control\\Session Manager\\Environment") if h is soft else h.get("Environment")
        for name in ("COR_PROFILER_PATH", "COR_PROFILER_PATH_64", "CORECLR_PROFILER_PATH", "CORECLR_PROFILER_PATH_64"):
            v = keep(label + "\\Environment", name, environment.text(name) if environment else "", person=person)
            if v:
                t.finding(70, "Autorun", "A library is loaded into every .NET program", v, "Set in %s. Monitoring tools for servers use this, home PCs do not" % name, "T1574.012")
        if person:
            v = keep(label + "\\Environment", "UserInitMprLogonScript", environment.text("UserInitMprLogonScript") if environment else "", person=person)
            if v:
                t.finding(75, "Autorun", "A sign-in script is set for " + person["name"], v, "Home PCs do not use this", "T1037.001")
            key = h.get("Control Panel\\Desktop")
            keep(label + "\\Desktop", "SCRNSAVE.EXE", key.text("SCRNSAVE.EXE") if key else "", person=person)
            key = h.get("Software\\" + CURRENT + "\\Explorer\\Shell Folders")
            v = key.text("Startup") if key else ""
            if v and not v.lower().endswith("\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup"):
                t.finding(65, "Autorun", "The Startup folder of %s was moved" % person["name"], v, "Programs in the new folder start at sign-in")
            key = h.get("Software\\Microsoft\\Office test\\Special\\Perf")
            v = keep(label + "\\Office test", "", key.text() if key else "", person=person)
            if v:
                t.finding(85, "Autorun", "A library is loaded whenever Office starts", v, "Only attackers use this setting", "T1137.002")
            classes = person["classes"].get("CLSID") if person["classes"] else None
            for k in classes.keys() if classes else ():
                for kind in ("InprocServer32", "LocalServer32"):
                    if k.get(kind) and k.get(kind).text():
                        keep(person["name"] + "'s components", k.name, k.get(kind).text(), "com", person)

    session = system.get(now + "\\Control\\Session Manager")
    boot = session.text("BootExecute") if session else ""
    rows.append({"place": "Session Manager", "name": "BootExecute", "value": boot, "on": True, "user": ""})
    if boot and not re.match(r"autocheck autochk( /\S+)*( \*)?$", boot):
        t.finding(65, "Autorun", "A program runs before Windows starts", boot, "Disk tools use this for a while. Confirm you set it up", "T1547")
    for key in software(NT + "\\Windows"):
        v = keep(key.path, "AppInit_DLLs", key.text("AppInit_DLLs").strip())
        if v:
            t.finding(80 if key.value("LoadAppInit_DLLs") == 1 else 40, "Autorun", "A library is loaded into every program", v,
                      "Set in AppInit_DLLs, which normal software no longer uses", "T1546.010")
    key = system.get(now + "\\Control\\Session Manager\\AppCertDlls")
    for name in key.values() if key else ():
        t.finding(80, "Autorun", "A library is loaded whenever a program starts", keep("AppCertDlls", name, key.text(name)), "Set in AppCertDlls, which normal software does not use", "T1546.009")
    for place in ("Lsa", "Lsa\\OSConfig"):
        key = system.get(now + "\\Control\\" + place)
        for name, usual in PASSWORD_PACKAGES.items():
            value = key.value(name) if key else None
            for v in value if isinstance(value, list) else [key.text(name)] if value else ():
                rows.append({"place": place, "name": name, "value": v, "on": True, "user": ""})
                if v.strip().lower() not in usual:
                    dll = v if "\\" in v else "C:\\Windows\\System32\\" + v
                    dll += "" if dll.lower().endswith(".dll") else ".dll"
                    candidate(dll, "autorun")
                    t.finding(65, "Autorun", "Extra library in the Windows password service: " + v, dll, "It sees passwords at sign-in. Some security and VPN products add one", "T1547.005")
    for h, place, name in ((system, now + "\\Control\\Print\\Monitors", "Driver"), (system, now + "\\Control\\Print\\Providers", "Name"),
                           (system, now + "\\Services\\W32Time\\TimeProviders", "DllName"), (soft, NT + "\\Winlogon\\GPExtensions", "DllName"),
                           (soft, NT + "\\AppCompatFlags\\TelemetryController", "Command"), (soft, NT + "\\AppCompatFlags\\InstalledSDB", "DatabasePath"),
                           (soft, "Microsoft\\Active Setup\\Installed Components", "StubPath")):
        key = h.get(place)
        for k in key.keys() if key else ():
            v = keep(place, k.name, k.text(name))
            if v and name == "DatabasePath" and k.name.lower() not in NORMAL_COMPATIBILITY:
                t.finding(55, "Autorun", "A compatibility patch changes other programs", "%s | %s" % (k.text("DatabaseDescription"), v),
                          "Attackers use these to add code to a program. Confirm what installed it", "T1546.011")
    for key in software("Microsoft\\NetSh"):
        for name in key.values():
            keep("NetSh", name, key.text(name))
    for key in software(NT + "\\Image File Execution Options"):
        for k in key.keys():
            v = keep("Image File Execution Options", k.name, k.text("Debugger"))
            if v:
                t.finding(95 if re.match(r"(?i)(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$", k.name) else 65, "Autorun",
                          "Another program starts in place of " + k.name, v, "Set as its debugger. Task Manager replacements do this too", "T1546.012")
    key = soft.get(NT + "\\SilentProcessExit")
    for k in key.keys() if key else ():
        v = keep("SilentProcessExit", k.name, k.text("MonitorProcess"))
        if v:
            t.finding(75, "Autorun", "A program starts whenever %s ends" % k.name, v, "Almost only used to hide an autostart", "T1546.012")
    for place in ("Microsoft\\AMSI\\Providers", CURRENT + "\\Authentication\\Credential Providers", CURRENT + "\\Authentication\\Credential Provider Filters",
                  CURRENT + "\\Authentication\\PLAP Providers"):
        key = soft.get(place)
        for k in key.keys() if key else ():
            keep(place, k.text() or k.name, component(k.name), test=False)
    order = system.value(now + "\\Control\\NetworkProvider\\Order", "ProviderOrder") or ""
    for name in [n.strip() for n in str(order).split(",") if n.strip()]:
        key = system.get("%s\\Services\\%s\\NetworkProvider" % (now, name))
        v = keep("NetworkProvider", name, key.text("ProviderPath") if key else "", test=False)
        if v and name.lower() not in NETWORK_PROVIDERS:
            t.finding(55, "Autorun", "Extra network library sees passwords at sign-in: " + name, v, "Some VPN and file sharing products add one. Attackers do it to record passwords", "T1556.008")
    key = system.get(now + "\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries64")
    for k in key.keys() if key else ():
        raw = k.value("PackedCatalogItem")
        keep("WinSock2", "network layer", raw[:260].split(b"\0")[0].decode("latin-1") if isinstance(raw, bytes) else "", test=False)
    key = system.get(now + "\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries64")
    for k in key.keys() if key else ():
        keep("WinSock2", k.text("DisplayString"), k.text("LibraryPath"), test=False)
    # Add-ons of File Explorer, browsers and Office. Normal programs add these too, so they weigh less.
    for kind in ("*", "AllFilesystemObjects", "Directory", "Directory\\Background", "Folder", "Drive", "DesktopBackground", "lnkfile"):
        for sub in ("ContextMenuHandlers", "PropertySheetHandlers", "CopyHookHandlers", "DragDropHandlers", "ColumnHandlers"):
            key = soft.get("Classes\\%s\\shellex\\%s" % (kind, sub))
            for k in key.keys() if key else ():
                keep("%s\\%s" % (kind, sub), k.name, component(k.name if k.name.startswith("{") else k.text()), "add-on", test=False)
    for sub in ("ShellIconOverlayIdentifiers", "Browser Helper Objects"):
        for key in software(CURRENT + "\\Explorer\\" + sub):
            for k in key.keys():
                keep(sub, k.name.strip(), component(k.name if k.name.startswith("{") else k.text()), "add-on", test=False)
    for sub in ("ShellExecuteHooks", "ShellServiceObjectDelayLoad"):
        for key in software(CURRENT + "\\Explorer\\" + sub):
            for name in key.values():
                keep(sub, name, component(name if name.startswith("{") else key.text(name)), test=False)
    for key in software(NT + "\\Drivers32"):
        for name in key.values():
            if re.search(r"\.\w+$", key.text(name)):
                keep("Drivers32", name, key.text(name), "add-on", test=False)
    # The parts of Windows that check signatures. If they were swapped, every file looks properly signed to Windows.
    for path, dll, function, usual in (
            ("Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}", "Dll", "FuncName", ("wintrust.dll", "CryptSIPVerifyIndirectData")),
            ("Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\{603BCC1F-4B59-4E08-B724-D2C6297EF351}", "Dll", "FuncName", ("pwrshsip.dll", "PsVerifyHash")),
            ("Microsoft\\Cryptography\\Providers\\Trust\\FinalPolicy\\{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}", "$DLL", "$Function", ("wintrust.dll", "SoftpubAuthenticode"))):
        for key in software(path):
            file, name = key.text(dll), key.text(function)
            rows.append({"place": key.path, "name": "signature check", "value": "%s %s" % (file, name), "on": True, "user": ""})
            if file and (file.split("\\")[-1].lower(), name) != usual or ("\\" in file and not re.match(r"(?i)(%SystemRoot%|C:\\Windows)\\(System32|SysWOW64)(\\WindowsPowerShell\\v1\.0)?\\[^\\]+$", file)):
                t.finding(95, "Setting", "The signature check of Windows was changed", "%s %s" % (file, name), "To Windows, files now look signed when they are not. This report does not use that check", "T1553.003")
    return rows


def get_startup():
    """Files in the Startup folders, and scripts that run whenever PowerShell starts."""
    places = [("ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", None)]
    places += [(p["folder"] + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", p) for p in people()]
    for folder, person in places:
        for path in files_in(folder):
            name = os.path.basename(path)
            if name.lower() == "desktop.ini":
                continue
            command = win(path)
            if name.lower().endswith(".lnk"):
                try:
                    command = shortcut(path)
                except (OSError, Damaged, struct.error, IndexError) as e:
                    t.partial("%s: %s" % (win(path), e))
            h = person["hive"] if person else hive("SOFTWARE")
            state = h.value(("Software\\" if person else "") + CURRENT + "\\Explorer\\StartupApproved\\StartupFolder", name) if h else None
            on = not (isinstance(state, bytes) and state[:1] and state[0] & 1)
            if on:
                candidate(win(path), "autorun")
                starts(command, "Autorun", win(path), person=person)
            t.event(os.stat(path).st_mtime, "startup folder changed", "%s | %s" % (win(path), command))
            yield {"file": win(path), "command": command, "on": on}
    folders = ["Windows\\System32\\WindowsPowerShell\\v1.0", "Windows\\SysWOW64\\WindowsPowerShell\\v1.0", "Program Files\\PowerShell\\7"]
    for p in people():
        documents = [p["folder"] + "\\Documents"] + ["%s\\%s\\Documents" % (p["folder"], n) for n in listing(locate(p["folder"]) or "/nowhere").values() if n.startswith("OneDrive")]
        # People and OneDrive can move this folder somewhere else.
        moved = p["hive"].get("Software\\" + CURRENT + "\\Explorer\\User Shell Folders") if p["hive"] else None
        documents += [expand(moved.text("Personal"), p)] if moved and moved.text("Personal") else []
        folders += ["%s\\%s" % (d, n) for d in dict.fromkeys(documents) for n in ("WindowsPowerShell", "PowerShell")]
    for path in [f for folder in folders for f in files_in(folder, r"profile\.ps1$")]:
        candidate(win(path), "autorun")
        for line in text_of(path).splitlines()[:5000]:
            if line.strip() and not line.lstrip().startswith("#"):
                suspicious(line, "Autorun", win(path), 20, "T1546.013")
        t.event(os.stat(path).st_mtime, "PowerShell profile changed", win(path))
        yield {"file": win(path), "command": "PowerShell profile", "on": True, "sha256": t.file_hash(path)}


BROWSERS = set("chrome.exe chrome_proxy.exe msedge.exe msedge_proxy.exe firefox.exe brave.exe vivaldi.exe opera.exe launcher.exe iexplore.exe".split())
BROWSER_ICON = re.compile(r"((google chrome|microsoft edge)( beta| dev| canary)?|(mozilla )?firefox|brave|vivaldi|opera( gx)?( browser)?|internet explorer)$", re.I)
DOCUMENT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|mp[34]|zip|rar|7z)\s*$", re.I)
ANOTHER_COMPUTER = re.compile(r"(?i)(file:)?(\\\\|//)(?!localhost\b|127\.0\.0\.1\b|wsl(\$|\.localhost)|tsclient\b|[?.][\\/]|/)[\w.\-]+(@\w+)*[\\/]")


def judge_shortcut(name, place, targets, arguments, size=0):
    """[(score, title, reason, ATT&CK number)] for a .lnk file. name is without .lnk, place is desktop, menu, downloads or startup."""
    targets = [expand(x) for x in targets]
    out, program = [], targets[0].split("\\")[-1].lower() if targets else ""
    command = '"%s" %s' % (targets[0] if targets else "", " ".join(arguments.split()))
    hits, host = command_hits(command), program in SCRIPT_HOSTS or program in ("conhost.exe", "forfiles.exe", "ssh.exe", "msiexec.exe", "finger.exe")
    if re.search(r"\s{40,}\S", arguments):
        out.append((90, "Shortcut hides its command behind blanks", "Windows only shows the start of a command, so this one looks harmless", "T1027"))
    if len({x.split("\\")[-1].lower() for x in targets if "~" not in x}) > 1:
        out.append((75, "Shortcut names different programs", "It can show another program than the one it starts: %s" % ", ".join(targets), "T1036"))
    if size > 1 << 18:
        out.append((80, "Shortcut carries hidden data", "A shortcut has a few KB. This one has %d KB, which is how programs are smuggled in" % (size >> 10), "T1027.009"))
    if hits and place != "startup":   # The check of the Startup folders reports those.
        out.append((min(100, hits[0][0] + 10 * (len(hits) - 1) + 20), "Shortcut runs a suspicious command", "; ".join(h[1] for h in hits), hits[0][2]))
    if host and DOCUMENT.search(name):
        out.append((90, "Shortcut pretends to be a document", "Windows does not show that it is a shortcut, and it starts %s" % program, "T1036.007"))
    elif host and place == "downloads" and not hits:
        out.append((60, "Shortcut among downloads starts %s" % program, "Real downloads are not shortcuts. Fake documents are", "T1204.002"))
    if program in BROWSERS:
        for pattern, score, title, reason, attack in (
                (r"--load-extension=", 75, "Browser shortcut loads an extension from a folder", "It never came through a store. Developers do this, and so does adware", "T1176"),
                (r"--proxy-(server|pac-url)=", 60, "Browser shortcut sends web traffic through a proxy", "Whoever runs the proxy can see and change that traffic", "T1090"),
                (r"--remote-debugging-(port|pipe)", 55, "Browser shortcut lets other programs control the browser", "Developers use this. Thieves use it to copy signed-in sessions", "T1539"),
                (r"--(disable-web-security|ignore-certificate-errors(?!-spki))", 55, "Browser shortcut switches off a protection of the browser", "Only developers need this", "T1562.001")):
            if re.search(pattern, arguments, re.I):
                out.append((score, title, reason, attack))
        if BROWSER_ICON.match(name) and re.search(r"(?i)(^|\s)[\"']?(https?://|www\.)", arguments) and not re.search(r"(?i)--app(-id)?=", arguments):
            out.append((60, "Browser shortcut always opens the same website", "Adware adds one. Confirm you set it", "T1547.009"))
    elif BROWSER_ICON.match(name) and program and not re.search(r"chrom|edge|firefox|brave|vivaldi|opera|iexplore|private_browsing", program):
        out.append((70, "Browser shortcut starts another program", "It has the name of a browser but starts %s" % program, "T1036"))
    return out


def judge_link_file(kind, text):
    """The same for the small text files that Windows treats like shortcuts: .url, .scf, .library-ms and .searchconnector-ms."""
    fields = {k.lower(): v for k, v in re.findall(r"(?m)^\s*(\w+)\s*=\s*(.*?)\s*$", text)}
    if kind == ".url" and ANOTHER_COMPUTER.match(fields.get("workingdirectory", "")):
        return [(90, "Internet shortcut runs a program with files from another computer", "Windows looks for parts of the program there first", "T1218")]
    url = fields.get("url", "")
    if kind == ".url" and ANOTHER_COMPUTER.match(url) and ("@" in url or re.search(r"(?i)\.(exe|scr|com|pif|cpl|msi|lnk|url|js|jse|vbs|vbe|wsf|hta|cmd|bat|ps1|jar|zip|library-ms)$", url)):
        return [(85, "Internet shortcut opens a program on another computer", "It looks like a link to a website", "T1204.002")]
    if kind in (".url", ".scf") and ANOTHER_COMPUTER.match(fields.get("iconfile", "")) or kind.endswith("-ms") and any(
            ANOTHER_COMPUTER.match(u) or re.match("(?i)https?:", u) for u in re.findall(r"(?i)<url>\s*([^<]+)", text)):
        return [(70, "A link contacts another computer as soon as its folder is opened", "That sends a hash of your Windows password there", "T1187")]
    return []


def get_shortcuts():
    """What people click on: the desktop, the taskbar, the start menu and downloads."""
    places = [("Users\\Public\\Desktop", "desktop", None), ("ProgramData\\Microsoft\\Windows\\Start Menu", "menu", None)]
    for p in people():
        own = p["hive"].get("Software\\" + CURRENT + "\\Explorer\\User Shell Folders") if p["hive"] else None
        for name, usual, place in (("Desktop", "Desktop", "desktop"), ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads", "downloads")):
            places += [(p["folder"] + "\\" + usual, place, p)] + ([(expand(own.text(name), p), place, p)] if own and own.text(name) else [])
        places += [(p["folder"] + "\\AppData\\" + n, place, p) for n, place in (("Roaming\\Microsoft\\Windows\\Start Menu", "menu"), (
            "Roaming\\Microsoft\\Internet Explorer\\Quick Launch", "menu"), ("Local\\Temp", "downloads"))]
    seen, unreadable = set(), []
    for folder, place, person in places:
        top = locate(folder) if re.match(r"([A-Za-z]:\\)?\w", folder) else None
        if not top or top == ROOT:
            continue
        for base, folders, names in os.walk(top):
            if base in seen:
                folders[:] = []
                continue
            seen.add(base)
            if base[len(top):].count("/") >= (8 if place == "menu" else 3):
                folders[:] = []
            for name in names:
                path, kind = os.path.join(base, name), extension(name)
                if kind not in (".lnk", ".url", ".scf", ".library-ms", ".searchconnector-ms"):
                    continue
                try:
                    size = os.path.getsize(path)
                    if not size:
                        continue
                    if kind == ".lnk":
                        targets, arguments = read_shortcut(path)
                        targets = [expand(x, person) for x in targets]
                        command = ('"%s" %s' % (targets[0] if targets else "", " ".join(arguments.split()))).strip()
                        found = judge_shortcut(name[:-4], "startup" if os.path.basename(base).lower() == "startup" else place, targets, arguments, size)
                        for f in targets + mentioned(command):
                            candidate(f, "shortcut")
                    else:
                        text = read_any_text(path, 1 << 16)
                        command, found = " ".join(text.split())[:1000], judge_link_file(kind, text)
                except (OSError, Damaged, struct.error, IndexError):
                    unreadable.append(win(path))
                    continue
                if found:   # One finding for each file, whatever is wrong with it.
                    worst = max(found, key=lambda f: f[0])
                    reasons = [worst[2]] + ["%s: %s" % (f[1], f[2]) for f in found if f is not worst]
                    t.finding(min(100, worst[0] + 5 * (len(found) - 1)), "Shortcut", "%s: %s" % (worst[1], name), "%s\n%s" % (win(path), command[:1500]), ". ".join(reasons), worst[3],
                              sha256=t.file_hash(path))
                    t.event(os.stat(path).st_mtime, "suspicious shortcut", "%s | %s" % (win(path), command[:300]))
                yield {"file": win(path), "command": command[:2000]}
    if unreadable:
        t.partial("%d shortcuts could not be read, e.g. %s" % (len(unreadable), unreadable[0]))


# ---------------------------------------------------------------- WMI
WMI_KINDS = ("CommandLineEventConsumer", "ActiveScriptEventConsumer", "__EventFilter", "__FilterToConsumerBinding")


def wmi_pages():
    """The blocks of the WMI store that are in use, in the order that WMI reads them."""
    newest = None
    for path in files_in("Windows\\System32\\wbem\\Repository", r"^MAPPING\d\.MAP$"):
        data = t.read_bytes(path, 64 << 20)
        if len(data) < 24:
            continue
        mark, version, _, _, _, count = struct.unpack("<6I", data[:24])
        if mark == 0xabcd and 24 + 24 * count <= len(data) and (newest is None or version > newest[0]):
            newest = (version, [struct.unpack("<I", data[24 + 24 * i:28 + 24 * i])[0] for i in range(count)])
    return newest[1] if newest else None


def wmi_records(data, pages):
    """(place in the file, entry) for all that WMI still knows. Each block starts with a table of what is in it, and large entries go on in the blocks that follow."""
    number = 0
    while number < len(pages):
        start, number = pages[number] * 8192, number + 1
        page = data[start:start + 8192]
        last = number
        for at in range(0, len(page) - 15, 16):
            record, offset, size, _ = struct.unpack("<4I", page[at:at + 16])
            if not record or offset <= at or offset >= len(page) or size > 1 << 24:
                break
            body, following = page[offset:offset + size], number
            while len(body) < size and following < len(pages):
                body += data[pages[following] * 8192:pages[following] * 8192 + min(8192, size - len(body))]
                following += 1
            last = max(last, following)
            yield start + offset, body
        number = last


def wmi_text(body):
    """The readable parts of one entry."""
    size = struct.unpack("<I", (body[144:148] + b"\0" * 4)[:4])[0]
    if not 16 <= size <= 1 << 20:
        return []
    found = [m.group(1).decode("latin-1") if m.group(1) else m.group(2).decode("utf-16-le", "replace")
             for m in re.finditer(rb"\0([\x20-\x7e\t\r\n]{3,})(?=\0)|\x01((?:[\x09-\xff]\0){3,})\0\0", body[148:144 + size])]
    return [s for s in found if s not in WMI_KINDS and not s.startswith(("S-1-", "uint", "string"))]


def get_wmi():
    """Commands and scripts that WMI starts by itself, and those that were removed but are still in its file."""
    path = locate("Windows\\System32\\wbem\\Repository\\OBJECTS.DATA") or locate("Windows\\System32\\wbem\\Repository\\FS\\OBJECTS.DATA")
    if not path:
        raise t.Skip("the WMI store is missing")
    data, pages = t.read_bytes(path, 2 << 30), wmi_pages()
    # Every entry starts with the hash of the name of its kind.
    marks = {hashlib.sha256(kind.upper().encode("utf-16-le")).hexdigest().upper().encode("utf-16-le"): kind for kind in WMI_KINDS}
    entries, places = [], set()
    for place, body in wmi_records(data, pages or []):
        if body[:128] in marks:
            entries.append((marks[body[:128]], wmi_text(body), False))
            places.add(place)
    if pages is None:
        t.partial("the list of used blocks could not be read, so entries that were already removed may show up")
    elif any(len(data) <= page * 8192 < 0xffffffff * 8192 for page in pages):
        t.partial("the end of the WMI store is missing")
    for mark, kind in marks.items():
        at = data.find(mark)
        while at >= 0:
            if at not in places:
                entries.append((kind, wmi_text(data[at:at + (1 << 20)] if pages is None else data[at:at // 8192 * 8192 + 8192]), pages is not None))
            at = data.find(mark, at + 1)
    seen = set()
    for kind, found, removed in entries:
        detail = " | ".join(found)
        runs_code = kind in ("CommandLineEventConsumer", "ActiveScriptEventConsumer")
        if not found or (kind, detail) in seen or not runs_code and re.search(r"SCM Event Log (Filter|Consumer)", detail):
            continue  # The last one is part of Windows. Malware uses its name too, but that one runs code.
        seen.add((kind, detail))
        hits = command_hits(detail) if runs_code else []
        if runs_code and removed:
            t.finding(75 if hits else 55, "WMI persistence", "WMI entry that runs code was removed again", detail,
                      "It is no longer active, but its text is still in the file. Malware cleans up like this, and so do uninstallers" + "".join("; " + h[1] for h in hits))
        elif runs_code:
            t.finding(95 if hits else 85, "WMI persistence", "WMI runs code by itself", detail,
                      "Legitimate software rarely uses this, and it is a known way to stay hidden. Confirm what installed it" + "".join("; " + h[1] for h in hits))
            for s in found:
                for f in mentioned(s):
                    candidate(f, "wmi")
        yield {"kind": kind, "detail": detail, "state": "removed" if removed else "active"}


# ---------------------------------------------------------------- people and settings
def get_accounts():
    sam = hive("SAM")
    account = sam.get("SAM\\Domains\\Account")
    if not account or not account.get("Users"):
        raise Damaged("no accounts in the registry")
    raw = account.value("V")
    computer = "S-1-5-21-%d-%d-%d" % struct.unpack("<3I", raw[-12:]) if isinstance(raw, bytes) and len(raw) >= 12 else "?"
    names = {}
    for k in account.get("Users").keys():
        f, v = k.value("F"), k.value("V")
        if not re.match(r"[0-9A-Fa-f]{8}$", k.name) or not isinstance(f, bytes) or not isinstance(v, bytes) or len(f) < 72 or len(v) < 204:
            continue
        number = int(k.name, 16)
        where, length = struct.unpack("<II", v[12:20])
        name = v[204 + where:204 + where + length].decode("utf-16-le", "replace")
        names["%s-%d" % (computer, number)] = name
        used, flags = struct.unpack("<I", f[48:52])[0], struct.unpack("<H", f[56:58])[0]
        on = not flags & 1
        password = moment(struct.unpack("<Q", f[24:32])[0])
        # Only the length matters here. The hash itself is never read.
        empty = struct.unpack("<I", v[172:176])[0] in (0, 4, 24)
        if used != number:
            t.finding(95, "Account", "Account secretly has the rights of another one: " + name, "account %d signs in as %d" % (number, used),
                      "Windows never does this by itself. Attackers use it to turn a harmless account into an administrator", "T1098")
        if on and name.endswith("$"):
            t.finding(80, "Account", "Account name is made to stay hidden: " + name, name, "A $ at the end keeps it out of some lists", "T1564.002")
        if on and number == 501:
            t.finding(60, "Account", "The guest account is on", name, "Anyone can use it without a password")
        elif on and empty and flags & 4:
            t.finding(40, "Account", "Account may have no password: " + name, name, "Windows does not require one for it")
        t.event(password, "password last changed", name)
        last = moment(struct.unpack("<Q", f[8:16])[0])
        yield {"type": "User", "name": name, "enabled": on, "detail": "", "last_sign_in": t.when(last) if last else ""}
    c = sam.value("SAM\\Domains\\Builtin\\Aliases\\00000220", "C")
    if isinstance(c, bytes) and len(c) > 52:
        at, count = 52 + struct.unpack("<I", c[40:44])[0], struct.unpack("<I", c[48:52])[0]
        for _ in range(min(count, 1000)):
            if at + 8 > len(c):
                break
            member = sid(c[at:at + 8 + 4 * c[at + 1]])
            at += 8 + 4 * c[at + 1]
            yield {"type": "Administrator", "name": names.get(member) or person_name(member), "enabled": True, "detail": member if member not in names else ""}
    else:
        t.partial("the list of administrators could not be read")
    key = hive("SOFTWARE").get(NT + "\\Winlogon\\SpecialAccounts\\UserList")
    for name, value in key.values().items() if key else ():
        if value == 0:
            t.finding(65, "Account", "Account is hidden from the sign-in screen: " + name, key.path, "Confirm you set this up", "T1564.002")
    files = [("ProgramData\\ssh\\administrators_authorized_keys", 55)] + [(p["folder"] + "\\.ssh\\authorized_keys", 30) for p in people()]
    for name, score in files:
        path = locate(name)
        keys = [l.split() for l in text_of(path).splitlines() if l.strip() and not l.strip().startswith("#")] if path else []
        if keys:
            t.finding(score, "Account", "%d SSH key(s) can sign in to this PC" % len(keys), "%s: %s" % (win(path), ", ".join(k[-1] for k in keys[:10])),
                      "Whoever holds these keys can use this account. Confirm each one is yours", "T1098.004")
        for k in keys:
            yield {"type": "SSH key", "name": k[-1], "enabled": True, "detail": win(path)}


def get_settings():
    rows = []
    soft, system, now = hive("SOFTWARE"), hive("SYSTEM"), control()

    def look(h, path, name, label=None):
        v = h.value(path, name)
        if label:
            rows.append({"setting": label, "value": "" if v is None else str(v)})
        return v

    def bad(score, title, target, reason, attack=""):
        t.finding(score, "Setting", title, target, reason, attack)

    if look(system, now + "\\Control\\SecurityProviders\\WDigest", "UseLogonCredential", "Passwords kept readable in memory (WDigest)") == 1:
        bad(80, "Windows keeps passwords readable in memory", "WDigest UseLogonCredential = 1", "Off by default. Attackers turn it on to collect passwords", "T1003.001")
    look(system, now + "\\Control\\Lsa", "RunAsPPL", "Password service protected (RunAsPPL)")
    if system.get(now + "\\Control\\MiniNt"):
        bad(85, "Event logging is switched off by a trick", "Control\\MiniNt", "This key makes Windows believe it runs from setup media, which stops the Security log", "T1562.002")
    if look(system, now + "\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable", "Block known bad drivers") == 0:
        bad(50, "Windows does not block known bad drivers", "VulnerableDriverBlocklistEnable = 0", "Attackers load such drivers to switch off security programs", "T1068")
    policy = CURRENT + "\\Policies\\System"
    if look(soft, policy, "EnableLUA", "User Account Control") == 0:
        bad(60, "User Account Control is off", "EnableLUA = 0", "Every program runs with full rights", "T1548.002")
    elif look(soft, policy, "ConsentPromptBehaviorAdmin") == 0:
        bad(50, "Programs get administrator rights without asking", "ConsentPromptBehaviorAdmin = 0", "Confirm you set this", "T1548.002")
    if look(soft, policy, "LocalAccountTokenFilterPolicy") == 1:
        bad(35, "Local accounts can manage this PC over the network", "LocalAccountTokenFilterPolicy is set to 1", "Remote management tools set this, and so do attackers", "T1550.002")
    if look(soft, CURRENT + "\\Explorer", "SmartScreenEnabled") == "Off" or look(soft, "Policies\\Microsoft\\Windows\\System", "EnableSmartScreen") == 0:
        bad(45, "Windows does not warn about unknown downloads", "SmartScreen is off", "On by default. Confirm you turned it off", "T1562.001")
    if look(system, now + "\\Control\\Terminal Server", "fDenyTSConnections", "Remote Desktop off") == 0:
        bad(40, "Remote Desktop is on", "fDenyTSConnections = 0", "Turn it off if you do not use it", "T1021.001")
        if look(system, now + "\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication") == 0:
            bad(55, "Remote Desktop accepts connections before a password", "UserAuthentication = 0", "Network Level Authentication is off", "T1021.001")
    if str(look(soft, NT + "\\Winlogon", "AutoAdminLogon")) == "1" and look(soft, NT + "\\Winlogon", "DefaultPassword") is not None:
        bad(50, "A sign-in password is stored in plain text", "Winlogon DefaultPassword", "Set by automatic sign-in. Any program can read it", "T1552.002")
    for profile, name in (("DomainProfile", "company"), ("StandardProfile", "private"), ("PublicProfile", "public")):
        if look(system, now + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\" + profile, "EnableFirewall", "Firewall, %s networks" % name) == 0:
            bad(55, "Windows Firewall is off for %s networks" % name, profile, "Normal only if another firewall is in charge", "T1562.004")
    for kind in ("v4tov4", "v4tov6", "v6tov4", "v6tov6"):
        key = system.get(now + "\\Services\\PortProxy\\%s\\tcp" % kind)
        for name in key.values() if key else ():
            rows.append({"setting": "Port forwarding", "value": "%s -> %s" % (name, key.text(name))})
            bad(60, "This PC forwards network traffic", "%s -> %s" % (name, key.text(name)), "Set with netsh portproxy. People do this for WSL; attackers do it to reach other computers", "T1090.001")
    for p in people():
        key = p["hive"].get("Software\\" + CURRENT + "\\Internet Settings") if p["hive"] else None
        if key and key.text("ProxyServer") and key.value("ProxyEnable") == 1:
            rows.append({"setting": "Proxy of " + p["name"], "value": key.text("ProxyServer")})
            bad(55, "Web traffic of %s goes through a proxy" % p["name"], key.text("ProxyServer"), "Whoever runs it can see and change that traffic. Confirm you set it", "T1090")
        if key and key.text("AutoConfigURL"):
            rows.append({"setting": "Proxy script of " + p["name"], "value": key.text("AutoConfigURL")})
            bad(55, "A script decides where web traffic of %s goes" % p["name"], key.text("AutoConfigURL"), "Confirm you or your company set it", "T1090")
    for h, path in ((soft, "Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig"), (system, now + "\\Services\\Dnscache\\Parameters\\DnsPolicyConfig")):
        for k in h.get(path).keys() if h.get(path) else ():
            text = "%s -> %s" % (k.text("Name"), k.text("GenericDNSServers"))
            rows.append({"setting": "DNS rule", "value": text})
            bad(45, "Some web addresses are looked up on another DNS server", text, "VPN programs do this. Confirm you use one", "T1557")
    for part in ("Tcpip", "Tcpip6"):
        key = system.get(now + "\\Services\\%s\\Parameters\\Interfaces" % part)
        for k in key.keys() if key else ():
            if k.text("NameServer"):
                rows.append({"setting": "DNS servers set by hand for " + k.name, "value": k.text("NameServer")})
    for log in ("Security", "System"):
        if look(system, now + "\\Services\\EventLog\\" + log, "Start") == 4:
            t.finding(65, "Log", "The event log %s is switched off" % log, log, "It is on by default, and it is what shows an attack afterwards", "T1562.002")
    for log in ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Windows Defender/Operational"):
        if look(soft, CURRENT + "\\WINEVT\\Channels\\" + log, "Enabled", "Event log " + log) == 0:
            t.finding(65, "Log", "The event log %s is switched off" % log, log, "It is on by default, and it is what shows an attack afterwards", "T1562.002")
    for h, prefix, name in [(soft, "", "every user")] + [(p["hive"], "Software\\", p["name"]) for p in people() if p["hive"]]:
        if look(h, prefix + "Microsoft\\Windows Script\\Settings", "AmsiEnable") == 0:
            t.finding(85, "Defender", "Scripts are hidden from the antivirus (%s)" % name, "AmsiEnable = 0", "Only malware sets this")
    if look(soft, "Microsoft\\.NETFramework", "ETWEnabled") == 0:
        t.finding(75, "Defender", "Programs written in .NET are hidden from the antivirus", "ETWEnabled = 0", "Only malware sets this", "T1562.006")
    key = system.get(now + "\\Services\\LanmanServer\\Shares")
    for name in key.values() if key else ():
        rows.append({"setting": "Shared folder " + name, "value": next((x[5:] for x in key.text(name).split(" | ") if x.startswith("Path=")), "")})
    # Sign-in screen helpers that were swapped for something else open a full-rights window without a password.
    shells = {}
    for name in ("cmd", "powershell", "explorer", "taskmgr", "mmc", "regedit", "conhost", "rundll32"):
        for folder in ("Windows\\System32\\", "Windows\\", "Windows\\System32\\WindowsPowerShell\\v1.0\\"):
            path = locate(folder + name + ".exe")
            if path and is_there(path):
                shells[t.file_hash(path)] = name + ".exe"
    for name in ("sethc", "utilman", "osk", "magnify", "narrator", "displayswitch", "atbroker"):
        path = locate("Windows\\System32\\%s.exe" % name)
        if path and is_there(path):
            real = shells.get(t.file_hash(path))
            if real:
                bad(95, "A sign-in screen helper was replaced: %s.exe" % name, "%s is really %s" % (win(path), real), "Anyone at the sign-in screen gets full control without a password", "T1546.008")
            candidate(win(path), "autorun")
    return rows


def get_defender():
    soft = hive("SOFTWARE")
    own, policy = "Microsoft\\Windows Defender", "Policies\\Microsoft\\Windows Defender"
    if not soft.get(own):
        raise t.Skip("Defender has no settings on this PC")
    start = hive("SYSTEM").value(control() + "\\Services\\WinDefend", "Start")
    others = [k.text("DisplayName") for k in (soft.get("Microsoft\\Security Center\\Provider\\Av") or soft.root).keys() if k.text("DisplayName")]
    if start == 4 or soft.value(own, "DisableAntiSpyware") == 1 or soft.value(own, "DisableAntiVirus") == 1:
        t.finding(80, "Defender", "Defender is switched off", t.S.host, "Turned off by a person, another antivirus or malware")
    for part, names in (("", ("DisableAntiSpyware", "DisableAntiVirus")),
                        ("\\Real-Time Protection", ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableIOAVProtection", "DisableScriptScanning"))):
        for name in names:
            if soft.value(policy + part, name) == 1:
                t.finding(80, "Defender", "A policy turns Defender off", name + " = 1", "Home PCs have no such policy unless someone or something added it")
            elif part and soft.value(own + part, name) == 1:
                t.finding(80 if name == "DisableRealtimeMonitoring" else 55, "Defender", "Part of Defender is off: " + name[7:], name, "Turned off by a person, a policy or malware")
    tamper = soft.value(own + "\\Features", "TamperProtection")
    if tamper in (0, 4):
        t.finding(50, "Defender", "Tamper protection is off", t.S.host, "Programs with admin rights can change Defender settings")
    updated = soft.value(own + "\\Signature Updates", "SignaturesLastUpdated") or soft.value(own + "\\Signature Updates", "ASSignatureApplied")
    updated = moment(struct.unpack("<Q", updated)[0]) if isinstance(updated, bytes) and len(updated) == 8 else 0
    if updated and t.S.now - updated > 14 * 86400:
        t.finding(50, "Defender", "Defender has not been updated for %d days" % ((t.S.now - updated) / 86400), t.S.host, "Malware blocks updates so that it is not recognised")
    yield {"type": "Status", "value": "service %s, tamper protection %s, antivirus %s" % (start, tamper, ", ".join(others) or "?"), "time": t.when(updated) if updated else ""}
    wide = re.compile(r"([a-z]:\\?\*?|[a-z]:\\(users|windows|programdata|temp)(\\[^\\]*)?\\?|%?.*\\?(temp|tmp|appdata|public|downloads)%?\\?\*?)$", re.I)
    for kind in ("Paths", "Processes", "Extensions", "IpAddresses"):
        values = {}
        for top in (own, policy):
            key = soft.get("%s\\Exclusions\\%s" % (top, kind))
            values.update(key.values() if key else {})
        for v in values:
            broad = kind == "Paths" and wide.match(v) or kind == "Extensions" and re.match(r"\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|hta|msi)$", v, re.I)
            t.finding(80 if broad else 50, "Defender", "Defender ignores: " + v, v, "Exclusion (%s). Malware adds these to avoid scanning; confirm you added it" % kind.lower())
            yield {"type": "Exclusion " + kind, "value": v, "time": ""}
    for top in (own, policy):
        key = soft.get(top + "\\Threats\\ThreatIDDefaultAction")
        for name in key.values() if key else ():
            if key.text(name) in ("6", "9"):
                t.finding(65, "Defender", "Defender was told to allow threat " + name, "ThreatID " + name, "Confirm you allowed it")


def get_hosts():
    key = hive("SYSTEM").get(control() + "\\Services\\Tcpip\\Parameters")
    folder = expand(key and key.text("DataBasePath") or "C:\\Windows\\System32\\drivers\\etc")
    if folder.rstrip("\\").lower() != "c:\\windows\\system32\\drivers\\etc":
        t.finding(85, "Hosts file", "Windows uses a hosts file from another folder", folder, "Only malware changes this")
    path = locate(folder + "\\hosts")
    if not path:
        raise t.Skip("the hosts file is missing")
    for line in read_any_text(path).splitlines():
        line = " ".join(line.split("#")[0].split())
        if not line:
            continue
        if re.search(r"(microsoft|windowsupdate|defender|virustotal|malwarebytes|kaspersky|bitdefender|sophos|eset|symantec|mcafee)\.", line, re.I):
            t.finding(80, "Hosts file", "Hosts file redirects a security or update site", line, "Malware does this to block updates and scanners. Some privacy tools do it too")
        yield {"entry": line}


PASTED = re.compile(r"(?i)\b(powershell|pwsh|mshta|curl|msiexec|cmd|wscript|cscript|rundll32|regsvr32|bitsadmin|certutil|finger|nslookup|conhost|ssh)(\.exe)?[\"']?\s.*"
                    r"(https?:|\\\\\d|\bhidden\b|-enc|\bverif|captcha|robot|cloudflare|[|&^]{1,2}\s*\S)")


def get_history():
    """What people typed, and what a web page may have tricked them into pasting."""
    for p in people():
        for path in files_in(p["folder"] + "\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine", r"_history\.txt$"):
            shown = 0
            for line in list(dict.fromkeys(text_of(path, 32 << 20).splitlines()))[-20000:]:
                hits, listed = command_hits(line), t.ioc_hits(line)
                if listed:
                    t.finding(90, "Command history", "%s typed something on your indicator list" % p["name"], line, "; ".join(listed))
                if hits:
                    shown += 1
                    if shown <= 40:  # People use such commands on purpose too, so this stays Low.
                        t.finding(35, "Command history", "%s typed a risky command" % p["name"], line, "; ".join(h[1] for h in hits))
                if hits or listed:
                    yield {"user": p["name"], "place": win(path), "command": t.redact(line)}
            if shown > 40:
                t.finding(35, "Command history", "%d more risky commands typed by %s" % (shown - 40, p["name"]), win(path), "Listed in evidence/command-history.json")
        for name, place in (("RunMRU", "the Run box"), ("TypedPaths", "the address bar of File Explorer")):
            key = p["hive"].get("Software\\%s\\Explorer\\%s" % (CURRENT, name)) if p["hive"] else None
            for value in key.values() if key else ():
                if value == "MRUList":
                    continue
                typed = re.sub(r"\\1$", "", key.text(value))
                if any(h[0] >= 30 for h in command_hits(typed)) or PASTED.search(typed[:20000]):
                    t.finding(90, "Command history", "%s ran a command from %s that looks pasted from a web page" % (p["name"], place), typed,
                              'Fake "I am not a robot" and "fix this error" pages ask people to do this. It usually installs a password stealer', "T1204.004")
                yield {"user": p["name"], "place": place, "command": t.redact(typed)}


# ---------------------------------------------------------------- event logs
LOGS = {
    "System": {104, 7045},
    "Security": {1102, 4624, 4625, 4688, 4698, 4720, 4728, 4732},
    "Microsoft-Windows-Windows Defender%4Operational": {1116, 1117, 5001, 5007, 5010, 5012},
    "Microsoft-Windows-WMI-Activity%4Operational": {5861},
    "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational": {21, 25},
    "Microsoft-Windows-Bits-Client%4Operational": {59},
    "Microsoft-Windows-PowerShell%4Operational": {4104},
    "Microsoft-Windows-Sysmon%4Operational": {1},
}


def read_events(name, wanted):
    """[(event number, time, fields)] of the last --event-days days."""
    path = locate("Windows\\System32\\winevt\\Logs\\%s.evtx" % name)
    if not path:
        if not re.search("Sysmon|Bits|Terminal", name):
            t.partial("the event log %s is missing" % name.replace("%4", "/"))
        return []
    since = t.S.now - t.ARGS.event_days * 86400
    log = EventLog(path)
    out = [(number, at, fields) for number, at, fields, _ in log.events(wanted) if at >= since]
    if log.bad:
        t.partial("%d of the blocks in the event log %s %s damaged or missing" % (log.bad, name.replace("%4", "/"), "is" if log.bad == 1 else "are"))
    return sorted(out, key=lambda e: e[1])


def get_events():
    rows, failed, sign_ins, scripts, cleared, weaker, threats = [], {}, {}, {}, [], [], {}

    def row(number, at, title, message):
        message = " ".join(str(message).split())[:1000]
        t.event(at, title, message)
        rows.append({"time": t.when(at), "id": number, "title": title, "message": message})

    for name, wanted in LOGS.items():
        try:
            events = read_events(name, wanted)
        except (OSError, Damaged) as e:
            t.partial("the event log %s could not be read: %s" % (name.replace("%4", "/"), e))
            continue
        for number, at, f in events:
            def g(key):
                return str(f.get(key, ""))
            day = t.when(at)
            if number == 1102:
                t.finding(80, "Log", "Security event log was cleared", "%s event 1102" % day, "By %s" % g("SubjectUserName"), "T1070.001")
                row(number, at, "Security event log was cleared", g("SubjectUserName"))
            elif number == 104:
                cleared.append("%s %s by %s" % (day, g("Channel"), g("SubjectUserName")))
                row(number, at, "event log cleared", g("Channel"))
            elif number == 7045:
                service, command = g("ServiceName"), g("ImagePath")
                for path in mentioned(command):
                    candidate(path, "event")
                if not suspicious(command, "Service", "%s (installed %s)" % (service, day), 20, "T1543.003") and re.search(
                        r"(?i)\\(temp|public|appdata|downloads)\\|^%?comspec|\\\\127\.0\.0\.1\\|\\admin\$\\|^\\\\", command):
                    t.finding(70, "Service", "Service ran from an unusual place: " + service, "%s (installed %s)" % (command, day),
                              "Attack tools install a service for a moment to run a command", "T1569.002")
                row(number, at, "new service", "%s | %s" % (service, command))
            elif number == 4698:
                commands, arguments = xml_fields(g("TaskContent"), "Command", "Arguments")
                command = " ".join(commands + arguments)
                suspicious(command, "Scheduled task", "%s (created %s)" % (g("TaskName"), day))
                row(number, at, "new scheduled task", "%s | %s" % (g("TaskName"), command))
            elif number == 4720:
                t.finding(50, "Account", "User account created: " + g("TargetUserName"), "%s by %s" % (day, g("SubjectUserName")), "Confirm you created it", "T1136.001")
                row(number, at, "account created", "%s by %s" % (g("TargetUserName"), g("SubjectUserName")))
            elif number in (4728, 4732):
                member = person_name(g("MemberSid"))
                if g("TargetSid") == "S-1-5-32-544":
                    t.finding(55, "Account", "An account was made administrator", "%s %s, by %s" % (day, member, g("SubjectUserName")), "Confirm you did this", "T1098")
                row(number, at, "account added to a group", "%s to %s by %s" % (member, g("TargetUserName"), g("SubjectUserName")))
            elif number == 4625:
                failed[g("IpAddress") or "-"] = failed.get(g("IpAddress") or "-", 0) + 1
            elif number in (4624, 21, 25):
                kind = g("LogonType") if number == 4624 else "10"
                user, source = (g("TargetUserName"), g("IpAddress")) if number == 4624 else (g("User").split("\\")[-1], g("Address"))
                if kind in ("3", "10") and source not in ("", "-", "127.0.0.1", "::1", "LOCAL") and user != "ANONYMOUS LOGON" and not user.endswith("$"):
                    sign_ins.setdefault((user, source, "Remote Desktop" if kind == "10" else "network"), []).append(at)
            elif number in (1116, 1117):
                threats.setdefault((g("Threat Name") or "Threat " + g("Threat ID"), g("Path")), []).append((number, at, g("Action Name"), g("Error Code")))
            elif number in (5001, 5010, 5012):
                t.finding(70, "Defender", "Defender protection was turned off", "%s event %d" % (day, number), "Turned off by a person, a policy or malware")
                row(number, at, "Defender turned off", "")
            elif number == 5007:
                new = g("New Value")
                if re.search(r"(?i)\\Exclusions\\(Paths|Processes|Extensions|IpAddresses)\\|\\Disable(AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|"
                             r"ScriptScanning|OnAccessProtection|BlockAtFirstSeen|ArchiveScanning|IntrusionPreventionSystem) = 0x1", new):
                    weaker.append("%s %s" % (day, re.sub(r"(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\", "", new)))
                    row(number, at, "Defender setting changed", new)
            elif number == 5861:
                text = " | ".join(str(v) for v in f.values())
                if not re.search(r'NTEventLogEventConsumer="SCM Event Log Consumer"', text) or re.search(r"(?i)CommandLineEventConsumer|ActiveScriptEventConsumer", text):
                    t.finding(65, "WMI persistence", "A program was set to start through WMI", day, text)
                    row(number, at, "WMI autostart added", text)
            elif number == 59:
                url = g("url") or " ".join(str(v) for v in f.values() if str(v).startswith("http"))
                if re.search(r"(?i)://[\d.]+[:/]|\.(exe|dll|ps1|bat|cmd|vbs|hta|msi|scr|zip)(\?|$)", url) and not re.search(
                        r"(?i)://[^/]*\.(microsoft|windowsupdate|gvt1|google|office|mozilla)\.(com|net)[:/]", url):
                    row(number, at, "background download", url)
            elif number in (4688, 1):
                program = (g("NewProcessName") or g("Image")).split("\\")[-1]
                if g("CommandLine") and suspicious(g("CommandLine"), "Command history", "%s (ran %s)" % (program, day), 0):
                    row(number, at, "suspicious command", g("CommandLine"))
            elif number == 4104:
                part = scripts.setdefault(g("ScriptBlockId"), {"at": at, "path": g("Path"), "level": f.get("Level"), "parts": {}})
                part["parts"][int(re.sub(r"\D", "", g("MessageNumber")) or 0)] = g("ScriptBlockText")

    if cleared:
        t.finding(55, "Log", "%d other event log(s) were cleared" % len(cleared), "\n".join(cleared[:8]), "Confirm you or a cleaning program did this", "T1070.001")
    if weaker:
        t.finding(50, "Defender", "Defender was weakened by %d change(s)" % len(weaker), "\n".join(weaker[:10]), "Confirm you did this")
    for (threat, path), seen in threats.items():
        # 1117 tells what Defender did about it. Without one, or with an error, the file may still be there.
        done = any(number == 1117 and re.match(r"(0x)?0*$", code) for number, _, _, code in seen)
        t.finding(50 if done else 80, "Defender", "Defender detected " + threat, path or "?", "%s, %s" % (t.when(seen[-1][1]), "removed or blocked" if done else "not dealt with as far as the log shows"), "T1204")
        row(seen[0][0], seen[-1][1], "Defender detection", "%s | %s" % (threat, path))
    total = sum(failed.values())
    if total >= 50:
        t.finding(50, "Sign-in", "%d failed sign-ins in %d days" % (total, t.ARGS.event_days), ", ".join("%s (%d)" % x for x in sorted(failed.items(), key=lambda x: -x[1])[:5]),
                  "Could be password guessing, or a saved password that is out of date")
    for source, count in failed.items():
        rows.append({"time": "", "id": 4625, "title": "failed sign-ins", "message": "%s (%d)" % (source, count)})
    for (user, source, how), times in sign_ins.items():
        place = "%s (%s), %s" % (source, how, t.when(times[0]))
        if failed.get(source, 0) >= 10:
            t.finding(90, "Sign-in", "Sign-in worked after many failures: " + user, place, "%d tries from there failed" % failed[source], "T1110")
        elif from_internet(source):
            t.finding(70 if how == "Remote Desktop" else 60, "Sign-in", user + " signed in from the internet", place, "This PC can be reached from outside. Confirm it was you", "T1021.001")
        for at in {int(x // 3600): x for x in times}.values():  # One line an hour is enough for the timeline.
            t.event(at, how + " sign-in", "%s from %s" % (user, source))
        rows.append({"time": t.when(times[0]), "id": 4624, "title": how + " sign-in", "message": "%s from %s" % (user, source)})
    recorded_scripts(scripts, row)
    return rows


def recorded_scripts(scripts, row):
    """PowerShell writes down scripts that look suspicious, in parts. Put the parts together and test the text."""
    known, shown = set(), 0
    for s in scripts.values():
        body = "".join(v for _, v in sorted(s["parts"].items()))
        if body in known or our_own(body):
            continue
        known.add(body)
        hits, place = command_hits(body), s["path"] or "typed or passed on the command line"
        if hits and re.match(r"(?i)c:\\(windows\\system32\\windowspowershell|program files\\(windows)?powershell)(\\.*)?\\modules\\", s["path"]):
            file = locate(s["path"])  # Modules of PowerShell do such things too. Their signature tells whether it is one.
            if file and is_there(file) and facts_about(file)[1] in ("microsoft", "signed"):
                continue
        if hits:
            shown += 1
            if shown <= 30:  # Administrators' scripts do these things too, so the score stays below that of a running command.
                t.finding(min(75, hits[0][0]), "Command history", "PowerShell ran a suspicious script (%s)" % t.when(s["at"]), "%s\n%s" % (place, hits[0][3]), "; ".join(h[1] for h in hits), hits[0][2])
        elif s["level"] != 3 or "__cmdletization_" in body:  # The last one: modules that Windows generates.
            continue
        row(4104, s["at"], "PowerShell script", "%s | %s" % (place, body[:1000]))


# ---------------------------------------------------------------- programs
def get_programs_run():
    """Programs that ran lately, even if they have been deleted since. Windows keeps these lists for its own use."""
    found = []
    base = hive("SYSTEM").get(control() + "\\Services\\bam")
    for place in ("State\\UserSettings", "UserSettings"):
        key = base.get(place) if base else None
        for k in key.keys() if key else ():
            for name, raw in k.values().items():
                m = re.match(r"\\Device\\HarddiskVolume(\d+)(\\.+)", name)
                if m and isinstance(raw, bytes) and len(raw) >= 8:
                    found.append(("C:" + m.group(2), moment(struct.unpack("<Q", raw[:8])[0]), person_name(k.name), "started", "", m.group(1)))
    # Most of these paths are on the Windows drive. The others are on drives that are not mounted here.
    volumes = {}
    for path, _, _, _, _, volume in found:
        volumes[volume] = volumes.get(volume, 0) + (1 if locate(path) else 0)
    main = max(volumes, key=lambda v: volumes[v]) if volumes else None
    found = [f[:5] if f[5] == main else ("volume %s:%s" % (f[5], f[0][2:]),) + f[1:5] for f in found]
    folders = {"{6D809377-6AF0-444B-8957-A3773F02200E}": "C:\\Program Files", "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "C:\\Program Files (x86)",
               "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "C:\\Windows\\System32", "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "C:\\Windows"}
    for p in people():
        key = p["hive"].get("Software\\" + CURRENT + "\\Explorer\\UserAssist") if p["hive"] else None
        for k in [k.get("Count") for k in key.keys()] if key else ():
            for name, raw in k.values().items() if k else ():
                if isinstance(raw, bytes) and len(raw) >= 68:
                    name = codecs.encode(name, "rot13")  # That is how Windows writes them down.
                    for number, folder in folders.items():
                        name = name.replace(number, folder)
                    if re.match(r"[A-Za-z]:\\", name):
                        found.append((name, moment(struct.unpack("<Q", raw[60:68])[0]), p["name"], "opened", ""))
    raw = hive("SYSTEM").value(control() + "\\Control\\Session Manager\\AppCompatCache", "AppCompatCache")
    at = struct.unpack("<I", raw[:4])[0] if isinstance(raw, bytes) and len(raw) > 60 else 0
    while at and raw[at:at + 4] == b"10ts" and at + 14 <= len(raw):
        size, length = struct.unpack("<IH", raw[at + 8:at + 14])
        path = raw[at + 14:at + 14 + length].decode("utf-16-le", "replace")
        if re.match(r"[A-Za-z]:\\", path):
            found.append((path, 0, "", "seen", ""))
        at += 12 + size
    try:
        path = locate("Windows\\AppCompat\\Programs\\Amcache.hve")
        key = Hive(path).get("Root\\InventoryApplicationFile") if path else None
        for k in key.keys() if key else ():
            sha1 = k.text("FileId")[4:]
            if re.match(r"[0-9a-f]{40}$", sha1):
                found.append((k.text("LowerCaseLongPath"), k.time, "", "installed or started", sha1))
    except (OSError, Damaged, struct.error) as e:
        t.partial("the program list of Windows (Amcache) could not be read: %s" % e)
    seen, hashes = {}, {path.lower(): sha1 for path, _, _, _, sha1 in found if sha1}
    for path, at, who, how, sha1 in found:
        old = seen.setdefault((path.lower(), who), {"path": path, "last_run": 0, "user": who, "how": set(), "sha1": ""})
        old["last_run"] = max(old["last_run"], at if how in ("started", "opened") else 0)
        old["how"].add(how)
        old["sha1"] = hashes.get(path.lower(), "")
    for r in sorted(seen.values(), key=lambda r: -r["last_run"]):
        path, there = r["path"], bool(locate(r["path"])) if r["path"][1:3] == ":\\" else None
        if re.search(r"(?i)\\(temp|tmp|public|downloads|appdata|programdata|perflogs)\\", path):
            if there:
                candidate(path, "ran")
            elif there is False and r["last_run"] and re.search(r"(?i)\\(temp|public|perflogs)\\", path) and not re.search(
                    r"(?i)\\(is-\w+\.tmp|nsis?\w+\.tmp|\{[\w\-]+\}|_mei\d+|chocolatey|winget)\\|setup|install|update", path):
                t.finding(35, "File", "Program ran from a temporary folder and is gone: " + path.split("\\")[-1], path + ("\nSHA1 " + r["sha1"] if r["sha1"] else ""),
                          "Last run %s by %s. Installers do this too" % (t.when(r["last_run"]), r["user"]), "T1070.004")
        if r["last_run"]:
            t.event(r["last_run"], "program last ran", "%s (%s)" % (path, r["user"]))
        yield dict(r, last_run=t.when(r["last_run"]) if r["last_run"] else "", how=", ".join(sorted(r["how"])), exists=there)
    for path in files_in("Windows\\Prefetch", r"\.pf$"):
        yield {"path": re.sub(r"-[0-9A-F]{8}$", "", os.path.basename(path)[:-3]), "last_run": t.when(os.stat(path).st_mtime), "user": "", "how": "prefetch", "sha1": "", "exists": None}


def get_software():
    """Installed programs, programs allowed through the firewall, and remote control tools."""
    tools, remote = re.compile(REMOTE_TOOLS, re.I), {}
    owners = [(hive("SOFTWARE"), "")] + [(hive("SOFTWARE"), "WOW6432Node\\")] + [(p["hive"], "Software\\") for p in people() if p["hive"]]
    for h, prefix in owners:
        key = h.get(prefix + CURRENT + "\\Uninstall")
        for k in key.keys() if key else ():
            name, day = k.text("DisplayName"), k.text("InstallDate")
            if not name:
                continue
            if re.match(r"(19|20)\d\d(0[1-9]|1[0-2])([0-2]\d|3[01])$", day):
                t.event(calendar.timegm((int(day[:4]), int(day[4:6]), int(day[6:]), 0, 0, 0)), "program installed (day only)", "%s %s" % (name, k.text("DisplayVersion")))
            if tools.search(name):
                remote[name] = "installed, %s" % k.text("Publisher")
            yield {"kind": "Program", "name": name, "detail": k.text("Publisher"), "where": k.text("InstallLocation"), "date": day}
    for s in t.S.evidence.get("Services", []):
        if s["kind"] == "service" and tools.search(s["name"]):
            remote[s["name"]] = "service, " + s["command"]
    for name, how in remote.items():
        t.finding(50, "Remote access", "Remote access or tunnel program: " + name, how, "Fake support callers and attackers install these. Confirm you did")
    key = hive("SYSTEM").get(control() + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules")
    if not key:
        t.partial("firewall rules could not be read")
    seen = set()
    for name in key.values() if key else ():
        rule = dict(x.split("=", 1) for x in key.text(name).split("|") if "=" in x)
        app = expand(rule.get("App", ""))
        if rule.get("Action") == "Allow" and rule.get("Active") == "TRUE" and rule.get("Dir") == "In" and app not in ("", "System") and app.lower() not in seen:
            seen.add(app.lower())
            if not app.lower().startswith("c:\\windows\\"):
                yield {"kind": "Allowed through the firewall", "name": app.split("\\")[-1], "detail": rule.get("Name", ""), "where": app, "date": ""}


def get_browser_extensions():
    chromes = ["Google/Chrome", "Google/Chrome Beta", "Microsoft/Edge", "BraveSoftware/Brave-Browser", "Vivaldi", "Chromium", "Yandex/YandexBrowser"]
    for p in people():
        local, roaming = locate(p["folder"] + "\\AppData\\Local"), locate(p["folder"] + "\\AppData\\Roaming")
        if local:
            for row in t.chrome_extensions(p["name"], ["%s/%s/User Data" % (local, b) for b in chromes] + ([roaming + "/Opera Software"] if roaming else [])):
                yield row
        if roaming:
            for row in t.firefox_extensions(p["name"], [roaming + "/Mozilla/Firefox/Profiles", roaming + "/Thunderbird/Profiles"]):
                yield row
    for h, prefix in [(hive("SOFTWARE"), "")] + [(p["hive"], "Software\\") for p in people() if p["hive"]]:
        for browser in ("Google\\Chrome", "Microsoft\\Edge", "BraveSoftware\\Brave", "Chromium", "Mozilla\\Firefox"):
            key = h.get("%sPolicies\\%s\\ExtensionInstallForcelist" % (prefix, browser))
            for name in key.values() if key else ():
                t.finding(50, "Browser", "A policy forces an extension into " + browser.split("\\")[-1], key.text(name), "Normal on a company PC, unusual at home")
                yield {"user": "", "browser": browser, "id": key.text(name), "name": "policy", "origin": "policy", "rights": []}
            key = h.get("%s%s\\NativeMessagingHosts" % (prefix, browser.replace("Mozilla\\Firefox", "Mozilla")))
            for k in key.keys() if key else ():
                path = locate(k.text())
                try:
                    program = str(json.loads(read_any_text(path)).get("path", "")) if path else ""
                except (OSError, ValueError, AttributeError):
                    continue
                candidate(program if program[1:2] == ":" else os.path.dirname(win(path)) + "\\" + program if path else "", "add-on")


def get_root_certificates():
    """Certificates that every program on this PC trusts."""
    stores = [(hive("SOFTWARE"), "Microsoft\\SystemCertificates\\ROOT\\Certificates", "every user"),
              (hive("SOFTWARE"), "Policies\\Microsoft\\SystemCertificates\\Root\\Certificates", "every user, by policy")]
    stores += [(p["hive"], "Software\\Microsoft\\SystemCertificates\\Root\\Certificates", p["name"]) for p in people() if p["hive"]]
    for h, path, store in stores:
        for k in h.get(path).keys() if h.get(path) else ():
            parts = stored_certificate(k)
            try:
                c = read_certificate(Der(parts[32]))
            except (KeyError, Damaged, IndexError, ValueError):
                t.partial("certificate %s could not be read" % k.name)
                continue
            name = c["subject"].get("CN") or c["subject"].get("O") or "?"
            # Number 2 says where its private key is kept on this PC.
            if 2 in parts and is_authority(c):
                t.finding(55, "Setting", "A program on this PC can pose as any website", name, "Its certificate is trusted, and the key to it is on this PC. Debugging proxies and some antivirus programs do this", "T1553.004")
            if k.time > t.S.now - t.ARGS.timeline_days * 86400:
                t.event(k.time, "root certificate added", name)
            yield {"store": store, "thumbprint": k.name.lower(), "subject": name}


# ---------------------------------------------------------------- files
SKIPPED_FOLDERS = re.compile(r"(windows|program files|program files \(x86\)|recovery|system volume information|windows\.old|\$winreagent|\$sysreset|config\.msi)$", re.I)
# Kinds of files that are never programs. Others in busy places are checked by their first bytes.
PLAIN_FILES = set((
    ".txt .log .json .xml .html .htm .css .js .map .ts .md .png .jpg .jpeg .gif .svg .ico .webp .bmp .pdf .doc .docx .xls .xlsx .ppt .pptx .csv .ini .cfg "
    ".conf .yml .yaml .toml .lock .db .db-wal .db-shm .sqlite .ldb .py .pyc .pyi .h .c .cpp .cs .java .class .jar .go .rs .rb .php .lnk .url .mp3 .mp4 .mkv "
    ".avi .wav .ttf .otf .woff .woff2 .zip .7z .rar .gz .cab .etl .evtx .pak .nupkg .xaml .resx .mum .cat .manifest .pdb .lib .po .mo .pri .bak .old "
    ".gitignore .automaticdestinations-ms").split())


COMPRESSED = "%d programs could not be read, because Windows compressed them and ntfs-3g does not know how. Mount the disk with -t ntfs3 to check them too"


def facts_about(path):
    """(SHA256, state of the signature, signer) of a file. Worked out once."""
    if path not in D.facts:
        D.facts[path] = signature_of(path)
    return D.facts[path]


def version_text(path, name):
    """One text that the maker of a program wrote into it, such as its original name."""
    data = t.read_bytes(path, 64 << 20)
    at = data.rfind(name.encode("utf-16-le") + b"\0\0")
    if at < 0:
        return ""
    raw = data[at + 2 * len(name) + 2:at + 2 * len(name) + 402].lstrip(b"\0")
    return re.split("[^\x20-\x7e]", raw.decode("utf-16-le", "replace"))[0]


def ntfs_marks(path):
    """Hidden, system and similar marks of a file, if the NTFS driver tells them."""
    for name, order in (("system.ntfs_attrib_be", "big"), ("system.ntfs_attrib", sys.byteorder)):
        try:
            return int.from_bytes(os.getxattr(path, name), order)
        except (OSError, AttributeError):
            pass
    return 0


def download_source(path):
    """Browsers note on a file where it came from. Not every NTFS driver shows that."""
    try:
        note = os.getxattr(path, "user.Zone.Identifier").decode("utf-8", "replace")
    except (OSError, AttributeError):
        return ""
    m = re.search(r"(?m)^HostUrl=(\S+)", note) or re.search(r"(?m)^ReferrerUrl=(\S+)", note)
    return m.group(1) if m else "the internet" if re.search(r"(?m)^ZoneId=[34]", note) else ""


def extension(path):
    return os.path.splitext(path)[1].lower()


def get_windows_files():
    """Programs in the Windows folders that Microsoft did not sign. On a clean PC these are mostly drivers."""
    if not D.listed:
        raise t.Skip("the signed lists of Windows are needed for this")
    paths = []
    for folder in ("System32", "SysWOW64", "System32\\drivers", "System32\\wbem", "System32\\spool\\prtprocs\\x64", ""):
        paths += [p for p in files_in("Windows\\" + folder) if extension(p) in PROGRAMS | SCRIPTS]
    bad = []

    def one(path):
        try:
            return path, facts_about(path)
        except OSError as e:
            bad.append("%s: %s" % (win(path), e.strerror))
            return path, None
    rows = [(p, f) for p, f in filter(None, t.parallel(one, paths)) if f]
    if bad:
        t.partial("%d files could not be read, e.g. %s" % (len(bad), bad[0]))
    if D.compressed:
        t.partial(COMPRESSED % len(D.compressed))
    t.log("%d of %d programs in the Windows folders are signed by Microsoft" % (sum(f[1] == "microsoft" for _, f in rows), len(rows)))
    for path, (sha256, state, signer) in rows:
        if state != "microsoft":
            candidate(win(path), "system")
            yield {"path": win(path), "sha256": sha256, "signature": state, "signer": signer}


def starts_like_a_program(path):
    with open(path, "rb", opener=t.opener) as f:
        return f.read(2) == b"MZ"


def is_memory_copy(path):
    """Windows keeps copies of the memory at the top of the drive. They are huge and nothing that runs."""
    try:
        return bool(re.search(r"(?i)[\\/](pagefile|hiberfil|swapfile)\.sys$", path)) and not starts_like_a_program(path)
    except OSError:
        return False  # Unknown, so whoever reads it next reports the problem.


def container_images():
    """Containers and Windows Sandbox keep whole Windows systems of their own there."""
    return set(filter(None, map(locate, ("ProgramData\\Docker\\windowsfilter", "ProgramData\\containerd\\root", "ProgramData\\Microsoft\\Windows\\Containers"))))


def find_files():
    """Programs at the top of the drive and in the folders that malware can write to without administrator rights."""
    start, found, busy = time.time(), 0, re.compile(r"(?i)[\\/](temp|tmp|public|downloads|desktop|roaming|perflogs|(programdata|local)[\\/][^\\/]+)$")
    top = locate("\\")
    rest = [os.path.join(top, n) for n in listing(top).values() if not SKIPPED_FOLDERS.match(n)]
    roots = [locate("Windows\\" + n) for n in ("Temp", "Tasks", "tracing", "System32\\spool\\drivers\\color", "Fonts", "debug")] + [p for p in rest if os.path.isdir(p) and not os.path.islink(p)]
    closed, peeked = [], 0
    images = container_images()
    for folder in sorted(images):
        t.log("not searched: %s (container images)" % win(folder))
    walks = [[(top, [], [n for n in listing(top).values() if not is_memory_copy(os.path.join(top, n))])]]
    walks += [os.walk(root, onerror=lambda e: closed.append(win(e.filename))) for root in filter(None, roots)]
    for walk in walks:
        for folder, folders, names in walk:
            folders[:] = [n for n in folders if os.path.join(folder, n) not in images]
            if time.time() - start > t.ARGS.walk_minutes * 60:
                t.partial("stopped after %d minutes with folders left; raise --walk-minutes" % t.ARGS.walk_minutes)
                return
            lively = busy.search(folder)
            for name in names:
                kind = extension(name)
                program = kind in PROGRAMS or kind in SCRIPTS
                if not program and (not lively or kind in PLAIN_FILES or peeked > 30000):
                    continue
                path = os.path.join(folder, name)
                try:
                    info = os.lstat(path)
                    if program and stat.S_ISLNK(info.st_mode):
                        is_there(path)
                    if not stat.S_ISREG(info.st_mode) or info.st_size == 0 or not program and info.st_size < 2048:
                        continue
                    if not program:
                        peeked += 1
                        if not starts_like_a_program(path):
                            continue
                except OSError:
                    closed.append(win(path))
                    continue
                D.candidates.setdefault(path, set()).add("found")
                found += 1
    if closed:
        t.partial("%d folders or files could not be read, e.g. %s" % (len(closed), ", ".join(closed[:3])))
    t.log("%d programs and scripts found" % found)
    return [{"files": found}]


def find_listed_names():
    """Files anywhere on the disk whose name is on your list. Nothing but the names is read."""
    start, images, closed, windows = time.time(), container_images(), [], locate("Windows")
    for folder, folders, names in os.walk(locate("\\"), onerror=lambda e: closed.append(win(e.filename))):
        folders[:] = sorted((n for n in folders if os.path.join(folder, n) not in images), key=lambda n: os.path.join(folder, n) == windows)  # Windows comes last
        if time.time() - start > t.ARGS.walk_minutes * 60:
            t.partial("stopped after %d minutes with folders left; raise --walk-minutes" % t.ARGS.walk_minutes)
            break
        for name in names:
            if name.lower() in t.S.iocs["name"]:
                yield {"path": win(os.path.join(folder, name))}
    if closed:
        t.partial("%d folders could not be read, e.g. %s" % (len(closed), ", ".join(closed[:3])))


# Microsoft never signed these. They come with its tools for programmers.
DEBUG_LIBRARIES = re.compile(r"(d3d1\d(_\d)?sdklayers|d2d1debug\d?|dxgidebug)\.dll$")
# Windows Installer keeps the icons of shortcuts inside small programs. Only administrators can write there.
INSTALLER_ICON = re.compile(r"(?i)[a-z]:\\Windows\\Installer\\\{[\w\-]+\}\\[^\\]+\.ico$")


def score_program(f):
    """Facts in, score and reasons out. The same rules as on a running Windows."""
    score, why, path = 0, [], f["path"]
    name, kind = path.split("\\")[-1].lower(), extension(path)
    known = kind in PROGRAMS or kind in RARE_PROGRAMS
    program = known or f["program"]
    state = f["signature"]
    if state == "changed":
        score, why = 60, ["file was changed after it was signed"]
    elif state == "stuffed":
        score, why = 60, ["data was hidden inside its signature, where Windows does not look (%s)" % f["signer"]]
    elif state == "odd":
        score, why = 40, ["signature is not trusted: " + f["signer"]]
    elif state == "expired":
        score, why = 25, [f["signer"]]
    elif state == "claimed":
        score, why = 15, ["its signature could not be checked to the end, because the certificate of its issuer is neither on this disk nor on this Linux"]
    elif state == "none" or state == "unknown" and program:
        score, why = 20, ["not signed" if state == "none" else "no signature that can be checked"]
    elif state == "unknown" and kind != ".lnk":
        score, why = 5, ["unsigned script"]
    if name in SYSTEM_NAMES and not re.match(r"(?i)[a-z]:\\Windows\\((System32|SysWOW64|WinSxS|servicing|SystemApps|UUS|SoftwareDistribution)\\|explorer\.exe$)", path):
        score, why = score + 60, why + ["uses a Windows system file name outside its usual folder"]
    if "\u202e" in name:
        score, why = score + 70, why + ["its name is partly written backwards to hide the real type"]
    if re.search(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip)\s*\.(exe|scr|com|pif|bat|cmd|vbs|hta|ps1|js|lnk)$", name):
        score, why = score + 50, why + ["double extension that hides the real type"]
    if program and not known and not INSTALLER_ICON.match(path):
        score, why = (score + 25, why + ["a program with the name of another kind of file"]) if kind else (score + 10, why + ["a program without .exe in its name"])
    if f["real_name"] in SCRIPT_HOSTS and name != f["real_name"]:
        score, why = score + 60, why + ["is really %s under another name" % f["real_name"]]
    if f["claims_microsoft"]:
        score, why = score + 40, why + ["says it is from Microsoft, but Microsoft did not sign it"]
    if f["twin"]:
        score, why = (score + 40, why + ["has the name of a Windows library, which can trick a trusted program into loading it"]) if kind == ".dll" else (
            score + 10, why + ["has the name of a Windows program"])
    if not score:
        return 0, why
    # A valid signature earns trust, so context only adds up for the rest.
    inside, origins = re.match(r"(?i)[a-z]:\\Program Files", path), set(f["origins"])
    if re.search(r"(?i)\\(temp|tmp|public|downloads|\$recycle\.bin|perflogs)\\", path):
        score, why = score + 15, why + ["in a temporary or shared folder"]
    elif re.search(r"(?i)\\(appdata|programdata)\\", path):
        score, why = score + 5, why + ["in a user-writable folder"]
    elif "system" in origins:
        score, why = score + 15, why + ["in a Windows folder, but not put there by Windows"]
    if origins & STARTED:
        score, why = score + (15 if inside else 30), why + ["starts automatically (%s)" % ", ".join(sorted(origins & STARTED))]
    elif "add-on" in origins:
        score, why = score + (5 if inside else 25), why + ["loaded by Windows or Office as an add-on"]
    if f["recent"]:
        score, why = score + 10, why + ["new or changed in the %d days before this PC was last used" % t.ARGS.recent_days]
    if f["hidden"]:
        score, why = score + 10, why + ["hidden file"]
    if f["commands"]:
        score, why = score + f["commands"][0] // 2, why + ["contains a command that " + f["commands"][1]]
    return min(100, score), why


def rank_files():
    if t.status_of("File search") != "OK":
        t.partial("the file list is incomplete, see File search")
    cut, items, bad = t.S.now - t.ARGS.recent_days * 86400, [], []
    for path, origins in D.candidates.items():
        try:
            info = os.stat(path)
            kind = extension(path)
            listed = kind in PROGRAMS or kind in SCRIPTS or kind in RARE_PROGRAMS
            program = False
            if stat.S_ISREG(info.st_mode) and not listed:
                with open(path, "rb", opener=t.opener) as f:
                    program = f.read(2) == b"MZ"
            if stat.S_ISREG(info.st_mode) and (listed or program or kind in {".js", ".py", ".pyw", ".psm1", ".a3x", ".au3", ".ahk", ".jar", ".lnk", ".msc"}):
                items.append((path, origins, info, program))
        except OSError as e:
            if os.path.lexists(path) and not os.path.islink(path):
                bad.append("%s: %s" % (win(path), e.strerror))
    # Whatever starts by itself goes first, then the newest files.
    items.sort(key=lambda i: (not i[1] - {"found"}, -max(i[2].st_mtime, i[2].st_ctime)))
    most = max(t.ARGS.max_files, 20000)
    if len(items) > most:
        t.partial("checked %d of %d files, newest first; raise --max-files" % (most, len(items)))
    others = [k for k in ("md5", "sha1") if t.S.iocs and any(len(h) == {"md5": 32, "sha1": 40}[k] for h in t.S.iocs["hash"])]

    def one(item):
        path, origins, info, program = item
        name, kind, shown = os.path.basename(path).lower(), extension(path), win(path)
        try:
            sha256, state, signer = facts_about(path)
        except OSError as e:
            bad.append("%s: %s" % (shown, e.strerror))
            return None
        if kind == ".ps1" and state == "unknown" and 20000 < info.st_size < 2 << 20 and our_own(text_of(path)):
            return None
        f = {"path": shown, "sha256": sha256, "size": info.st_size, "modified": t.when(info.st_mtime), "changed": info.st_ctime, "origins": sorted(origins), "signature": state,
             "signer": signer, "program": program, "recent": max(info.st_mtime, info.st_ctime) > cut, "hidden": bool(ntfs_marks(path) & 2), "commands": None, "real_name": "",
             "claims_microsoft": False, "vt": "", "vt_link": ""}
        trusted, inside = state in ("microsoft", "signed"), shown.lower().startswith("c:\\windows\\")
        f["twin"] = kind in (".dll", ".exe") and not trusted and not inside and name not in SHARED_LIBRARIES and name not in SYSTEM_NAMES and bool(locate("Windows\\System32\\" + name))
        try:
            if state == "microsoft" and (program or kind in (".exe", ".com", ".scr")) and not re.match(r"(?i)[a-z]:\\(Windows|Program Files( \(x86\))?)\\", shown):
                f["real_name"] = re.sub(r"\.mui$", "", version_text(path, "OriginalFilename").lower())
            elif not trusted and kind in PROGRAMS and re.match(r"(?i)c:\\windows\\(system32|syswow64)(\\drivers|\\wbem)?\\[^\\]+$", shown):
                f["claims_microsoft"] = not DEBUG_LIBRARIES.match(name) and version_text(path, "CompanyName") == "Microsoft Corporation"
            if not trusted and kind in (".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".wsf", ".lnk") and info.st_size < 2 << 20 and (
                    origins - {"found"} or re.search(r"(?i)\\(temp|public|downloads|desktop|startup)\\", shown)):
                hits = command_hits(shortcut(path) if kind == ".lnk" else read_any_text(path))
                f["commands"] = (hits[0][0], ", ".join(h[1] for h in hits)) if hits else None
        except (OSError, Damaged, struct.error, IndexError):
            pass
        for k in others:
            f[k] = t.file_hash(path, k)
        f["score"], f["reasons"] = score_program(f)
        source = download_source(path) if f["score"] >= 30 else ""
        if source:
            f["reasons"].append("came from " + source)
        return f
    rows = sorted(filter(None, t.parallel(one, items[:most])), key=lambda r: -r["score"])
    if bad:
        t.partial("%d files could not be read, e.g. %s" % (len(bad), bad[0]))
    if D.compressed:
        t.partial(COMPRESSED % len(D.compressed))
    if D.online:
        t.log("%d programs are only in the cloud, so they were not checked" % len(D.online), "WARN")
    return rows


# ---------------------------------------------------------------- comparing with the last run
def snapshot():
    """Section -> (check it depends on, score for new items, keys)."""
    def rows(name, form, when_=lambda r: True):
        # Programs such as Defender and browsers move to a new folder with every update. Only the version in its name differs.
        return [re.sub(r"\\v?\d+(?=((?:\.\d+){2,}[\w.\-]*))\1(?=\\)", r"\\(version)", form.format(**r)) for r in t.S.evidence.get(name, []) if when_(r)]
    for r in t.S.evidence.get("Services", []):
        r["plain_name"] = re.sub(r"_[0-9a-f]{4,8}$", "", r["name"])
    return {
        "Services": ("Services", 50, rows("Services", "{plain_name} | {command} | {library}", lambda r: r["kind"] == "service")),
        "Drivers": ("Services", 50, rows("Services", "{name} | {command}", lambda r: r["kind"] == "driver")),
        "Scheduled tasks": ("Scheduled tasks", 50, rows("Scheduled tasks", "{task} | {commands}")),
        "Registry autostart places": ("Registry autostart places", 60, rows("Registry autostart places", "{place} | {name} | {value}")),
        "Startup folders": ("Startup folders", 60, rows("Startup folders", "{file} | {command}")),
        "WMI subscriptions": ("WMI subscriptions", 80, rows("WMI subscriptions", "{kind} | {detail}")),
        "Accounts": ("Accounts", 80, rows("Accounts", "{type} | {name} | enabled={enabled}")),
        "Security settings": ("Security settings", 50, rows("Security settings", "{setting} | {value}")),
        "Defender exclusions": ("Defender", 80, rows("Defender", "{type} | {value}", lambda r: r["type"].startswith("Exclusion"))),
        "Root certificates": ("Root certificates", 35, rows("Root certificates", "{thumbprint} | {subject}")),
        "Hosts file": ("Hosts file", 50, rows("Hosts file", "{entry}")),
        "Browser extensions": ("Browser extensions", 40, rows("Browser extensions", "{user} | {id} | {name}")),
        "Programs and firewall rules": ("Installed programs", 30, rows("Installed programs", "{kind} | {name} | {where}")),
        "Windows files not from Microsoft": ("Windows folder", 50, rows("Windows folder", "{path} | {sha256}")),
        "Auto-starting files (not Microsoft)": ("File ranking", 35, rows("File ranking", "{path} | {sha256}", lambda r: r["signature"] != "microsoft" and STARTED & set(r["origins"]))),
    }


def with_damage(func):
    """A check that came across damaged files may have missed something there, so its result says so."""
    try:
        for row in func() or ():
            yield row
    finally:
        for path, places in sorted(D.damage.items()):
            t.partial("%d damaged %s in %s" % (places, "place" if places == 1 else "places", path))
        D.damage.clear()


def run_checks():
    for name, func, minutes in (
            ("System", get_system, 5), ("Signed lists of Windows", read_catalogs, 15), ("Services", get_services, 5), ("Scheduled tasks", get_tasks, 5),
            ("Registry autostart places", get_autostarts, 5), ("Startup folders", get_startup, 5), ("Shortcuts", get_shortcuts, 5), ("WMI subscriptions", get_wmi, 5), ("Accounts", get_accounts, 5),
            ("Security settings", get_settings, 5), ("Defender", get_defender, 5), ("Hosts file", get_hosts, 5), ("Command history", get_history, 5),
            ("Root certificates", get_root_certificates, 5), ("Browser extensions", get_browser_extensions, 5), ("Installed programs", get_software, 5),
            ("Event logs", get_events, 20), ("Program history", get_programs_run, 5), ("Windows folder", get_windows_files, 20),
            ("File search", find_files, t.ARGS.walk_minutes + 2), ("File names", find_listed_names, t.ARGS.walk_minutes + 2), ("File ranking", rank_files, 40)):
        if name == "File names" and not (t.S.iocs and t.S.iocs["name"]):
            continue  # Only for names on your own list.
        t.check(name, lambda: with_damage(func), minutes=minutes)
