"""Makes a small fake Windows disk for the tests. Only the Python standard library is used.

Nothing on it can do harm: the "programs" are a header and some letters and cannot run, the suspicious
commands are plain text, and every address in them ends in .invalid, which cannot exist.
"""
import base64
import glob
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

SCRIPT = os.environ.get("TRIAGE_SCRIPT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "linux-triage.py"))
NOW = time.time()


def filetime(days_ago=1.0):
    """A time as Windows counts it, so many days ago."""
    return int((NOW - days_ago * 86400 + 11644473600) * 1e7)


# ---------------------------------------------------------------- registry
class Registry(object):
    """A registry file. put() adds a key with its values, bytes() is the file."""

    def __init__(self):
        self.root = {"values": {}, "keys": {}, "when": filetime(100), "name": "ROOT"}

    def put(self, path, values=None, days_ago=100.0):
        key = self.root
        for part in path.split("\\"):
            if part:
                key = key["keys"].setdefault(part.upper(), {"values": {}, "keys": {}, "when": filetime(100), "name": part})
        key["values"].update(values or {})
        key["when"] = filetime(days_ago)
        return self

    def cell(self, data):
        at = len(self.body)
        size = (len(data) + 11) // 8 * 8
        self.body += struct.pack("<i", -size) + data + b"\0" * (size - 4 - len(data))
        return at

    def value(self, name, value):
        if isinstance(value, bool):
            value = int(value)
        kind, raw = (value if isinstance(value, tuple) else (4, struct.pack("<I", value)) if isinstance(value, int) else (3, value) if isinstance(value, bytes)
                     else (7, ("\0".join(value) + "\0\0").encode("utf-16-le")) if isinstance(value, list) else (1, (value + "\0").encode("utf-16-le")))
        size = len(raw)
        if size <= 4:
            size, where = size | 0x80000000, struct.unpack("<I", raw.ljust(4, b"\0"))[0]
        elif size > 16344:  # Windows cuts long values into blocks.
            blocks = [self.cell(raw[i:i + 16344]) for i in range(0, size, 16344)]
            where = self.cell(struct.pack("<2sHII", b"db", len(blocks), self.cell(struct.pack("<%dI" % len(blocks), *blocks)), 0))
        else:
            where = self.cell(raw)
        try:
            name, flag = name.encode("ascii"), 1
        except UnicodeEncodeError:
            name, flag = name.encode("utf-16-le"), 0
        return self.cell(struct.pack("<2sHIIIHH", b"vk", len(name), size, where, kind, flag, 0) + name)

    def key(self, key, parent, flags):
        name = key["name"].encode("latin-1")
        at = self.cell(b"\0" * (76 + len(name)))
        below = [(k["name"], self.key(k, at, 0x20)) for _, k in sorted(key["keys"].items())]
        lists = []
        for i in range(0, len(below), 400):
            part = below[i:i + 400]
            lists.append(self.cell(struct.pack("<2sH", b"lf", len(part)) + b"".join(struct.pack("<I4s", w, n.encode("latin-1")[:4].ljust(4, b"\0")) for n, w in part)))
        where = lists[0] if len(lists) == 1 else self.cell(struct.pack("<2sH%dI" % len(lists), b"ri", len(lists), *lists)) if lists else 0xffffffff
        values = [self.value(n, v) for n, v in key["values"].items()]
        table = self.cell(struct.pack("<%dI" % len(values), *values)) if values else 0xffffffff
        self.body[at + 4:at + 80 + len(name)] = struct.pack("<2sHQIIIIIIIIIIIIIIIHH", b"nk", flags, key["when"], 0, parent, len(below), 0, where, 0xffffffff,
                                                            len(values), table, 0xffffffff, 0xffffffff, 0, 0, 0, 0, 0, len(name), 0) + name
        return at

    def bytes(self, first=1, second=1, days_ago=1.0):
        self.body = bytearray(b"hbin" + b"\0" * 28)
        root = self.key(self.root, 0xffffffff, 0x2c)
        size = (len(self.body) + 4 + 4095) // 4096 * 4096
        rest = size - len(self.body)
        self.body += struct.pack("<i", rest) + b"\0" * (rest - 4)
        self.body[4:12] = struct.pack("<II", 0, size)
        head = struct.pack("<4sIIQIIIIIII", b"regf", first, second, filetime(days_ago), 1, 5, 0, 1, root, size, 1).ljust(508, b"\0")
        check = 0
        for (n,) in struct.iter_unpack("<I", head):
            check ^= n
        return (head + struct.pack("<I", check)).ljust(4096, b"\0") + bytes(self.body)


def marvin(data):
    """The checksum of an entry in a registry log. Entries are always a multiple of 8 bytes long."""
    low, high, mask = 0x7a4e55c5, 0x82ef4d88, 0xffffffff

    def turn(value, by):
        return (value << by | value >> 32 - by) & mask
    for (value,) in struct.iter_unpack("<I", data + b"\x80" + b"\0" * 7):
        low = (low + value) & mask
        high ^= low
        low = (turn(low, 20) + high) & mask
        high = turn(high, 9) ^ low
        low = (turn(low, 27) + high) & mask
        high = turn(high, 19)
    return struct.pack("<II", low, high)


def old_registry_log(old, new):
    """The same in the way of Windows 7. The file keeps its size there."""
    parts = [new[i:i + 512] for i in range(4096, len(new), 512)]
    changed = [p != old[4096 + 512 * i:4608 + 512 * i] for i, p in enumerate(parts)]
    bits = bytes(sum(changed[i + j] << j for j in range(8)) for i in range(0, len(changed), 8))
    head = old[:512] + b"DIRT" + bits
    return head + b"\0" * (-len(head) % 512) + b"".join(p for p, c in zip(parts, changed) if c)


def registry_log(old, new, number):
    """The log that leads from one state of a registry file to another. Windows writes there first."""
    out, new = [old[:512]], new[4096:]
    pages = [i for i in range(0, len(new), 4096) if new[i:i + 4096] != old[4096 + i:4096 + i + 4096]]
    for half in (pages[:len(pages) // 2], pages[len(pages) // 2:]):  # two entries, one after the other
        body = b"".join(struct.pack("<II", i, 4096) for i in half) + b"".join(new[i:i + 4096] for i in half)
        size = (40 + len(body) + 511) // 512 * 512
        head, body = struct.pack("<4s5I", b"HvLE", size, 0, number, len(new), len(half)), body.ljust(size - 40, b"\0")
        head += marvin(body)
        out.append(head + marvin(head) + body)
        number += 1
    return b"".join(out)


# ---------------------------------------------------------------- event logs
class EventLog(object):
    """An .evtx file. Every block of it stores layouts and names once and refers to them later, as in real ones."""

    def __init__(self):
        self.buf, self.names, self.layouts, self.number, self.last, self.full = bytearray(512), {}, {}, 0, 0, []

    def name(self, text):
        at = self.names.get(text, len(self.buf) + 4)
        self.buf += struct.pack("<I", at)
        if text not in self.names:
            self.names[text] = at
            self.buf += struct.pack("<IHH", 0, 0, len(text)) + text.encode("utf-16-le") + b"\0\0"

    def element(self, name, content, attributes=()):
        """content: a list of elements, or the number of a value with its type."""
        self.buf += struct.pack("<BH", 0x41 if attributes else 1, 0xffff)
        size_at = len(self.buf)
        self.buf += b"\0" * 4
        self.name(name)
        if attributes:
            start = len(self.buf)
            self.buf += b"\0" * 4
            for key, value in attributes:
                self.buf += b"\x06"
                self.name(key)
                self.buf += struct.pack("<BHB", 0x0e, *value) if isinstance(value, tuple) else struct.pack("<BBH", 5, 1, len(value)) + value.encode("utf-16-le")
            self.buf[start:start + 4] = struct.pack("<I", len(self.buf) - start - 4)
        self.buf += b"\x02"
        if isinstance(content, tuple):
            self.buf += struct.pack("<BHB", 0x0e, *content)
        else:
            for x in content:
                self.buf += struct.pack("<BHB", 0x0e, *x[1:]) if x[0] is None else b""
                if x[0] is not None:
                    self.element(*x)
        self.buf += b"\x04"
        self.buf[size_at:size_at + 4] = struct.pack("<I", len(self.buf) - size_at - 4)

    def use_layout(self, key, elements, values):
        """A layout, written out the first time it is used, followed by the values that belong into it."""
        self.buf += b"\x0f\x01\x01\x00\x0c\x01" + struct.pack("<I", len(self.layouts) + 1)
        at = self.layouts.get(key, len(self.buf) + 4)
        self.buf += struct.pack("<I", at)
        if key not in self.layouts:
            self.layouts[key] = at
            self.buf += b"\0" * 24
            start = len(self.buf)
            self.buf += b"\x0f\x01\x01\x00"
            self.element(*elements)
            self.buf += b"\0"
            self.buf[at + 20:at + 24] = struct.pack("<I", len(self.buf) - start)
        self.buf += struct.pack("<I", len(values)) + b"".join(struct.pack("<HBB", len(raw), kind, 0) for kind, raw in values)
        for _, raw in values:
            self.buf += raw

    def add(self, *event, **more):
        """An event with its number and its fields. When a block is full, it goes into a new one."""
        self.number += 1
        old = bytearray(self.buf), self.last
        self.write(*event, **more)
        if len(self.buf) > 65536:
            self.buf, self.last = old
            self.full.append(self.block())
            self.buf, self.names, self.layouts = bytearray(512), {}, {}
            self.write(*event, **more)
        assert len(self.buf) <= 65536
        return self

    def write(self, event, fields, days_ago=1.0, level=4, user_data=None):
        when, start = filetime(days_ago), len(self.buf)
        self.last = start
        self.buf += struct.pack("<4sIQQ", b"\x2a\x2a\0\0", 0, self.number, when)
        data = [(4, bytes([v])) if isinstance(v, bool) else (8, struct.pack("<I", v)) if isinstance(v, int) else (0x13, v) if isinstance(v, bytes) else (1, v.encode("utf-16-le"))
                for v in fields.values()]
        # The fields are packed XML inside the packed XML, so they are laid out where they will end up.
        system = ("Event", [("System", [("EventID", (0, 6)), ("Level", (1, 4)), ("TimeCreated", [], [("SystemTime", (2, 17))])]), (None, 3, 0x21)])
        head = [(6, struct.pack("<H", event)), (4, bytes([level])), (17, struct.pack("<Q", when))]
        self.use_layout("system", system, head + [(0x21, b"")])
        size_at = len(self.buf) - sum(len(r) for _, r in head) - 4
        begin = len(self.buf)
        inside = [((n, (i, data[i][0])) if user_data else ("Data", (i, data[i][0]), [("Name", n)])) for i, n in enumerate(fields)]
        self.use_layout((event, tuple(fields)), ("UserData", [(user_data, inside)]) if user_data else ("EventData", inside), data)
        self.buf[size_at:size_at + 2] = struct.pack("<H", len(self.buf) - begin)
        size = len(self.buf) + 4 - start
        self.buf += struct.pack("<I", size)
        self.buf[start + 4:start + 8] = struct.pack("<I", size)

    def block(self):
        self.buf[:56] = struct.pack("<8sQQQQIIII", b"ElfChnk\0", 1, self.number, 1, self.number, 128, self.last, len(self.buf), zlib.crc32(self.buf[512:]))
        return bytes(self.buf).ljust(65536, b"\0")

    def bytes(self):
        blocks = self.full + [self.block()]
        return struct.pack("<8sQQQIHHHH", b"ElfFile\0", 0, len(blocks) - 1, self.number + 1, 128, 1, 3, 4096, len(blocks)).ljust(4096, b"\0") + b"".join(blocks)


# ---------------------------------------------------------------- certificates and signatures
def der(tag, *parts):
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else (lambda n: bytes([0x80 | len(n)]) + n)(len(body).to_bytes((len(body).bit_length() + 7) // 8, "big"))
    return bytes([tag]) + size + body


def number(n):
    return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def oid(text):
    parts = [int(x) for x in text.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for n in parts[2:]:
        group = [n & 0x7f]
        while n > 127:
            n >>= 7
            group.insert(0, n & 0x7f | 0x80)
        out += bytes(group)
    return der(6, out)


OLD_NAME = "1.3.14.3.2.29"   # what Microsoft called SHA1 with RSA in the nineties
SHA256, RSA, RSA_SHA256 = [der(0x30, oid(o), der(5)) for o in ("2.16.840.1.101.3.4.2.1", "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11")]


def is_prime(n):
    if any(n % p == 0 for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(12):
        x = pow(random.randrange(2, n - 1), odd, n)
        if x not in (1, n - 1) and n - 1 not in [pow(x, 2 ** i, n) for i in range(1, twos)]:
            return False
    return True


def inverse(a, n):
    """The number that turns a into 1 when both are multiplied, counting modulo n."""
    x, y, rest = 1, 0, n
    while rest:
        a, rest, x, y = rest, a % rest, y, x - a // rest * y
    return x % n


class Signer(object):
    """A made-up certificate with its key. Much too small to be safe, but quick to make.
    With a use, it may only sign that kind of thing. Without one, it may sign other certificates."""

    def __init__(self, organisation, name, issuer=None, use=None, method=None, until=2040):
        def prime():
            while True:
                p = random.getrandbits(512) | 1 << 511 | 1 << 510 | 1
                if p % 65537 != 1 and is_prime(p):
                    return p
        p, q = prime(), prime()
        self.modulus, self.secret = p * q, inverse(65537, (p - 1) * (q - 1))
        self.issuer = issuer or self
        self.name = der(0x30, *[der(0x31, der(0x30, oid(o), der(0x0c, v.encode()))) for o, v in (("2.5.4.10", organisation), ("2.5.4.3", name))])
        self.serial = number(random.getrandbits(64) | 1)
        key = der(0x30, RSA, der(3, b"\0", der(0x30, number(self.modulus), number(65537))))
        rule = (oid("2.5.29.37"), der(4, der(0x30, oid(use)))) if use else (oid("2.5.29.19"), der(4, der(0x30, der(1, b"\xff"))))
        may_sign = der(0xa3, der(0x30, der(0x30, *rule)))
        dates = der(0x30, der(0x17, b"200101000000Z"), der(0x17, b"%d0101000000Z" % (until % 100)))
        how = der(0x30, oid(method), der(5)) if method else RSA_SHA256
        content = der(0x30, der(0xa0, number(2)), self.serial, how, self.issuer.name, dates, self.name, key, may_sign)
        self.certificate = der(0x30, content, how, der(3, b"\0", self.issuer.sign(content, method == OLD_NAME)))
        self.thumbprint = hashlib.sha1(self.certificate).hexdigest()

    def sign(self, message, sha1=False):
        block = der(0x30, der(0x30, oid("1.3.14.3.2.26"), der(5)), der(4, hashlib.sha1(message).digest())) if sha1 else der(0x30, SHA256, der(4, hashlib.sha256(message).digest()))
        size = (self.modulus.bit_length() + 7) // 8
        return pow(int.from_bytes(b"\0\1" + b"\xff" * (size - 3 - len(block)) + b"\0" + block, "big"), self.secret, self.modulus).to_bytes(size, "big")

    def chain(self):
        """Its certificate and those above it, but not the root."""
        chain, c = [], self
        while c.issuer is not c:
            chain.append(c.certificate)
            c = c.issuer
        return chain or [self.certificate]

    def entry(self, kind, body, year=None, stamp=None):
        """The part of a signature that says who signed. With a year, it also says when. A stamp gets the signature and returns what to add."""
        marks = [(oid("1.2.840.113549.1.9.3"), oid(kind)), (oid("1.2.840.113549.1.9.4"), der(4, hashlib.sha256(body).digest()))]
        marks = b"".join(der(0x30, name, der(0x31, value)) for name, value in marks + ([(oid("1.2.840.113549.1.9.5"), der(0x17, b"%d0601000000Z" % (year % 100)))] if year else []))
        signed = self.sign(der(0x31, marks))
        return der(0x30, number(1), der(0x30, self.issuer.name, self.serial), SHA256, der(0xa0, marks), RSA, der(4, signed), stamp(signed) if stamp else b"")

    def signature(self, kind, content, stamp=None, more=()):
        """A signature block around content, as Windows programs carry it."""
        return der(0x30, oid("1.2.840.113549.1.7.2"), der(0xa0, der(
            0x30, number(1), der(0x31, SHA256), der(0x30, oid(kind), der(0xa0, content)), der(0xa0, *(self.chain() + list(more))),
            der(0x31, self.entry(kind, content[content_start(content):], stamp=stamp)))))

    def stamp(self, year):
        """A time stamp of this signer. It proves that the signature it is for existed then."""
        def made(signed):
            document = der(0x30, number(1), oid("1.2.3"), listed(hashlib.sha256(signed).digest()), number(7), der(0x18, b"%d0601000000Z" % year))
            return der(0xa1, der(0x30, oid("1.3.6.1.4.1.311.3.3.1"), der(0x31, self.signature("1.2.840.113549.1.9.16.1.4", der(4, document)))))
        return made

    def old_stamp(self, year):
        """The kind that was used until about 2015."""
        return lambda signed: der(0xa1, der(0x30, oid("1.2.840.113549.1.9.6"), der(0x31, self.entry("1.2.840.113549.1.7.1", signed, year))))


def content_start(data):
    return 2 + (data[1] & 0x7f if data[1] & 0x80 else 0)


def listed(digest):
    return der(0x30, SHA256, der(4, digest))


def catalog(signer, digests, **how):
    """A signed list of file hashes, as in the CatRoot folder."""
    members = [der(0x30, der(4, d), der(0x31, der(0x30, oid("1.3.6.1.4.1.311.2.1.4"), der(0x31, der(0x30, der(0x30, oid("1.3.6.1.4.1.311.2.1.25")), listed(d)))))) for d in digests]
    return signer.signature("1.3.6.1.4.1.311.10.1", der(0x30, der(0x30, *members)), **how)


def trusted_list(signer, thumbprints):
    """The list of other root certificates that Microsoft trusts."""
    return signer.signature("1.3.6.1.4.1.311.10.1", der(0x30, der(0x30, *[der(0x30, der(4, bytes.fromhex(x))) for x in thumbprints])))


def program(text, signer=None, hidden=b"", stamp=None, more=(), **facts):
    """Looks like a Windows program from the outside. There is no code in it, so it cannot run."""
    head = bytearray(512)
    head[:2], head[60:64], head[128:132] = b"MZ", struct.pack("<I", 128), b"PE\0\0"
    head[152:154], head[260:264] = b"\x0b\x02", struct.pack("<I", 16)
    body = text.encode() + b"".join((k + "\0\0" + v + "\0").encode("utf-16-le") for k, v in facts.items())
    data = bytes(head) + body + b"\0" * (-len(body) % 8)
    if signer:
        blob = signer.signature("1.3.6.1.4.1.311.2.1.4", der(0x30, der(0x30, oid("1.3.6.1.4.1.311.2.1.15")), listed(program_hash(data))), stamp, more)
        blob += b"\0" * (-len(blob) % 8) + hidden
        data = data[:296] + struct.pack("<II", len(data), len(blob) + 8) + data[304:] + struct.pack("<IHH", len(blob) + 8, 0x200, 2) + blob
    return data


def program_hash(data):
    """The hash that signatures use. It leaves out the checksum and the place that names the signature."""
    return hashlib.sha256(data[:216] + data[220:296] + data[304:]).digest()


def signed_script(text, signer):
    blob = signer.signature("1.3.6.1.4.1.311.2.1.4", der(0x30, der(0x30, oid("1.3.6.1.4.1.311.2.1.30")), listed(hashlib.sha256(text.encode("utf-16-le")).digest())))
    lines = base64.b64encode(blob).decode()
    return text + "\r\n# SIG # Begin signature block\r\n" + "".join("# %s\r\n" % lines[i:i + 64] for i in range(0, len(lines), 64)) + "# SIG # End signature block\r\n"


# ---------------------------------------------------------------- shortcuts, WMI and accounts
def shortcut(target="", arguments="", folders="", variables=""):
    """A .lnk file. It can name its target in three places: as a path, as a list of folders and with variables."""
    out = b""
    if folders:
        items = [b"\x1f\x50" + b"\xe0\x4f\xd0\x20\xea\x3a\x69\x10\xa2\xd8\x08\0\x2b\x30\x30\x9d", b"\x2f" + folders[:3].encode() + b"\0" * 19]
        for name in folders[3:].split("\\"):
            short = name[:8].upper().encode("ascii", "replace") + b"\0"
            long = name.encode("utf-16-le") + b"\0\0"
            block = struct.pack("<HHIIIHH", 46 + len(long) + 2, 9, 0xbeef0004, 0, 0, 0x2e, 0).ljust(36, b"\0") + struct.pack("<HII", 0, 0, 0) + long + struct.pack("<H", 14)
            items.append(b"\x32\0" + b"\0" * 10 + short + b"\0" * (len(short) % 2) + block)
        body = b"".join(struct.pack("<H", len(i) + 2) + i for i in items) + b"\0\0"
        out += struct.pack("<H", len(body)) + body
    if target:
        path = target.encode("latin-1") + b"\0"
        out += struct.pack("<7I", 28 + len(path) + 1, 28, 1, 0, 28, 0, 28 + len(path)) + path + b"\0"
    out += struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le")
    if variables:
        out += struct.pack("<II", 0x314, 0xa0000001) + variables.encode("latin-1").ljust(260, b"\0") + variables.encode("utf-16-le").ljust(520, b"\0")
    flags = 32 | 128 | (1 if folders else 0) | (2 if target else 0) | (0x200 if variables else 0)
    return struct.pack("<I16sI", 76, b"\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46", flags).ljust(76, b"\0") + out + b"\0" * 4


def wmi_store(used, removed):
    """The store of WMI and its list of blocks. Every block starts with a table of its entries. The first removed entry is left over in a
    block that is still in use, the others are in one that is not."""
    def entry(kind, texts):
        mark = hashlib.sha256(kind.upper().encode("utf-16-le")).hexdigest().upper().encode("utf-16-le")
        body = b"\0" * 30 + b"".join(b"\0" + s.encode() + b"\0" for s in [kind] + texts)
        return mark + struct.pack("<QQI", filetime(5), filetime(5), len(body) + 4) + body

    def block(entries, rest=b""):
        table, body, at = b"", b"", 16 * (len(entries) + 1)
        for i, e in enumerate(entries):
            table += struct.pack("<4I", i + 1, at + len(body), len(e), 0)
            body += e
        out = table + b"\0" * 16 + body + rest
        return [out[i:i + 8192].ljust(8192, b"\0") for i in range(0, len(out), 8192)]
    used, removed = [entry(*e) for e in used], [entry(*e) for e in removed]
    blocks = block([e for e in used if len(e) < 4000], b"".join(removed[:1]))
    for e in used:
        if len(e) >= 4000:
            blocks += block([e])
    places = list(range(len(blocks), 0, -1))   # They are in any order in the file, and the first one there is not in use.
    pages = b"".join([block(removed[1:])[0]] + blocks[::-1])
    return pages, struct.pack("<6I", 0xabcd, 7, 0, 0, len(places) + 1, len(places)) + b"".join(struct.pack("<6I", p, 0, 0, 0, 0, 0) for p in places) + struct.pack("<I", 0xdcba)


def account(rid, name, disabled=False, password=True, rights_of=None):
    """The two values that Windows keeps for each account."""
    f = bytearray(80)
    f[8:16], f[24:32] = struct.pack("<Q", filetime(1)), struct.pack("<Q", filetime(3))
    f[48:52], f[56:58] = struct.pack("<I", rights_of or rid), struct.pack("<H", 0x10 | (1 if disabled else 0) | (0 if password else 4))
    raw = name.encode("utf-16-le")
    v = bytearray(204)
    v[12:20], v[172:176] = struct.pack("<II", 0, len(raw)), struct.pack("<I", 56 if password else 24)
    return {"F": bytes(f), "V": bytes(v) + raw}


def sid(text):
    parts = [int(x) for x in text.split("-")[1:]]
    return struct.pack("<BB", parts[0], len(parts) - 2) + parts[1].to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in parts[2:])


def group(members):
    raw = b"".join(sid(m) for m in members)
    head = struct.pack("<13I", 544, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, len(raw), len(members))
    return head + raw


# ---------------------------------------------------------------- the whole disk
RUNNER = """
import importlib.util, sys
sys.dont_write_bytecode = True
script, (name, key) = sys.argv[1], sys.argv[2].split("=")
spec = importlib.util.spec_from_file_location("triage", script)
triage = sys.modules["triage"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triage)
load = triage.load_windows
def load_with_test_roots():
    module = load()
    module.MICROSOFT_KEYS[name] = int(key, 16)   # The real ones cannot sign anything for a test.
    return module
triage.load_windows = load_with_test_roots
sys.argv = [script] + sys.argv[3:]
sys.exit(triage.main())
"""
SIGNERS = {}
PROGRAMS, WEBSITES, STAMPS = "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.8"
CURRENT, NT = "Microsoft\\Windows\\CurrentVersion", "Microsoft\\Windows NT\\CurrentVersion"
PC, ANNA = "S-1-5-21-11-22-33", "S-1-5-21-11-22-33-1001"
WINDOWS_FILES = ("svchost.exe", "userinit.exe", "cmd.exe", "sethc.exe", "utilman.exe", "spoolsv.exe", "wintrust.dll", "version.dll", "kernel32.dll", "wbem/wmiutils.dll")


def signers():
    if not SIGNERS:
        root, others = Signer("Microsoft Corporation", "Test Root"), Signer("DigiCert Inc", "Test Vendor Root")
        between, lower = Signer("Microsoft Corporation", "Test PCA", root), Signer("DigiCert Inc", "Test Code Signing CA", others)
        vendor = Signer("Nice Software", "Nice Software", lower, PROGRAMS)
        SIGNERS.update(root=root, others=others, windows=Signer("Microsoft Corporation", "Microsoft Windows", between, PROGRAMS), vendor=vendor,
                       drivers=Signer("Microsoft Corporation", "Microsoft Windows Hardware Compatibility Publisher", between, PROGRAMS), own=Signer("Bad", "Bad", use=PROGRAMS),
                       fake=Signer("Microsoft Corporation", "Microsoft Windows", Signer("Microsoft Corporation", "Test PCA"), PROGRAMS),
                       false_name=Signer("Google LLC", "Google LLC", Signer("DigiCert Inc", "Test Vendor Root"), PROGRAMS), proxy=Signer("Bad", "Bad Proxy Root"),
                       website=Signer("Bad", "bad.invalid", lower, WEBSITES), borrowed=Signer("Google LLC", "Google LLC", vendor, PROGRAMS),
                       lists=Signer("Microsoft Corporation", "Microsoft Certificate List PCA", between, "1.3.6.1.4.1.311.10.3.1"),
                       expired=Signer("Gone Software", "Gone Software", lower, PROGRAMS, until=2022), clock=Signer("DigiCert Inc", "Test Time Stamps", lower, STAMPS),
                       own_clock=Signer("DigiCert Inc", "Test Time Stamps", use=STAMPS), retired=Signer("Microsoft Corporation", "Microsoft Windows", between, PROGRAMS, until=2022),
                       old=Signer("Microsoft Corporation", "Microsoft Corporation", Signer("Microsoft Corporation", "Test Old PCA", root, method=OLD_NAME), PROGRAMS),
                       unknown=Signer("Microsoft Corporation", "Microsoft Corporation", Signer("Microsoft Corporation", "Test New PCA", root, method="1.2.840.113549.1.1.10"), PROGRAMS))
    return SIGNERS


def stored(certificate, with_key=False):
    """A certificate as the registry keeps it."""
    return {"Blob": (struct.pack("<3I", 2, 1, 4) + b"key " if with_key else b"") + struct.pack("<3I", 32, 1, len(certificate)) + certificate}


def task_file(command, arguments="", enabled=True):
    return ('<?xml version="1.0" encoding="UTF-16"?>\r\n<Task version="1.2"><Settings><Enabled>%s</Enabled></Settings><Actions Context="Author"><Exec><Command>%s</Command>'
            "<Arguments>%s</Arguments></Exec></Actions></Task>" % (str(enabled).lower(), command, arguments.replace("&", "&amp;").replace("<", "&lt;"))).encode("utf-16")


def task_actions(command, arguments=""):
    def text(s):
        return struct.pack("<I", 2 * len(s)) + s.encode("utf-16-le")
    return struct.pack("<H", 3) + text("Author") + struct.pack("<H", 0x6666) + text("") + text(command) + text(arguments) + text("") + b"\0\0"


class FakeWindows(object):
    """The main drive of a Windows PC with one person on it. It is clean until a test changes something."""

    def __init__(self):
        self.top = tempfile.mkdtemp(prefix="triage-test-")
        os.chmod(self.top, 0o755)
        self.disk, self.output = os.path.join(self.top, "disk"), os.path.join(self.top, "out")
        self.signers, self.windows_files, self.logs = signers(), {}, {}
        self.system, self.software, self.sam, self.person, self.classes, self.programs = [Registry() for _ in range(6)]
        self.late = {}      # registry file -> changes that are only in its log
        self.wmi = ([("__EventFilter", ["SCM Event Log Filter", "root\\\\cimv2", "select * from MSFT_SCMEventLogEvent"])], [])
        now = "ControlSet001\\"
        self.system.put("Select", {"Current": 1}).put(now + "Control\\ComputerName\\ComputerName", {"ComputerName": "TESTPC"})
        self.system.put(now + "Control\\Windows", {"ShutdownTime": struct.pack("<Q", filetime(1))}).put(now + "Control\\SecureBoot\\State", {"UEFISecureBootEnabled": 1})
        self.system.put(now + "Control\\Session Manager", {"BootExecute": ["autocheck autochk *"]}).put(now + "Services\\Tcpip\\Parameters", {"DataBasePath": "%SystemRoot%\\System32\\drivers\\etc"})
        self.system.put(now + "Control\\Lsa", {"Authentication Packages": ["msv1_0"], "Security Packages": ['""'], "Notification Packages": ["scecli"]})
        self.system.put(now + "Services\\Spooler", {"Type": 16, "Start": 2, "ImagePath": "%SystemRoot%\\System32\\spoolsv.exe", "ObjectName": "LocalSystem"})
        self.system.put(now + "Services\\NiceUpdater", {"Type": 16, "Start": 2, "ImagePath": '"C:\\Program Files\\Nice\\nice.exe" /service'})
        self.system.put(now + "Services\\nicedrv", {"Type": 1, "Start": 3, "ImagePath": "\\SystemRoot\\System32\\drivers\\nice.sys"})
        self.system.put(now + "Services\\WinDefend", {"Type": 16, "Start": 2, "ImagePath": '"C:\\Program Files\\Nice\\nice.exe"'})
        self.system.put(now + "Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", {"{1}": "v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\\Program Files\\Nice\\nice.exe|Name=Nice|"})
        for name in ("DomainProfile", "StandardProfile", "PublicProfile"):
            self.system.put(now + "Services\\SharedAccess\\Parameters\\FirewallPolicy\\" + name, {"EnableFirewall": 1})
        self.system.put(now + "Control\\Terminal Server", {"fDenyTSConnections": 1})
        self.software.put(NT, {"ProductName": "Windows 10 Home", "CurrentBuild": "26100", "UBR": 7171, "DisplayVersion": "24H2", "InstallDate": int(NOW - 200 * 86400)})
        self.software.put(NT + "\\ProfileList\\" + ANNA, {"ProfileImagePath": "C:\\Users\\anna"}).put(NT + "\\ProfileList\\S-1-5-18", {"ProfileImagePath": "%systemroot%\\system32\\config\\systemprofile"})
        self.software.put(NT + "\\Winlogon", {"Shell": "explorer.exe", "Userinit": "C:\\Windows\\system32\\userinit.exe,", "VmApplet": "SystemPropertiesPerformance.exe /pagefile"})
        self.software.put(CURRENT + "\\Run", {"Nice": '"C:\\Program Files\\Nice\\nice.exe" -tray'})
        self.software.put(CURRENT + "\\Uninstall\\Nice", {"DisplayName": "Nice Software", "DisplayVersion": "1.0", "Publisher": "Nice Software", "InstallDate": time.strftime("%Y%m%d", time.gmtime(NOW - 9 * 86400))})
        self.software.put("Microsoft\\Windows Defender\\Features", {"TamperProtection": 5}).put("Microsoft\\Windows Defender\\Signature Updates", {"SignaturesLastUpdated": struct.pack("<Q", filetime(2))})
        self.software.put("Microsoft\\SystemCertificates\\ROOT\\Certificates\\" + self.signers["root"].thumbprint.upper(), stored(self.signers["root"].certificate))
        self.software.put("Microsoft\\SystemCertificates\\AuthRoot\\Certificates\\" + self.signers["others"].thumbprint.upper(), stored(self.signers["others"].certificate))
        self.software.put("Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate", {"EncodedCtl": trusted_list(self.signers["lists"], [self.signers["others"].thumbprint])})
        self.task("\\Nice\\Update", "C:\\Program Files\\Nice\\nice.exe", "/update")
        self.sam.put("SAM\\Domains\\Account", {"V": b"\0" * 20 + struct.pack("<3I", 11, 22, 33)})
        self.sam.put("SAM\\Domains\\Account\\Users\\000001F4", account(500, "Administrator", disabled=True)).put("SAM\\Domains\\Account\\Users\\000003E9", account(1001, "anna"))
        self.sam.put("SAM\\Domains\\Account\\Users\\000001F5", account(501, "Guest", disabled=True, password=False)).put("SAM\\Domains\\Account\\Users\\Names\\anna", {"": (1001, b"")})
        self.sam.put("SAM\\Domains\\Builtin\\Aliases\\00000220", {"C": group([PC + "-500", ANNA])})
        self.person.put("Software\\" + CURRENT + "\\Run", {}).put("Environment", {"Path": "C:\\Users\\anna\\bin"})
        self.classes.put("CLSID")
        self.programs.put("Root\\InventoryApplicationFile\\nice", {"LowerCaseLongPath": "c:\\program files\\nice\\nice.exe", "FileId": "0000" + "a" * 40})
        for name in WINDOWS_FILES:
            self.windows_files["Windows/System32/" + name] = program("made-up " + name, CompanyName="Microsoft Corporation", OriginalFilename=os.path.basename(name))
        self.windows_files["Windows/explorer.exe"] = program("made-up explorer", CompanyName="Microsoft Corporation")
        self.write("Windows/System32/WindowsPowerShell/v1.0/powershell.exe", program("made-up shell", self.signers["windows"], CompanyName="Microsoft Corporation", OriginalFilename="PowerShell.EXE.MUI"))
        self.write("Program Files/Nice/nice.exe", program("made-up nice", self.signers["vendor"], CompanyName="Nice Software"))
        self.driver = program("made-up driver", CompanyName="Nice Software")
        self.write("Windows/System32/drivers/nice.sys", self.driver)
        self.write("Windows/System32/drivers/etc/hosts", "# Copyright\r\n127.0.0.1 localhost # me\r\n")
        self.write("Users/anna/Documents/letter.txt", "hello")
        menu, person = "ProgramData/Microsoft/Windows/Start Menu/Programs/", "Users/anna/AppData/Roaming/Microsoft/"
        self.write(menu + "Nice/Nice.lnk", shortcut("C:\\Program Files\\Nice\\nice.exe", folders="C:\\Program Files\\Nice\\nice.exe"))
        self.write(menu + "Google Chrome.lnk", shortcut("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"))
        self.write(person + "Windows/Start Menu/Programs/Windows PowerShell.lnk", shortcut(variables="%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"))
        self.write(person + "Internet Explorer/Quick Launch/User Pinned/TaskBar/Google Chrome.lnk", shortcut(
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", '--profile-directory="Default"'))
        self.write("Users/anna/Desktop/Mail.lnk", shortcut("C:\\Program Files\\Google\\Chrome\\Application\\chrome_proxy.exe", "--profile-directory=Default --app-id=abcdefgh"))
        self.write("Users/anna/Desktop/letter.txt.lnk", shortcut("C:\\Users\\anna\\Documents\\letter.txt"))
        self.write("Users/anna/Desktop/News.url", "[InternetShortcut]\r\nURL=https://news.example/\r\nIconFile=https://news.example/favicon.ico\r\nIconIndex=0\r\n")
        self.write("Users/Public/Desktop/Photos.url", "[InternetShortcut]\r\nURL=file://nas/photos/\r\n")
        self.write("Users/Public/desktop.ini", "x")
        for name in ("Security", "System", "Microsoft-Windows-Windows Defender%4Operational", "Microsoft-Windows-WMI-Activity%4Operational", "Microsoft-Windows-PowerShell%4Operational"):
            self.logs[name] = EventLog().add(9999, {"Nothing": "here"})

    def path(self, name):
        return os.path.join(self.disk, name.lstrip("/"))

    def write(self, name, data, days_ago=60.0):
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        os.utime(path, (NOW - days_ago * 86400,) * 2)
        return path

    def task(self, name, command, arguments="", registry=None, hidden=False, file=True):
        """A scheduled task: its file and its two registry keys."""
        number = "{%s}" % hashlib.md5(name.encode()).hexdigest()
        cache = NT + "\\Schedule\\TaskCache\\"
        self.software.put(cache + "Tree" + name, dict({"Id": number, "Index": 3}, **({} if hidden else {"SD": b"\1" * 8})))
        self.software.put(cache + "Tasks\\" + number, {"Path": name, "Actions": task_actions(*(registry or (command, arguments)))})
        if file:
            self.write("Windows/System32/Tasks" + name.replace("\\", "/"), task_file(command, arguments))

    def build(self):
        config = "Windows/System32/config/"
        for name, registry in ((config + "SYSTEM", self.system), (config + "SOFTWARE", self.software), (config + "SAM", self.sam), ("Users/anna/NTUSER.DAT", self.person),
                               ("Users/anna/AppData/Local/Microsoft/Windows/UsrClass.dat", self.classes), ("Windows/AppCompat/Programs/Amcache.hve", self.programs)):
            change = self.late.get(registry)
            data = registry.bytes(*(12, 11) if change else (1, 1))
            if change:
                change(registry)
                self.write(name + ".LOG1", registry_log(data, registry.bytes(12, 11), 11), 1)
            self.write(name, data, 1)
        for name, data in self.windows_files.items():
            if not os.path.exists(self.path(name)):
                self.write(name, data)
        folder = "Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/"
        self.write(folder + "windows.cat", catalog(self.signers["windows"], [program_hash(d) for d in self.windows_files.values()]))
        self.write(folder + "oem1.cat", catalog(self.signers["drivers"], [program_hash(self.driver)]))
        for name, log in self.logs.items():
            self.write("Windows/System32/winevt/Logs/%s.evtx" % name, log.bytes(), 1)
        store, pages = wmi_store(*self.wmi)
        self.write("Windows/System32/wbem/Repository/OBJECTS.DATA", store)
        self.write("Windows/System32/wbem/Repository/MAPPING1.MAP", pages)

    def run(self, *options):
        self.build()
        return self.start("--disk", self.disk, "--output", self.output, "--max-vt", "0", *options)

    def start(self, *options):
        done = subprocess.run([sys.executable, "-I", "-c", RUNNER, SCRIPT, "Test Root=%x" % self.signers["root"].modulus] + list(options), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.said, self.exit_code = done.stdout.decode("utf-8", "replace"), done.returncode
        runs = sorted(glob.glob(self.output + "/run-*/report.json"), key=os.path.getmtime)
        if not runs:
            raise AssertionError("no report was written:\n" + self.said)
        self.folder = os.path.dirname(runs[-1])
        with open(runs[-1], encoding="utf-8") as f:
            self.report = json.load(f)
        with open(os.path.join(self.folder, "report.html"), encoding="utf-8") as f:
            self.page = f.read()
        return self.exit_code

    def evidence(self, name):
        with open(os.path.join(self.folder, "evidence", name + ".json"), encoding="utf-8") as f:
            return json.load(f)

    def find(self, words, target=""):
        return [f for f in self.report["findings"] if words in f["title"] + " " + f["reason"] and target in f["target"]]

    def close(self):
        shutil.rmtree(self.top)
