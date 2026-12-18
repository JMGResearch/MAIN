"""Pure-Python builders for test data.

* DER: X.509 certificates and PKCS#7 SignedData containers (fake keys and signatures: the
  analyzer reads certificates, it does not verify them).
* Android binary XML (AndroidManifest.xml), resources.arsc (plain, sparse, 16-bit-offset and
  compact entries), DEX string tables, and APKs with v1 / v2 / v3 signature data.
* Zip tricks that malware uses against analysis tools (encrypted flag, unknown method, fake
  end-of-central-directory record, duplicate names, local header mismatches).
* Synthetic case folders shaped like android_forensic.sh and ios_forensic.sh output.

Nothing here is malware: 'suspicious' fixtures only contain the manifest entries and strings the
heuristics look for, never working code.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import plistlib
import sqlite3
import struct
import sys
import tarfile
import zipfile
import zlib
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

# MD5/SHA-1 here only build file formats and identifiers; the flag lets FIPS-mode Python 3.9+ compute
# them. Kept apart from mfa.util so the expected values do not come from the code under test.
_NOT_SECURITY = {"usedforsecurity": False} if sys.version_info >= (3, 9) else {}


def sha1_ident(data: bytes = b""):
    return hashlib.sha1(data, **_NOT_SECURITY)


def md5_ident(data: bytes = b""):
    return hashlib.md5(data, **_NOT_SECURITY)

# ============================================================================ DER
OIDS = {"CN": "2.5.4.3", "C": "2.5.4.6", "L": "2.5.4.7", "ST": "2.5.4.8", "O": "2.5.4.10", "OU": "2.5.4.11",
        "emailAddress": "1.2.840.113549.1.9.1"}


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(enc))
    return tlv(0x06, bytes(body))


def integer(n: int) -> bytes:
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(0x02, b)


def _pseudo(seed: str, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(("%s/%d" % (seed, i)).encode()).digest()
        i += 1
    return out[:n]


def x509_name(attrs: Sequence[Tuple[str, str]]) -> bytes:
    """attrs in DER order (most significant first, e.g. C, O, CN)."""
    rdns = []
    for k, v in attrs:
        tag = 0x13 if k == "C" else (0x16 if k == "emailAddress" else 0x0C)
        rdns.append(der_set(seq(oid(OIDS[k]), tlv(tag, v.encode("utf-8")))))
    return seq(*rdns)


def x509_certificate(subject: Sequence[Tuple[str, str]], issuer: Optional[Sequence[Tuple[str, str]]] = None,
                     serial: int = 0x1234567890ABCDEF, not_before: str = "250101000000Z",
                     not_after: str = "550101000000Z", seed: str = "key") -> bytes:
    """A syntactically valid X.509 v3 certificate with a fake RSA key and signature."""
    alg = seq(oid("1.2.840.113549.1.1.11"), b"\x05\x00")
    modulus = int.from_bytes(b"\xc0" + _pseudo(seed, 255), "big")
    spki = seq(seq(oid("1.2.840.113549.1.1.1"), b"\x05\x00"),
               tlv(0x03, b"\x00" + seq(integer(modulus), integer(65537))))
    tbs = seq(tlv(0xA0, integer(2)), integer(serial), alg, x509_name(issuer or subject),
              seq(tlv(0x17, not_before.encode()), tlv(0x17, not_after.encode())), x509_name(subject), spki)
    return seq(tbs, alg, tlv(0x03, b"\x00" + _pseudo(seed + "/sig", 256)))


def pkcs7_signed_data(certs: Sequence[bytes]) -> bytes:
    """A PKCS#7 SignedData ContentInfo carrying certs (signer info is a stub)."""
    sha256 = seq(oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00")
    signed = seq(integer(1), der_set(sha256), seq(oid("1.2.840.113549.1.7.1")),
                 tlv(0xA0, b"".join(certs)), der_set())
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed))


DEBUG_SUBJECT = [("C", "US"), ("O", "Android"), ("CN", "Android Debug")]
RELEASE_SUBJECT = [("C", "US"), ("ST", "California"), ("L", "Menlo Park"), ("O", "Example Messaging Inc."),
                   ("CN", "Example Release")]
AOSP_TEST_SUBJECT = [("C", "US"), ("ST", "California"), ("L", "Mountain View"), ("O", "Android"), ("OU", "Android"),
                     ("CN", "Android"), ("emailAddress", "android@android.com")]

# ============================================================================ Android binary XML
ANDROID_NS = "http://schemas.android.com/apk/res/android"
ATTR_IDS = {
    "label": 0x01010001, "icon": 0x01010002, "name": 0x01010003, "permission": 0x01010006,
    "protectionLevel": 0x01010009, "sharedUserId": 0x0101000B, "enabled": 0x0101000E, "debuggable": 0x0101000F,
    "exported": 0x01010010, "priority": 0x0101001C, "resource": 0x01010025, "scheme": 0x01010027,
    "host": 0x01010028, "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B, "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270, "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC,
}

Value = Union[str, bool, int, Tuple[str, int]]


class E:
    """Manifest element: E('activity', {'android:name': '.Main'}, [children])."""

    def __init__(self, tag: str, attrs: Optional[Dict[str, Value]] = None, children: Optional[List["E"]] = None):
        self.tag, self.attrs, self.children = tag, dict(attrs or {}), list(children or [])


def _pool(strings: List[str], utf8: bool = False) -> bytes:
    offsets, data = [], bytearray()
    for s in strings:
        offsets.append(len(data))
        if utf8:
            b = s.encode("utf-8")
            for n in (len(s), len(b)):
                data += bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])
            data += b + b"\x00"
        else:
            u = s.encode("utf-16-le")
            n = len(u) // 2
            data += struct.pack("<H", n) if n < 0x8000 else struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF)
            data += u + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    hsize = 28
    start = hsize + 4 * len(strings)
    body = struct.pack("<%dI" % len(offsets), *offsets) + bytes(data)
    return struct.pack("<HHIIIIII", 0x0001, hsize, hsize + len(body), len(strings), 0, 0x100 if utf8 else 0, start, 0) + body


def axml(root: E, utf8: bool = False, obfuscate_names: bool = False, attr_size: int = 20) -> bytes:
    """Encode an element tree as Android binary XML, like aapt2 does: android attribute names come
    first in the string pool with their resource IDs in the resource map. obfuscate_names blanks
    those names (Android goes by the IDs), a trick used against analysis tools."""
    android_attrs: List[str] = []
    others: List[str] = []

    def collect(e: E) -> None:
        for k, v in e.attrs.items():
            if k.startswith("android:"):
                n = k[8:]
                if n not in android_attrs:
                    android_attrs.append(n)
            elif k not in others:
                others.append(k)
            if isinstance(v, str) and v not in others:
                others.append(v)
        if e.tag not in others:
            others.append(e.tag)
        for c in e.children:
            collect(c)

    collect(root)
    android_attrs.sort(key=lambda n: ATTR_IDS.get(n, 0x0101FFFF))
    names = ["x%d" % i if obfuscate_names else n for i, n in enumerate(android_attrs)]
    strings = names + [s for s in ["android", ANDROID_NS] + others if s not in names]
    idx = {s: i for i, s in enumerate(strings)}
    aidx = {n: i for i, n in enumerate(android_attrs)}
    resmap = [ATTR_IDS.get(n, 0) for n in android_attrs]
    chunks = [_pool(strings, utf8)]
    chunks.append(struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(resmap)) + struct.pack("<%dI" % len(resmap), *resmap))
    ns = struct.pack("<IIII", 1, 0xFFFFFFFF, idx["android"], idx[ANDROID_NS])
    chunks.append(struct.pack("<HHI", 0x0100, 16, 24) + ns)

    def enc(e: E, line: int) -> None:
        attrs = []
        for k, v in e.attrs.items():
            if k.startswith("android:"):
                ans, aname = idx[ANDROID_NS], aidx[k[8:]]
            else:
                ans, aname = 0xFFFFFFFF, idx[k]
            raw = 0xFFFFFFFF
            if isinstance(v, bool):
                dtype, data = 0x12, 0xFFFFFFFF if v else 0
            elif isinstance(v, int):
                dtype, data = 0x10, v & 0xFFFFFFFF
            elif isinstance(v, tuple):
                dtype, data = 0x01, v[1]
            else:
                dtype, data = 0x03, idx[v]
                raw = idx[v]
            attrs.append((ATTR_IDS.get(k[8:], 0x0101FFFF) if k.startswith("android:") else 0x7FFFFFFF, ans, aname, raw, dtype, data))
        attrs.sort(key=lambda a: a[0])
        pad = b"\x00" * (attr_size - 20)
        body = b"".join(struct.pack("<IIIHBBI", a[1], a[2], a[3], 8, 0, a[4], a[5]) + pad for a in attrs)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx[e.tag], 20, attr_size, len(attrs), 0, 0, 0)
        chunks.append(struct.pack("<HHIII", 0x0102, 16, 16 + len(ext) + len(body), line, 0xFFFFFFFF) + ext + body)
        for i, c in enumerate(e.children):
            enc(c, line + i + 1)
        chunks.append(struct.pack("<HHIIIII", 0x0103, 16, 24, line, 0xFFFFFFFF, 0xFFFFFFFF, idx[e.tag]))

    enc(root, 2)
    chunks.append(struct.pack("<HHI", 0x0101, 16, 24) + ns)
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def manifest(package: str, version_code: int = 1, version_name: str = "1.0", min_sdk: int = 24, target_sdk: int = 34,
             permissions: Iterable[str] = (), label: Value = "App", components: Iterable[E] = (),
             debuggable: Optional[bool] = None, shared_user_id: str = "", split: str = "") -> E:
    attrs: Dict[str, Value] = {"android:versionCode": version_code, "android:versionName": version_name,
                               "package": package}
    if shared_user_id:
        attrs["android:sharedUserId"] = shared_user_id
    if split:
        attrs["split"] = split
    kids: List[E] = [E("uses-sdk", {"android:minSdkVersion": min_sdk, "android:targetSdkVersion": target_sdk})]
    for p in permissions:
        kids.append(E("uses-permission", {"android:name": p if "." in p else "android.permission." + p}))
    app_attrs: Dict[str, Value] = {"android:label": label}
    if debuggable is not None:
        app_attrs["android:debuggable"] = debuggable
    kids.append(E("application", app_attrs, list(components)))
    return E("manifest", attrs, kids)


def component(kind: str, name: str, actions: Iterable[str] = (), categories: Iterable[str] = (),
              permission: str = "", exported: Optional[bool] = None, priority: Optional[int] = None,
              enabled: Optional[bool] = None) -> E:
    attrs: Dict[str, Value] = {"android:name": name}
    if permission:
        attrs["android:permission"] = permission
    if exported is not None:
        attrs["android:exported"] = exported
    if enabled is not None:
        attrs["android:enabled"] = enabled
    kids = []
    if actions or categories:
        fa: Dict[str, Value] = {}
        if priority is not None:
            fa["android:priority"] = priority
        kids.append(E("intent-filter", fa, [E("action", {"android:name": a}) for a in actions] +
                      [E("category", {"android:name": c}) for c in categories]))
    return E(kind, attrs, kids)


def launcher_activity(name: str = ".MainActivity") -> E:
    return component("activity", name, ["android.intent.action.MAIN"], ["android.intent.category.LAUNCHER"], exported=True)


# ============================================================================ resources.arsc
def arsc(labels: Dict[str, str], mode: str = "plain", via_ref: bool = False, package_id: int = 0x7F) -> Tuple[bytes, int]:
    """resources.arsc with string resource 0x7f010000 (the label) in one config per locale ('' =
    default). mode: plain | sparse | offset16 | compact. via_ref makes entry 0 a reference to entry 1
    which holds the string. Returns (bytes, resource id of the label)."""
    locales = sorted(labels, key=lambda x: (x != "", x))
    values = [labels[k] for k in locales]
    gpool = _pool(values)
    tpool = _pool(["string"])
    kpool = _pool(["app_name", "app_name_real"])
    n_entries = 2 if via_ref else 1

    def entry(key: int, dtype: int, data: int) -> bytes:
        if mode == "compact":
            return struct.pack("<HHI", key, 0x0008 | (dtype << 8), data)
        return struct.pack("<HHI", 8, 0, key) + struct.pack("<HBBI", 8, 0, dtype, data)

    types = b""
    for li, loc in enumerate(locales):
        entries = []
        if via_ref:
            entries.append(entry(0, 0x01, (package_id << 24) | 0x010001))
            entries.append(entry(1, 0x03, li))
        else:
            entries.append(entry(0, 0x03, li))
        offs, blob = [], b""
        for e in entries:
            offs.append(len(blob))
            blob += e
        if mode == "sparse":
            index = b"".join(struct.pack("<HH", i, o // 4) for i, o in enumerate(offs))
            count, flags = len(offs), 0x01
        elif mode == "offset16":
            index = b"".join(struct.pack("<H", o // 4) for o in offs)
            count, flags = n_entries, 0x02
        else:
            index = b"".join(struct.pack("<I", o) for o in offs)
            count, flags = n_entries, 0
        while len(index) % 4:
            index += b"\xff"
        cfg = bytearray(64)
        struct.pack_into("<I", cfg, 0, 64)
        if loc:
            cfg[8:10] = loc.encode("ascii")[:2]
        hsize = 20 + 64
        start = hsize + len(index)
        types += struct.pack("<HHIBBHII", 0x0201, hsize, start + len(blob), 1, flags, 0, count, start) + bytes(cfg) + index + blob
    spec = struct.pack("<HHIBBHI", 0x0202, 16, 16 + 4 * n_entries, 1, 0, 0, n_entries) + b"\x00" * (4 * n_entries)
    name = "com.example".encode("utf-16-le").ljust(256, b"\x00")
    phsize = 288
    type_off = phsize
    key_off = type_off + len(tpool)
    body = tpool + kpool + spec + types
    pkg = struct.pack("<HHII", 0x0200, phsize, phsize + len(body), package_id) + name + \
        struct.pack("<IIIII", type_off, 1, key_off, 2, 0) + body
    table = struct.pack("<HHII", 0x0002, 12, 12 + len(gpool) + len(pkg), 1) + gpool + pkg
    return table, (package_id << 24) | 0x010000


# ============================================================================ DEX
def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def dex(strings: Iterable[str]) -> bytes:
    """A DEX file holding only a string table (header fields, checksum and signature are valid)."""
    ss = sorted(set(strings))
    ids_off = 0x70
    data_off = ids_off + 4 * len(ss)
    data = bytearray()
    ids = []
    for s in ss:
        ids.append(data_off + len(data))
        data += _uleb(len(s.encode("utf-16-le")) // 2) + s.encode("utf-8") + b"\x00"
    while len(data) % 4:
        data += b"\x00"
    b = bytearray(0x70) + struct.pack("<%dI" % len(ids), *ids) + data
    b[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", b, 0x20, len(b), 0x70, 0x12345678)
    struct.pack_into("<II", b, 0x38, len(ss), ids_off if ss else 0)
    struct.pack_into("<II", b, 0x68, len(data), data_off)
    b[12:32] = sha1_ident(bytes(b[32:])).digest()
    struct.pack_into("<I", b, 8, zlib.adler32(bytes(b[12:])) & 0xFFFFFFFF)
    return bytes(b)


# ============================================================================ APK
def _lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def v2_signer_value(certs: Sequence[bytes], v3: bool = False) -> bytes:
    digests = _lp(_lp(struct.pack("<I", 0x0103) + _lp(b"\x00" * 32)))
    certificates = _lp(b"".join(_lp(c) for c in certs))
    sdk = struct.pack("<II", 24, 0x7FFFFFFF)
    signed = digests + certificates + (sdk if v3 else b"") + _lp(b"")
    signer = _lp(signed) + (sdk if v3 else b"") + _lp(_lp(struct.pack("<I", 0x0103) + _lp(b"\x01" * 256))) + _lp(b"PUBKEY")
    return _lp(_lp(signer))


def insert_signing_block(zbytes: bytes, pairs: Sequence[Tuple[int, bytes]]) -> bytes:
    e = zbytes.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", zbytes, e + 16)[0]
    body = b"".join(struct.pack("<QI", 4 + len(v), pid) + v for pid, v in pairs)
    size = len(body) + 8 + 16
    block = struct.pack("<Q", size) + body + struct.pack("<Q", size) + b"APK Sig Block 42"
    eocd = bytearray(zbytes[e:])
    struct.pack_into("<I", eocd, 16, cd_off + len(block))
    return zbytes[:cd_off] + block + zbytes[cd_off:e] + bytes(eocd)


def build_apk(path: str, man: E, dex_strings: Iterable[str] = (), files: Optional[Dict[str, bytes]] = None,
              arsc_bytes: Optional[bytes] = None, v1: Sequence[bytes] = (), v2: Sequence[bytes] = (),
              v3: Sequence[bytes] = (), extra_dex: Sequence[Iterable[str]] = (), obfuscate: bool = False) -> bytes:
    """Write an APK to path and return its bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zipfile.ZipInfo("AndroidManifest.xml", (2026, 1, 1, 0, 0, 0)), axml(man, obfuscate_names=obfuscate),
                   compress_type=zipfile.ZIP_DEFLATED)
        z.writestr(zipfile.ZipInfo("classes.dex", (2026, 1, 1, 0, 0, 0)), dex(dex_strings), compress_type=zipfile.ZIP_DEFLATED)
        for i, ds in enumerate(extra_dex, 2):
            z.writestr(zipfile.ZipInfo("classes%d.dex" % i, (2026, 1, 1, 0, 0, 0)), dex(ds), compress_type=zipfile.ZIP_DEFLATED)
        if arsc_bytes is not None:
            z.writestr(zipfile.ZipInfo("resources.arsc", (2026, 1, 1, 0, 0, 0)), arsc_bytes, compress_type=zipfile.ZIP_STORED)
        for name, data in sorted((files or {}).items()):
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), data,
                       compress_type=zipfile.ZIP_STORED if name.endswith((".so", ".png", ".arsc")) else zipfile.ZIP_DEFLATED)
        if v1:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nCreated-By: fixtures\r\n\r\n")
            z.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\r\nCreated-By: fixtures\r\n\r\n")
            z.writestr("META-INF/CERT.RSA", pkcs7_signed_data(list(v1)))
    data = buf.getvalue()
    pairs = []
    if v2:
        pairs.append((0x7109871A, v2_signer_value(v2)))
    if v3:
        pairs.append((0xF05368C0, v2_signer_value(v3, v3=True)))
    if pairs:
        data = insert_signing_block(data, pairs)
    if path:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    return data


# ---------------------------------------------------------------------------- zip tricks
def _entries(z: bytes):
    """[(cd_offset, name, lfh_offset)] from the central directory."""
    e = z.rfind(b"PK\x05\x06")
    n = struct.unpack_from("<H", z, e + 10)[0]
    off = struct.unpack_from("<I", z, e + 16)[0]
    out = []
    for _ in range(n):
        nlen, xlen, clen = struct.unpack_from("<HHH", z, off + 28)
        name = z[off + 46:off + 46 + nlen].decode("utf-8")
        lho = struct.unpack_from("<I", z, off + 42)[0]
        out.append((off, name, lho))
        off += 46 + nlen + xlen + clen
    return out


def trick_encrypted_flag(z: bytes, name: str) -> bytes:
    b = bytearray(z)
    for cdo, n, lho in _entries(z):
        if n == name:
            struct.pack_into("<H", b, cdo + 8, struct.unpack_from("<H", b, cdo + 8)[0] | 1)
            struct.pack_into("<H", b, lho + 6, struct.unpack_from("<H", b, lho + 6)[0] | 1)
    return bytes(b)


def trick_method(z: bytes, name: str, method: int = 0x1234) -> bytes:
    """Give a STORED entry an unknown compression method (Android reads it as stored)."""
    b = bytearray(z)
    for cdo, n, lho in _entries(z):
        if n == name:
            struct.pack_into("<H", b, cdo + 10, method)
            struct.pack_into("<H", b, lho + 8, method)
    return bytes(b)


def trick_fake_eocd_comment(z: bytes) -> bytes:
    """Append a zip comment that contains a second, bogus end-of-central-directory record."""
    e = z.rfind(b"PK\x05\x06")
    fake = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 46, 0, 0)
    comment = b"xx" + fake + b"yy"
    eocd = bytearray(z[e:e + 22])
    struct.pack_into("<H", eocd, 20, len(comment))
    return z[:e] + bytes(eocd) + comment


def trick_lfh_name(z: bytes, name: str, new_name: str) -> bytes:
    assert len(new_name) == len(name)
    b = bytearray(z)
    for _cdo, n, lho in _entries(z):
        if n == name:
            nlen = struct.unpack_from("<H", b, lho + 26)[0]
            b[lho + 30:lho + 30 + nlen] = new_name.encode()
    return bytes(b)


def trick_duplicate(z: bytes, name: str, data: bytes) -> bytes:
    import warnings
    buf = io.BytesIO(z)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buf, "a") as zz:
            zz.writestr(name, data)
    return buf.getvalue()


# ============================================================================ STIX2
def stix2_bundle(name: str, indicators: Sequence[Tuple[str, str]]) -> Dict[str, object]:
    """indicators: [(pattern key, value)] e.g. ('domain-name:value', 'c2.example.top')."""
    mal = "malware--00000000-0000-4000-8000-%012d" % 1
    objs: List[Dict[str, object]] = [{"type": "malware", "spec_version": "2.1", "id": mal, "name": name, "is_family": True,
                                      "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z"}]
    for i, (key, val) in enumerate(indicators, 1):
        iid = "indicator--00000000-0000-4000-8000-%012d" % i
        objs.append({"type": "indicator", "spec_version": "2.1", "id": iid, "pattern_type": "stix",
                     "pattern": "[%s='%s']" % (key, val.replace("'", "\\'")), "valid_from": "2026-01-01T00:00:00Z",
                     "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z"})
        objs.append({"type": "relationship", "spec_version": "2.1", "id": "relationship--00000000-0000-4000-8000-%012d" % i,
                     "relationship_type": "indicates", "source_ref": iid, "target_ref": mal,
                     "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z"})
    return {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000001", "objects": objs}


# ============================================================================ synthetic cases
ACQ = "2026-12-10T12:00:00Z"
C2_DOMAIN = "mfa-test-c2.top"
C2_IP = "198.51.100.23"
C2_URL_IP = "http://93.184.216.34:8080/gate.php"
DDNS = "mfa-test-panel.duckdns.org"
P = "android.permission."


def _w(root: str, rel: str, data: Union[str, bytes]) -> str:
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data.encode("utf-8") if isinstance(data, str) else data)
    return p


def _hex_ip(ip: str) -> str:
    return "".join("%02X" % int(x) for x in reversed(ip.split(".")))


def _tcp_line(i: int, lip: str, lport: int, rip: str, rport: int, st: str, uid: int, inode: int) -> str:
    return "%4d: %s:%04X %s:%04X %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0" % (
        i, _hex_ip(lip), lport, _hex_ip(rip), rport, st, uid, inode)


def android_backup_ab(sms: Sequence[Dict[str, str]]) -> bytes:
    """An unencrypted adb backup as 'adb backup -nocompress' writes it, holding the telephony provider's
    SMS backup (zlib-compressed JSON), which MVT's check-backup reads."""
    payload = zlib.compress(json.dumps(list(sms)).encode("utf-8"))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in (("apps/com.android.providers.telephony/_manifest", b"1\ncom.android.providers.telephony\n"),
                           ("apps/com.android.providers.telephony/d_f/000000_sms_backup", payload)):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), 1765368000, 0o600
            tar.addfile(info, io.BytesIO(data))
    return b"ANDROID BACKUP\n5\n0\nnone\n" + buf.getvalue()


def write_androidqf(case: str, apps: Sequence[Tuple[str, str, str, int, bool]], built: Dict[str, Dict[str, object]],
                    backup_ab: bytes) -> None:
    """androidqf/ as androidqf leaves it after an acquisition (the files MVT's check-androidqf reads),
    made from the case's own device data."""
    w = lambda rel, data: _w(case, rel, data)  # noqa: E731

    def rd(rel: str) -> str:
        with open(os.path.join(case, rel), encoding="utf-8") as fh:
            return fh.read()
    w("androidqf/acquisition.json", json.dumps({"uuid": "1b4e28ba-2fa1-41d2-883f-0016d3cca427", "androidqf_version": "fixture",
                                                "storage_path": "androidqf", "started": "2026-12-10T12:05:00Z",
                                                "completed": "2026-12-10T12:09:00Z", "collector": None}, indent=1))
    w("androidqf/getprop.txt", rd("device/getprop.txt"))
    for ns in ("global", "secure", "system"):
        w("androidqf/settings_%s.txt" % ns, rd("device/settings_%s.txt" % ns))
    ps = ["USER            PID   PPID     VSZ    RSS WCHAN            ADDR S NAME"]
    for line in rd("device/processes.txt").splitlines()[1:]:
        cols = line.split(None, 7)
        if len(cols) == 8:
            ps.append("%-12s %6s %6s %7d %6d %-16s %4s S %s" % (cols[0], cols[1], cols[2], 0, 0, "0", "0", cols[7].split()[0]))
    w("androidqf/processes.txt", "\n".join(ps) + "\n")
    pkgs = []
    for name, path, installer, uid, system in apps:
        b = built.get(name, {})
        pkgs.append({"name": name, "files": [{"path": path, "local_name": "", "md5": b.get("md5", ""), "sha1": b.get("sha1", ""),
                                              "sha256": b.get("sha256", ""), "sha512": ""}],
                     "installer": installer or "null", "uid": uid, "disabled": False, "system": system, "third_party": not system})
    w("androidqf/packages.json", json.dumps(pkgs, indent=1))
    w("androidqf/backup.ab", backup_ab)


SPY_PKG = "com.android.sysupdate"
RAT_PKG = "com.example.remotetool"
GOOD_PKG = "com.example.messenger"
DROP_PKG = "com.example.flashlight"


def spy_apk_manifest() -> E:
    pkg = SPY_PKG
    comps = [
        component("activity", ".SetupActivity", exported=False),  # no launcher category: no icon
        component("service", ".SyncService", ["android.accessibilityservice.AccessibilityService"],
                  permission=P + "BIND_ACCESSIBILITY_SERVICE", exported=True),
        component("service", ".NotifService", ["android.service.notification.NotificationListenerService"],
                  permission=P + "BIND_NOTIFICATION_LISTENER_SERVICE", exported=True),
        component("receiver", ".AdminReceiver", ["android.app.action.DEVICE_ADMIN_ENABLED"],
                  permission=P + "BIND_DEVICE_ADMIN", exported=True),
        component("receiver", ".BootReceiver", ["android.intent.action.BOOT_COMPLETED"], exported=True),
        component("receiver", ".SmsReceiver", ["android.provider.Telephony.SMS_RECEIVED"], exported=True, priority=2147483647),
    ]
    perms = ["READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA",
             "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_EXTERNAL_STORAGE", "GET_ACCOUNTS",
             "READ_PHONE_STATE", "SYSTEM_ALERT_WINDOW", "WRITE_SECURE_SETTINGS", "INTERNET", "RECEIVE_BOOT_COMPLETED"]
    return manifest(pkg, 7, "1.2.3", 21, 22, perms, ("@ref", 0x7F010000), comps)


SPY_STRINGS = [
    "Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture", "performGlobalAction",
    "Ljava/lang/Runtime;", "/system/bin/sh", "su", "settings put secure enabled_accessibility_services %s/.SyncService",
    "setComponentEnabledSetting", "Landroid/media/projection/MediaProjectionManager;", "https://api.telegram.org/bot%s/sendDocument",
    C2_URL_IP, "wss://" + DDNS + "/ws", "Landroid/content/ClipboardManager;", "getPrimaryClip", "ro.kernel.qemu",
    "Ldalvik/system/DexClassLoader;", "Ljava/net/ServerSocket;", "https://" + C2_DOMAIN + "/api/upload",
]

RAT_STRINGS = [
    "Lcom/metasploit/stage/Payload;", "Lcom/metasploit/stage/MainActivity;", "Ljava/lang/Runtime;", "/system/bin/sh",
    "tcp://" + C2_IP + ":4444",
]


def make_apks(apk_root: str) -> Dict[str, Dict[str, str]]:
    """Build the APKs of the 'infected' Android case. Returns {package: {path, sha256, sha1, md5}}."""
    out = {}
    debug = x509_certificate(DEBUG_SUBJECT, seed="debug")
    release = x509_certificate(RELEASE_SUBJECT, seed="release")
    aosp = x509_certificate(AOSP_TEST_SUBJECT, seed="aosp")
    label_arsc, _ = arsc({"": "System Update", "fr": "Mise a jour"}, mode="sparse")
    builds = {
        SPY_PKG: dict(man=spy_apk_manifest(), dex_strings=SPY_STRINGS, arsc_bytes=label_arsc, v1=[debug], v2=[debug]),
        RAT_PKG: dict(man=manifest(RAT_PKG, 1, "1.0", 16, 19, ["INTERNET", "READ_SMS", "CAMERA", "RECORD_AUDIO"], "MainActivity",
                                   [launcher_activity(".MainActivity")]),
                      dex_strings=RAT_STRINGS, v2=[aosp]),
        GOOD_PKG: dict(man=manifest(GOOD_PKG, 412, "4.12", 26, 34, ["INTERNET", "CAMERA", "RECORD_AUDIO", "READ_CONTACTS",
                                                                     "POST_NOTIFICATIONS"], "Messenger",
                                    [launcher_activity(".Main"), component("service", ".PushService", exported=False)]),
                       dex_strings=["Lcom/example/messenger/Main;", "https://api.example-messenger.com/v1/"], v2=[release], v3=[release]),
    }
    for pkg, kw in builds.items():
        path = os.path.join(apk_root, pkg, "base.apk")
        data = build_apk(path, **kw)
        out[pkg] = {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "sha1": sha1_ident(data).hexdigest(),
                    "md5": md5_ident(data).hexdigest(), "size": str(len(data))}
    return out


def dropper_apk(path: str) -> bytes:
    inner = build_apk("", manifest("com.example.payload", 1, "1.0", 21, 30, ["INTERNET"], "Payload", [launcher_activity()]),
                      ["Lcom/example/payload/Main;"])
    return build_apk(path, manifest(DROP_PKG, 3, "1.3", 21, 30, ["REQUEST_INSTALL_PACKAGES", "INTERNET", "SYSTEM_ALERT_WINDOW"],
                                    "Flashlight", [launcher_activity()]),
                     ["Ldalvik/system/DexClassLoader;", "https://" + DDNS + "/next.apk"],
                     files={"assets/update.bin": inner, "assets/core.dat": dex(["Lcom/example/stage2/Loader;"])},
                     v2=[x509_certificate(DEBUG_SUBJECT, seed="debug2")])


def make_android_case(root: str, infected: bool = True, name: str = "") -> str:
    """Write a synthetic android_forensic.sh case folder; returns its path."""
    case = os.path.join(root, name or ("android_infected" if infected else "android_clean"))
    os.makedirs(case, exist_ok=True)
    w = lambda rel, data: _w(case, rel, data)  # noqa: E731
    w("case_info.txt", "script_version: 2.0.0\nhost_utc:       %s\nhost_tz:        UTC (+0000)\nexaminer:       test\n"
                       "case:           %s\noptions:        apks=3p sdcard=none vt=0 offline=1 qf_fast=0\n"
                       "device_serial:  TEST0001\n" % (ACQ, os.path.basename(case)))
    props = {
        "ro.product.manufacturer": "Google", "ro.product.model": "Pixel 7", "ro.build.version.release": "14",
        "ro.build.version.sdk": "34", "ro.build.type": "user", "ro.build.tags": "release-keys",
        "ro.build.fingerprint": "google/panther/panther:14/AP2A.240805.005/12025142:user/release-keys",
        "ro.serialno": "TEST0001", "persist.sys.timezone": "Europe/Berlin", "ro.secure": "1", "ro.adb.secure": "1",
        "ro.debuggable": "0", "ro.boot.verifiedbootstate": "green", "ro.boot.flash.locked": "1",
        "ro.build.version.security_patch": "2026-11-05",
    }
    if infected:
        props.update({"ro.boot.verifiedbootstate": "orange", "ro.boot.flash.locked": "0", "service.adb.tcp.port": "5555",
                      "ro.build.version.security_patch": "2025-06-05", "init.svc.magisk_daemon": "running",
                      "wrap.com.example.banking": "LD_PRELOAD=/data/local/tmp/libhook.so"})
    w("device/getprop.txt", "".join("[%s]: [%s]\n" % kv for kv in sorted(props.items())))
    w("device/device_date_tz.txt", "Thu Dec 10 13:00:04 CET 2026\nEurope/Berlin\n2026-12-10T13:00:04+0100\n")
    w("device/uname_proc_version.txt", "Linux localhost 5.10.198-android13-4 #1 SMP PREEMPT aarch64 Toybox\n\n"
                                       "Linux version 5.10.198-android13-4\n\nandroidboot.verifiedbootstate=green\n\n86400.50 300000.10\n")
    w("device/selinux.txt", "Enforcing\n1\n")
    w("device/environment.txt", "PATH=/product/bin:/apex/com.android.runtime/bin:/system/bin\nHOME=/\n")
    w("device/kernel_modules.txt", "wlan 1 0 - Live 0x0\n")
    w("device/users.txt", "Users:\n\tUserInfo{0:Owner:c13} running\n" + ("\tUserInfo{10:Work:1030} running\n" if infected else ""))
    g = {"adb_enabled": "1", "development_settings_enabled": "1", "package_verifier_enable": "1",
         "verifier_verify_adb_installs": "1", "private_dns_mode": "opportunistic"}
    s = {"accessibility_enabled": "0", "enabled_accessibility_services": "", "enabled_notification_listeners":
         "%s/%s.PushService" % (GOOD_PKG, GOOD_PKG), "default_input_method": "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
         "enabled_input_methods": "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"}
    if infected:
        g.update({"package_verifier_enable": "0", "verifier_verify_adb_installs": "0", "http_proxy": C2_DOMAIN + ":8080",
                  "private_dns_mode": "hostname", "private_dns_specifier": "dns.mfa-test-resolver.top", "adb_wifi_enabled": "1"})
        s.update({"accessibility_enabled": "1", "enabled_accessibility_services": "%s/.SyncService" % SPY_PKG,
                  "enabled_notification_listeners": "%s/%s.NotifService:%s/%s.PushService" % (SPY_PKG, SPY_PKG, GOOD_PKG, GOOD_PKG),
                  "sms_default_application": SPY_PKG, "always_on_vpn_app": SPY_PKG, "always_on_vpn_lockdown": "1"})
    w("device/settings_global.txt", "".join("%s=%s\n" % kv for kv in sorted(g.items())))
    w("device/settings_secure.txt", "".join("%s=%s\n" % kv for kv in sorted(s.items())))
    w("device/settings_system.txt", "screen_brightness=102\nfont_scale=1.0\n")
    w("device/security_relevant_settings.txt", "global adb_enabled = 1\nsecure location_mode = 3\n")
    if infected:
        w("device/user_ca_certs.txt", "/data/misc/user/0/cacerts-added:\ntotal 8\n"
                                      "-rw-r--r-- 1 system system 1342 2026-11-30 10:00 9a5ba575.0\n")
        w("device/root_artifacts.txt", "/system/bin/su\n-rwsr-x--- 1 root shell 75364 2026-11-01 10:00 /system/bin/su\n"
                                       "/data/adb/modules:\ntotal 12\ndrwxr-xr-x 4 root root 3452 2026-11-01 10:00 .\n"
                                       "drwxr-xr-x 4 root root 3452 2026-11-01 10:00 ..\n"
                                       "drwxr-xr-x 4 root root 3452 2026-11-01 10:00 zygisk_lsposed\n\n")
        w("device/mounts.txt", "/dev/block/dm-0 / ext4 ro 0 0\nmagisk /system/bin tmpfs rw,relatime 0 0\n")
    else:
        w("device/user_ca_certs.txt", "ls: /data/misc/user/0/cacerts-added: No such file or directory\n")
        w("device/root_artifacts.txt", "ls: /system/bin/su: No such file or directory\nls: /data/adb: Permission denied\n")
        w("device/mounts.txt", "/dev/block/dm-0 / ext4 ro 0 0\n")
    # ------------------------------------------------------------- packages
    apps = [("com.google.android.gms", "/product/priv-app/GmsCore/GmsCore.apk", "", 10100, True),
            ("com.android.vending", "/product/priv-app/Phonesky/Phonesky.apk", "", 10101, True),
            ("com.google.android.inputmethod.latin", "/product/app/LatinIME/LatinIME.apk", "", 10102, True),
            (GOOD_PKG, "/data/app/~~a1==/%s-b1==/base.apk" % GOOD_PKG, "com.android.vending", 10180, False)]
    if infected:
        apps += [(SPY_PKG, "/data/app/~~c2==/%s-d2==/base.apk" % SPY_PKG, "com.android.shell", 10234, False),
                 (RAT_PKG, "/data/app/~~e3==/%s-f3==/base.apk" % RAT_PKG, "com.google.android.packageinstaller", 10235, False),
                 ("com.topjohnwu.magisk", "/data/app/~~g4==/com.topjohnwu.magisk-h4==/base.apk", "", 10236, False)]
    w("packages/packages_full.txt", "".join("package:%s=%s  installer=%s uid:%d\n" % (p, n, i or "null", u) for n, p, i, u, _ in apps))
    w("packages/packages_system.txt", "".join("package:%s=%s\n" % (p, n) for n, p, _i, _u, sysapp in apps if sysapp))
    w("packages/packages_3p.txt", "".join("package:%s=%s\n" % (p, n) for n, p, _i, _u, sysapp in apps if not sysapp))
    w("packages/packages_disabled.txt", "")
    w("packages/launcher_activities.txt", "%s/.Main\ncom.android.vending/.AssetBrowserActivity\n" % GOOD_PKG +
      ("%s/.MainActivity\n" % RAT_PKG if infected else ""))
    if infected:
        w("packages/query_accessibility.txt", "%s/.SyncService\n" % SPY_PKG)
        w("packages/query_device_admin.txt", "%s/.AdminReceiver\n" % SPY_PKG)
    # dumpsys package
    lines = ["Activity Resolver Table:", "  Non-Data Actions:", "      android.intent.action.MAIN:",
             "        1a2b3c %s/.Main filter 4d5e6f" % GOOD_PKG, '          Action: "android.intent.action.MAIN"',
             '          Category: "android.intent.category.LAUNCHER"', "", "Packages:"]
    for n, p, inst, uid, sysapp in apps:
        lines += ["  Package [%s] (%x):" % (n, abs(hash(n)) & 0xFFFFFF), "    userId=%d" % uid,
                  "    codePath=%s" % p.rsplit("/", 1)[0], "    versionCode=7 minSdk=21 targetSdk=%d" % (22 if n == SPY_PKG else 34),
                  "    versionName=1.2.3", "    flags=[ %sHAS_CODE ALLOW_CLEAR_USER_DATA ]" % ("SYSTEM " if sysapp else ""),
                  "    timeStamp=2026-12-01 03:14:15", "    firstInstallTime=2026-12-01 03:14:16",
                  "    lastUpdateTime=2026-12-01 03:14:16"]
        if inst:
            lines += ["    installerPackageName=%s" % inst, "    initiatingPackageName=%s" % inst, "    packageSource=%s" % ("3" if n == RAT_PKG else "0")]
        lines += ["    requested permissions:", "      android.permission.INTERNET"]
        granted = ["android.permission.INTERNET"]
        runtime = []
        if n == SPY_PKG:
            runtime = [P + x for x in ("READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA",
                                       "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE")]
            granted += [P + "WRITE_SECURE_SETTINGS"]
        elif n == GOOD_PKG:
            runtime = [P + "CAMERA", P + "RECORD_AUDIO", P + "READ_CONTACTS"]
        lines += ["      %s" % r for r in runtime]
        lines += ["    install permissions:"] + ["      %s: granted=true" % x for x in granted]
        lines += ["    User 0: ceDataInode=1234 installed=true hidden=false suspended=false stopped=false notLaunched=false enabled=0"]
        if runtime:
            lines += ["      runtime permissions:"] + ["        %s: granted=true, flags=[ USER_SET ]" % r for r in runtime]
        if n == RAT_PKG:
            lines += ["      disabledComponents:", "        %s.MainActivity" % RAT_PKG]
    w("dumpsys/package.txt", "\n".join(lines) + "\n")
    appops = ["Current AppOps Service state:", "  Uid 10180:", "    Package %s:" % GOOD_PKG, "      CAMERA (allow):",
              "        null=[", "          Access: [fg-s] 2026-12-08 19:00:00.000 (-1d18h)", "        ]"]
    if infected:
        appops += ["  Uid 10234:", "    Package %s:" % SPY_PKG, "      RECORD_AUDIO (allow):", "        null=[",
                   "          Access: [bg-s] 2026-12-09 23:10:00.123 (-13h)", "        ]", "      FINE_LOCATION (allow):",
                   "        null=[", "          Access: [bg] 2026-12-10 11:00:00.000 (-1h)", "        ]",
                   "      ACCESS_RESTRICTED_SETTINGS (allow):", "      SYSTEM_ALERT_WINDOW (allow):", "      GET_USAGE_STATS (allow):"]
    w("dumpsys/appops.txt", "\n".join(appops) + "\n")
    if infected:
        w("dumpsys/device_policy.txt", "Current Device Policy Manager state:\n  Enabled Device Admins (User 0, provisioningState: 0):\n"
                                       "    %s/.AdminReceiver:\n      uid=10234\n      testOnlyAdmin=false\n      policies:\n"
                                       "        force-lock\n        wipe-data\n        reset-password\n      passwordQuality=0x0\n" % SPY_PKG)
        w("dumpsys/role.txt", "Roles:\n  Role:\n    name=android.app.role.SMS\n    holders=%s\n" % SPY_PKG)
        w("dumpsys/deviceidle.txt", "  Whitelist user apps:\n    %s\n  Whitelist (except idle) user apps:\n" % SPY_PKG)
        w("dumpsys/audio.txt", "  AudioRecordingConfigurations:\n   session:42 -- source:VOICE_COMMUNICATION -- uid:10234 -- pack:%s\n" % SPY_PKG)
        w("dumpsys/connectivity.txt", "NetworkAgentInfo{ ... Transports: VPN ... OwnerUid: 10234 ... }\n")
        w("dumpsys/wifi.txt", "WifiConfiguration: SSID=\"Cafe\" proxySettings=STATIC httpProxy=[10.0.0.5] 8080\n")
    else:
        w("dumpsys/device_policy.txt", "Current Device Policy Manager state:\n  Enabled Device Admins (User 0, provisioningState: 0):\n")
    # ------------------------------------------------------------- processes, sockets, files, logs
    ps = ["UID            PID  PPID C STIME TTY          TIME CMD", "root             1     0 0 11:00:00 ?   00:00:02 init second_stage",
          "system         900     1 0 11:00:01 ?   00:00:10 system_server", "u0_a180       2001   700 0 11:05:00 ?   00:00:03 %s" % GOOD_PKG]
    if infected:
        ps += ["root          1234     1 0 11:10:00 ?   00:00:01 /data/local/tmp/frida-server -l 0.0.0.0",
               "shell         2345     1 0 11:11:00 ?   00:00:00 nc -l -p 4444 -e /system/bin/sh"]
        w("device/processes_selinux.txt", "LABEL                          USER           PID  PPID     VSZ    RSS WCHAN            ADDR S NAME\n"
                                          "u:r:magisk:s0                  root           999     1 1234 567 0 0 S magiskd\n")
    w("device/processes.txt", "\n".join(ps) + "\n")
    tcp = ["== /proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
           _tcp_line(0, "10.0.0.20", 40000, "142.250.180.14", 443, "01", 10180, 1001)]
    if infected:
        tcp += [_tcp_line(1, "0.0.0.0", 5555, "0.0.0.0", 0, "0A", 2000, 1002),
                _tcp_line(2, "0.0.0.0", 27042, "0.0.0.0", 0, "0A", 0, 1003),
                _tcp_line(3, "0.0.0.0", 8888, "0.0.0.0", 0, "0A", 10234, 1004),
                _tcp_line(4, "10.0.0.20", 40001, C2_IP, 443, "01", 10234, 1005)]
    w("device/net_sockets.txt", "Netid State Recv-Q Send-Q Local_Address:Port\n\n" + "\n".join(tcp) + "\n== /proc/net/udp\n")
    if infected:
        w("files/ls_data_local_tmp.txt", "/data/local/tmp:\ntotal 9000\ndrwxrwx--x 2 shell shell 4096 2026-12-01 10:00 .\n"
                                         "drwxr-x--x 4 root root 4096 2026-01-01 00:00 ..\n"
                                         "-rwxr-xr-x 1 shell shell 4567890 2026-12-01 10:00 frida-server\n"
                                         "-rwxrwxrwx 1 shell shell 120 2026-12-01 10:01 payload.sh\n"
                                         "-rwxr-xr-x 1 shell shell 2000 2026-12-01 10:02 scrcpy-server.jar\n")
        w("files/find_exec_like_sdcard.txt", "/sdcard/Download/flashlight.apk\n/sdcard/.cache/libstage.so\n")
        dropper_apk(os.path.join(case, "files/pulled/sdcard/Download/flashlight.apk"))
        w("logcat/logcat_all.txt", "12-10 11:10:00.000  1234  1234 I frida   : Listening on 0.0.0.0 TCP port 27042\n"
                                   "12-10 11:10:01.000   999   999 I Magisk  : magiskd: starting\n"
                                   "12-10 11:12:00.000  3000  3000 D Loader  : DexClassLoader loading /sdcard/.cache/stage.dex\n")
        w("scans/clamav_infected.txt", "%s: Andr.Test.Signature FOUND\n" % os.path.join(case, "apks", RAT_PKG, "base.apk"))
        w("scans/yara_mobile_threats.txt", "MFA_CRIT_Metasploit_Android_Stage %s\n" % os.path.join(case, "apks", RAT_PKG, "base.apk"))
        w("mvt/androidqf/sms_detected.json", json.dumps([{"address": "+15550100", "body": "visit https://" + C2_DOMAIN + "/x",
                                                          "matched_indicator": {"value": C2_DOMAIN, "type": "domain"}}]))
        w("logs/mvt_check_androidqf.log", "INFO Running module SMS\nWARNING [mvt] Found a known suspicious domain " + C2_DOMAIN + "\n")
    else:
        w("files/ls_data_local_tmp.txt", "/data/local/tmp:\ntotal 0\ndrwxrwx--x 2 shell shell 4096 2026-12-01 10:00 .\n")
        w("logcat/logcat_all.txt", "12-10 11:10:00.000  2001  2001 I Messenger: sync done\n")
    # ------------------------------------------------------------- APKs, hashes, IOCs
    built = make_apks(os.path.join(case, "apks"))
    if not infected:
        for pkg in (SPY_PKG, RAT_PKG):
            import shutil
            shutil.rmtree(os.path.join(case, "apks", pkg))
            built.pop(pkg)
    rows = ["sha256,sha1,md5,package,file,size"]
    for pkg, b in sorted(built.items()):
        rows.append("%s,%s,%s,%s,apks/%s/base.apk,%s" % (b["sha256"], b["sha1"], b["md5"], pkg, pkg, b["size"]))
    w("packages/apk_hashes.csv", "\n".join(rows) + "\n")
    inds = [("domain-name:value", C2_DOMAIN), ("ipv4-addr:value", C2_IP), ("app:id", RAT_PKG),
            ("process:name", "frida-server"), ("url:value", "https://api.telegram.org/bot999999:TESTTOKEN/sendDocument")]
    if RAT_PKG in built:
        inds.append(("file:hashes.sha256", built[RAT_PKG]["sha256"]))
    w("iocs/test_indicators.stix2", json.dumps(stix2_bundle("MFA Test Family", inds)))
    # adb backup (SMS) and the androidqf acquisition, as the script leaves them in the case
    body = ("Your parcel is held, pay the fee: https://%s/p/7" % C2_DOMAIN) if infected else "Dinner at 7? Menu: https://example.org/menu"
    ab = android_backup_ab([{"address": "+15550100", "body": body, "date": "1764928800000", "date_sent": "0",
                             "read": "1", "status": "-1", "type": "1"}])
    w("backup/backup.ab", ab)
    write_androidqf(case, apps, built, ab)
    return case


# ---------------------------------------------------------------------------- iOS
def _manifest_db(path: str, rows: Sequence[Tuple[str, str, str]]) -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
    con.executemany("INSERT INTO Files VALUES (?,?,?,1,NULL)", rows)
    con.commit()
    con.close()


PROFILE_UUID = "8E0A4F4C-6C2B-4C49-9C1E-3F5A2B7D9E10"   # payload UUID of the infected case's hidden proxy profile


def _ios_sms_db(path: str, text: str) -> None:
    """sms.db with one received message (message and handle tables, as MVT's SMS module reads them)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    when = int((dt.datetime(2026, 12, 5, 10, 0, 0) - dt.datetime(2001, 1, 1)).total_seconds()) * 1000000000
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE handle (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT, service TEXT)")
    con.execute("CREATE TABLE message (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT, text TEXT, handle_id INTEGER, "
                "service TEXT, account TEXT, date INTEGER, date_read INTEGER, date_delivered INTEGER, is_from_me INTEGER, "
                "cache_has_attachments INTEGER)")
    con.execute("INSERT INTO handle (id, service) VALUES ('+15550100', 'SMS')")
    con.execute("INSERT INTO message (guid, text, handle_id, service, account, date, date_read, date_delivered, is_from_me, "
                "cache_has_attachments) VALUES ('6F1D9C2A-0000-4000-8000-000000000001', ?, 1, 'SMS', 'p:+15550199', ?, ?, 0, 0, 0)",
                (text, when, when))
    con.commit()
    con.close()


def make_ios_case(root: str, infected: bool = True, name: str = "") -> str:
    case = os.path.join(root, name or ("ios infected (test)" if infected else "ios_clean"))
    os.makedirs(case, exist_ok=True)
    w = lambda rel, data: _w(case, rel, data)  # noqa: E731
    udid = "00008110-001234567890801E"
    w("case_info.txt", "script_version: 2.0.0\nhost_utc:       %s\ncase:           %s\ndevice_udid:    %s\n" % (ACQ, os.path.basename(case), udid))
    info = {"ProductType": "iPhone14,5", "ProductVersion": "17.6.1" if not infected else "16.3", "BuildVersion": "21G93",
            "DeviceName": "Test iPhone", "TimeZone": "America/New_York", "SerialNumber": "F00TEST", "ActivationState": "Activated",
            "PasswordProtected": "true" if not infected else "false", "UniqueDeviceID": udid}
    w("device/ideviceinfo.txt", "".join("%s: %s\n" % kv for kv in sorted(info.items())))
    w("device/domain_com.apple.mobile.wireless_lockdown.txt", "EnableWifiConnections: %s\n" % ("true" if infected else "false"))
    w("device/developer_mode.txt", "true\n" if infected else "false\n")
    w("profiles/cloud_configuration.txt", json.dumps({"IsSupervised": infected, "OrganizationName": "Unknown Org" if infected else "",
                                                       "IsMDMUnremovable": infected}))
    apps = [{"CFBundleIdentifier": "com.example.notes", "CFBundleDisplayName": "Notes Plus", "ApplicationType": "User",
             "SignerIdentity": "Apple iPhone OS Application Signing", "CFBundleShortVersionString": "3.1"}]
    if infected:
        apps += [{"CFBundleIdentifier": "com.opa334.TrollStore", "CFBundleDisplayName": "TrollStore", "ApplicationType": "User",
                  "SignerIdentity": "Apple Development: test (ABCDE12345)"},
                 {"CFBundleIdentifier": "com.example.monitor", "CFBundleDisplayName": "Settings Helper", "ApplicationType": "User",
                  "SignerIdentity": "iPhone Distribution: Some Enterprise Ltd", "ProfileValidated": True,
                  "Entitlements": {"get-task-allow": True, "com.apple.private.security.no-sandbox": True,
                                   "platform-application": True}},
                 {"CFBundleIdentifier": "com.bad.spyapp", "CFBundleDisplayName": "Spy", "ApplicationType": "User",
                  "SignerIdentity": "Apple iPhone OS Application Signing"}]
    w("apps/apps_all.xml", plistlib.dumps(apps))
    profiles = {"OrderedIdentifiers": ["com.example.wifi"], "ProfileMetadata": {"com.example.wifi": {
        "PayloadDisplayName": "Office Wi-Fi", "PayloadOrganization": "Example Corp", "PayloadRemovalDisallowed": False}}}
    if infected:
        profiles["OrderedIdentifiers"].append("com.mdm.unknown.profile")
        profiles["ProfileMetadata"]["com.mdm.unknown.profile"] = {"PayloadDisplayName": "Device Management",
                                                                  "PayloadOrganization": "Unknown", "PayloadRemovalDisallowed": True}
    w("profiles/config_profiles.txt", "INFO listing profiles\n" + json.dumps(profiles))
    if infected:
        cert = x509_certificate([("C", "US"), ("O", "Some Enterprise Ltd"), ("CN", "iPhone Distribution: Some Enterprise Ltd")], seed="ent")
        pl = plistlib.dumps({"Name": "Enterprise Dist", "TeamName": "Some Enterprise Ltd", "ProvisionsAllDevices": True,
                             "Entitlements": {"application-identifier": "TEAM.com.example.monitor"},
                             "DeveloperCertificates": [cert], "CreationDate": dt.datetime(2026, 11, 1, 10, 0, 0),
                             "ExpirationDate": dt.datetime(2027, 11, 1, 10, 0, 0)})
        w("profiles/mobileprovision/ent.mobileprovision", b"\x30\x80CMS-envelope" + pl + b"\x00\x00sig")
        w("mvt/configuration_profiles.json", json.dumps([{"plist": {"PayloadDisplayName": "Device Management", "PayloadContent": [
            {"PayloadType": "com.apple.mdm", "ServerURL": "https://mdm.mfa-test-c2.top/checkin"},
            {"PayloadType": "com.apple.proxy.http.global", "ProxyServer": C2_DOMAIN, "ProxyServerPort": 8080},
            {"PayloadType": "com.apple.security.root", "PayloadDisplayName": "Root CA"}]}}]))
    # crash logs
    if infected:
        hdr = json.dumps({"app_name": "bh", "timestamp": "2026-12-05 03:00:00.00 -0500", "name": "bh"})
        body = json.dumps({"procName": "bh", "procPath": "/private/var/db/com.apple.xpc.roleaccountd.staging/bh",
                           "parentProc": "launchd"})
        w("crash/bh-2026-12-05-030000.ips", hdr + "\n" + body)
        w("crash/JetsamEvent-2026-12-06.ips", json.dumps({"timestamp": "2026-12-06 01:00:00.00 -0500", "name": "JetsamEvent"}) +
          "\n" + json.dumps({"processes": [{"name": "roleaccountd"}, {"name": "frida-server"}]}))
    else:
        w("crash/Notes-2026-12-05.ips", json.dumps({"app_name": "Notes Plus", "timestamp": "2026-12-05 03:00:00.00 -0500"}) +
          "\n" + json.dumps({"procName": "Notes Plus", "procPath": "/private/var/containers/Bundle/Application/X/Notes.app/Notes"}))
    w("syslog/syslog_live.txt", "Dec 10 07:00:00 Test-iPhone SpringBoard(FrontBoard)[60] <Notice>: hello\n" +
      ("Dec 10 07:00:01 Test-iPhone bh[1234] <Notice>: MobileSubstrate loaded TweakInject\n" if infected else ""))
    # sysdiagnose
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        def add(name: str, text: str) -> None:
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 1765000000
            tf.addfile(ti, io.BytesIO(data))
        sd = "sysdiagnose_2026.12.10_07-00-00-0500_iPhone-OS_iPhone_21G93/"
        add(sd + "system_logs.logarchive/Extra/shutdown.log",
            "SIGTERM: [1765000000]\nremaining client pid: 123 (/usr/libexec/backboardd)\n" +
            ("remaining client pid: 456 (/private/var/tmp/updaterd)\n" if infected else ""))
        add(sd + "ps.txt", "USER PID COMMAND\nroot 1 /sbin/launchd\nroot 77 /usr/libexec/logd\n" +
            ("root 456 /private/var/tmp/updaterd\nroot 457 /var/jb/usr/bin/jailbreakd\n" if infected else ""))
        add(sd + "logs/MobileInstallation/mobile_installation.log.0",
            "Thu Dec  3 10:00:00 2026 [123] <notice>: Made container live for com.example.notes at /private/var/x\n" +
            ("Fri Dec  4 10:00:00 2026 [123] <notice>: Made container live for com.bad.spyapp at /private/var/y\n" if infected else ""))
        add(sd + "summaries/notes.txt", "contact " + (C2_DOMAIN if infected else "example.org") + "\n")
    w("sysdiagnose/sysdiagnose_test.tar.gz", buf.getvalue())
    # backup with Manifest.plist / Manifest.db
    bdir = os.path.join(case, "backup", udid)
    os.makedirs(bdir, exist_ok=True)
    with open(os.path.join(bdir, "Manifest.plist"), "wb") as fh:
        plistlib.dump({"IsEncrypted": False, "WasPasscodeSet": not infected, "Date": dt.datetime(2026, 12, 10, 11, 0, 0),
                       "Applications": {"com.example.notes": {}, **({"com.bad.spyapp": {}} if infected else {})}}, fh)
    rows = []
    if infected:
        prefs = {"NetworkServices": {"A": {"Proxies": {"HTTPEnable": 1, "HTTPProxy": C2_DOMAIN, "HTTPPort": 3128}}}}
        fid = sha1_ident(b"SystemPreferencesDomain-SystemConfiguration/preferences.plist").hexdigest()
        _w(bdir, os.path.join(fid[:2], fid), plistlib.dumps(prefs))
        rows.append((fid, "SystemPreferencesDomain", "SystemConfiguration/preferences.plist"))
        stub = {"PayloadDisplayName": "Hidden Proxy", "PayloadType": "Configuration", "PayloadIdentifier": "com.example.hiddenproxy",
                "PayloadUUID": PROFILE_UUID, "PayloadVersion": 1, "InstallDate": dt.datetime(2026, 11, 2, 9, 0, 0),
                "PayloadContent": [{"PayloadType": "com.apple.proxy.http.global", "PayloadIdentifier": "com.example.hiddenproxy.http",
                                    "PayloadUUID": "0D1C2B3A-4F5E-4D6C-8B7A-9F8E7D6C5B4A", "PayloadVersion": 1,
                                    "ProxyServer": "203.0.113.9", "ProxyServerPort": 8888}]}
        fid2 = sha1_ident(b"SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles-profile.stub").hexdigest()
        _w(bdir, os.path.join(fid2[:2], fid2), plistlib.dumps(stub))
        rows.append((fid2, "SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles",
                     "Library/ConfigurationProfiles/profile-abc.stub"))
        w("scans/interesting_paths.txt", "HomeDomain/Library/Preferences/com.saurik.Cydia.plist\n")
    # what makes it an iTunes backup for MVT: Info.plist next to Manifest.db (and Status.plist)
    with open(os.path.join(bdir, "Info.plist"), "wb") as fh:
        plistlib.dump({"Build Version": info["BuildVersion"], "Device Name": "Test iPhone", "Display Name": "Test iPhone",
                       "GUID": "0123456789ABCDEF0123456789ABCDEF", "Last Backup Date": dt.datetime(2026, 12, 10, 11, 0, 0),
                       "Product Name": "iPhone 13", "Product Type": info["ProductType"], "Product Version": info["ProductVersion"],
                       "Serial Number": info["SerialNumber"], "Target Identifier": udid, "Target Type": "Device",
                       "Unique Identifier": udid, "iTunes Version": "12.13"}, fh)
    with open(os.path.join(bdir, "Status.plist"), "wb") as fh:
        plistlib.dump({"BackupState": "new", "Date": dt.datetime(2026, 12, 10, 11, 0, 0), "IsFullBackup": False,
                       "SnapshotState": "finished", "UUID": "6A0C1A4E-0B5C-4E64-9A0D-5C2B7E7E0F11", "Version": "3.3"}, fh)
    sms_id = sha1_ident(b"HomeDomain-Library/SMS/sms.db").hexdigest()
    _ios_sms_db(os.path.join(bdir, sms_id[:2], sms_id),
                ("Your parcel is held, pay the fee: https://%s/p/7" % C2_DOMAIN) if infected else "Dinner at 7? Menu: https://example.org/menu")
    rows.append((sms_id, "HomeDomain", "Library/SMS/sms.db"))
    if infected:
        rel = "Library/WebKit/WebsiteData/LocalStorage/https_%s_0.localstorage" % C2_DOMAIN
        fid3 = sha1_ident(("AppDomain-com.apple.mobilesafari-" + rel).encode()).hexdigest()
        _w(bdir, os.path.join(fid3[:2], fid3), b"SQLite format 3\x00")
        rows.append((fid3, "AppDomain-com.apple.mobilesafari", rel))
    _manifest_db(os.path.join(bdir, "Manifest.db"), rows)
    inds = [("domain-name:value", C2_DOMAIN), ("app:id", "com.bad.spyapp"), ("process:name", "bh"),
            ("configuration-profile:id", "com.mdm.unknown.profile"), ("configuration-profile:id", PROFILE_UUID)]
    w("iocs/test_indicators.stix2", json.dumps(stix2_bundle("MFA Test iOS Family", inds)))
    return case


def finalize_case(case: str) -> None:
    """Write SHA256SUMS and the external manifest anchor like the acquisition scripts do."""
    lines = []
    for d, _dirs, files in os.walk(case):
        for fn in sorted(files):
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, case)
            if rel == "SHA256SUMS":
                continue
            with open(p, "rb") as fh:
                lines.append("%s  ./%s" % (hashlib.sha256(fh.read()).hexdigest(), rel))
    sums = "\n".join(sorted(lines, key=lambda x: x.split("  ", 1)[1])) + "\n"
    with open(os.path.join(case, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.write(sums)
    with open(case.rstrip("/") + ".manifest.sha256", "w", encoding="utf-8") as fh:
        fh.write("%s  %s/SHA256SUMS\n" % (hashlib.sha256(sums.encode()).hexdigest(), os.path.basename(case)))
