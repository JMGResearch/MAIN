"""APK static analysis in pure Python.

Reads an APK the way Android does where it matters (central directory sizes and methods,
encryption flag ignored), so the zip tricks malware uses against analysis tools do not hide
anything. Extracts: manifest (binary XML), the app label (resources.arsc), DEX string tables,
signer certificates (v1 JAR signature, v2/v3/v3.1 signing block), native library names and
embedded payloads. Nothing is extracted to disk and nothing is executed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
import zlib
from typing import Dict, List, Optional, Set, Tuple

from . import der
from .util import MiB, md5_ident, sanitize, sha1_ident

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# android:attr resource IDs (framework public.xml); used when a manifest blanks attribute names.
ANDROID_ATTR = {
    0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name",
    0x01010006: "permission", 0x01010009: "protectionLevel", 0x0101000B: "sharedUserId",
    0x0101000C: "hasCode", 0x0101000D: "persistent", 0x0101000E: "enabled", 0x0101000F: "debuggable",
    0x01010010: "exported", 0x01010011: "process", 0x01010017: "excludeFromRecents",
    0x01010018: "authorities", 0x0101001C: "priority", 0x01010024: "value", 0x01010025: "resource",
    0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010270: "targetSdkVersion", 0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic",
}


class ApkError(ValueError):
    pass


# ============================================================================ zip
class ZipEntry:
    __slots__ = ("filename", "flag_bits", "compress_type", "compress_size", "file_size", "header_offset")

    def __init__(self, filename, flag_bits, compress_type, compress_size, file_size, header_offset):
        self.filename = filename
        self.flag_bits = flag_bits
        self.compress_type = compress_type
        self.compress_size = compress_size
        self.file_size = file_size
        self.header_offset = header_offset


def _find_eocd(tail: bytes) -> int:
    """Offset of the End Of Central Directory record in the file tail, -1 if none. Like Android
    and apksig, only accept a record whose comment length reaches exactly to the end of the file,
    so a fake record hidden in the archive comment is not picked up."""
    e = len(tail) - 22
    while e >= 0:
        e = tail.rfind(b"PK\x05\x06", 0, e + 4)
        if e < 0:
            return -1
        if e + 22 <= len(tail) and struct.unpack_from("<H", tail, e + 20)[0] == len(tail) - e - 22:
            return e
        e -= 1
    return -1


class ApkZip:
    """Zip reader that follows Android's rules rather than Python's zipfile: the central directory
    gives names, sizes, methods and offsets; the local header only gives the data start; the
    'encrypted' flag is ignored; unknown methods are read as stored data. Malformed extra fields,
    bogus local headers and similar tricks that make other tools give up are recorded as
    anomalies instead of stopping the analysis."""

    def __init__(self, path: str, max_entries: int = 200000):
        self.path = path
        self.anomalies: List[str] = []
        self.entries: Dict[str, ZipEntry] = {}
        self.cd_offset = 0
        try:
            self._fh = open(path, "rb")
        except OSError as e:
            raise ApkError("cannot open: %s" % e)
        try:
            self._read_cd(max_entries)
        except (ApkError, struct.error) as e:
            self._fh.close()
            raise ApkError("not a readable zip archive: %s" % e)

    def _read_cd(self, max_entries: int) -> None:
        fh = self._fh
        fh.seek(0, 2)
        fsize = fh.tell()
        tail_len = min(fsize, 65535 + 22)
        fh.seek(fsize - tail_len)
        tail = fh.read(tail_len)
        e = _find_eocd(tail)
        if e < 0:
            raise ApkError("no end-of-central-directory record")
        eocd_off = fsize - tail_len + e
        _disk, _cd_disk, _n_disk, n_total, cd_size, cd_off, _clen = struct.unpack_from("<HHHHIIH", tail, e + 4)
        if b"PK\x05\x06" in tail[e + 22:]:
            self._note("the archive comment hides a second end-of-central-directory record (a decoy for zip parsers)")
        if (n_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF) and eocd_off >= 20:
            fh.seek(eocd_off - 20)
            loc = fh.read(20)
            if loc[:4] == b"PK\x06\x07":
                fh.seek(struct.unpack_from("<Q", loc, 8)[0])
                z64 = fh.read(56)
                if len(z64) == 56 and z64[:4] == b"PK\x06\x06":
                    n_total, cd_size, cd_off = struct.unpack_from("<QQQ", z64, 32)
        if cd_off + cd_size > eocd_off:
            raise ApkError("central directory lies outside the file")
        if n_total > max_entries:
            raise ApkError("too many zip entries (%d)" % n_total)
        self.cd_offset = cd_off
        fh.seek(cd_off)
        cd = fh.read(cd_size)
        p = 0
        dups = flagged = 0
        odd_methods: Set[int] = set()
        for _ in range(n_total):
            if p + 46 > len(cd) or cd[p:p + 4] != b"PK\x01\x02":
                self._note("central directory ends early (%d of %d entries)" % (len(self.entries) + dups, n_total))
                break
            flags, method = struct.unpack_from("<HH", cd, p + 8)
            csize, usize = struct.unpack_from("<II", cd, p + 20)
            nl, xl, cl = struct.unpack_from("<HHH", cd, p + 28)
            lho = struct.unpack_from("<I", cd, p + 42)[0]
            raw_name = cd[p + 46:p + 46 + nl]
            if 0xFFFFFFFF in (csize, usize, lho):
                usize, csize, lho = self._zip64_extra(cd[p + 46 + nl:p + 46 + nl + xl], usize, csize, lho)
            p += 46 + nl + xl + cl
            name = raw_name.decode("utf-8", "replace")
            if name in self.entries:
                dups += 1  # keep the first; Android 9+ refuses archives with duplicate names
                continue
            self.entries[name] = ZipEntry(name, flags, method, csize, usize, lho)
            if flags & 0x1:
                flagged += 1
            if method not in (0, 8):
                odd_methods.add(method)
        if dups:
            self._note("%d duplicate zip entry name(s) (Android 9+ refuses to install such an APK)" % dups)
        if flagged:
            self._note("%d entr(y/ies) with the zip 'encrypted' flag set (Android ignores it; it breaks many analysis tools)" % flagged)
        if odd_methods:
            self._note("unusual compression method(s) %s (Android reads them as stored data)" % sorted(odd_methods))

    def _zip64_extra(self, extra: bytes, usize: int, csize: int, lho: int) -> Tuple[int, int, int]:
        q = 0
        while q + 4 <= len(extra):
            hid, hsz = struct.unpack_from("<HH", extra, q)
            body = extra[q + 4:q + 4 + hsz]
            if hid == 0x0001:
                vals = [struct.unpack_from("<Q", body, k)[0] for k in range(0, len(body) - 7, 8)]
                if usize == 0xFFFFFFFF and vals:
                    usize = vals.pop(0)
                if csize == 0xFFFFFFFF and vals:
                    csize = vals.pop(0)
                if lho == 0xFFFFFFFF and vals:
                    lho = vals.pop(0)
                break
            q += 4 + hsz
        return usize, csize, lho

    def close(self) -> None:
        self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def names(self) -> List[str]:
        return list(self.entries)

    def read(self, name: str, limit: int = 64 * MiB) -> Optional[bytes]:
        """Entry data, at most `limit` bytes. Deflate for method 8; stored for method 0; any other
        method is read as stored when its sizes agree, else tried as deflate, else stored."""
        info = self.entries.get(name)
        if info is None:
            return None
        fh = self._fh
        fh.seek(info.header_offset)
        lfh = fh.read(30)
        if len(lfh) < 30 or lfh[:4] != b"PK\x03\x04":
            self._note("bad local header for %s" % sanitize(name, 80))
            return None
        lflags, _lmethod = struct.unpack_from("<HH", lfh, 6)
        lcsize, lusize = struct.unpack_from("<II", lfh, 18)
        name_len, extra_len = struct.unpack_from("<HH", lfh, 26)
        lname = fh.read(name_len)
        if lname.decode("utf-8", "replace") != name:
            self._note("local header name differs from the central directory for %s" % sanitize(name, 80))
        if not lflags & 0x08 and 0xFFFFFFFF not in (lcsize, lusize) and (lcsize, lusize) != (info.compress_size, info.file_size):
            self._note("local header sizes differ from the central directory for %s" % sanitize(name, 80))
        data_off = info.header_offset + 30 + name_len + extra_len
        if data_off + info.compress_size > self.cd_offset:
            self._note("%s: data runs into the central directory" % sanitize(name, 80))
        fh.seek(data_off)
        csize = info.compress_size
        method = info.compress_type
        if method == 0 or (method != 8 and csize == info.file_size):
            return fh.read(min(csize, limit))
        d = zlib.decompressobj(-15)
        out = []
        got = 0
        left = csize
        try:
            while left > 0 and got < limit:
                chunk = fh.read(min(left, MiB))
                if not chunk:
                    break
                left -= len(chunk)
                piece = d.decompress(chunk, limit - got)
                out.append(piece)
                got += len(piece)
                while d.unconsumed_tail and got < limit:
                    piece = d.decompress(d.unconsumed_tail, limit - got)
                    if not piece:
                        break
                    out.append(piece)
                    got += len(piece)
                if d.eof:
                    break
            if got >= limit and (left > 0 or d.unconsumed_tail):
                self._note("%s is larger than the %d byte read limit (truncated)" % (sanitize(name, 80), limit))
            return b"".join(out)
        except zlib.error:
            if method == 8:
                self._note("%s: deflate data is corrupt" % sanitize(name, 80))
                return b"".join(out) or None
            fh.seek(data_off)
            return fh.read(min(csize, limit))

    def _note(self, s: str) -> None:
        if s not in self.anomalies and len(self.anomalies) < 50:
            self.anomalies.append(s)


# ============================================================================ binary XML
RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_NS = 0x0100
RES_XML_END_NS = 0x0101
RES_XML_START_EL = 0x0102
RES_XML_END_EL = 0x0103
RES_XML_RESMAP = 0x0180


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def parse_string_pool(b: bytes, off: int) -> List[str]:
    """ResStringPool chunk at off -> list of strings (broken entries become '')."""
    _type, hsize, size = struct.unpack_from("<HHI", b, off)
    count, _styles, flags, s_start, _st_start = struct.unpack_from("<IIIII", b, off + 8)
    end = min(off + size, len(b))
    utf8 = bool(flags & 0x100)
    count = min(count, (end - off) // 4)
    base = off + s_start
    out = []
    for i in range(count):
        try:
            p = base + _u32(b, off + hsize + 4 * i)
            if utf8:
                n = b[p]
                p += 2 if n & 0x80 else 1
                n = b[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | b[p + 1]
                    p += 2
                else:
                    p += 1
                s = b[p:p + n]
                if p + n > end:
                    s = b""
                out.append(s.decode("utf-8", "replace"))
            else:
                n = _u16(b, p)
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | _u16(b, p)
                    p += 2
                if p + 2 * n > end:
                    out.append("")
                else:
                    out.append(b[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (struct.error, IndexError):
            out.append("")
    return out


class Element:
    __slots__ = ("tag", "attrs", "children", "parent")

    def __init__(self, tag: str, attrs: Dict[str, object], parent: Optional["Element"]):
        self.tag, self.attrs, self.children, self.parent = tag, attrs, [], parent

    def iter(self, tag: Optional[str] = None):
        if tag is None or self.tag == tag:
            yield self
        for c in self.children:
            yield from c.iter(tag)


def _typed_value(dtype: int, data: int, strings: List[str]):
    if dtype == 0x03:
        return strings[data] if data < len(strings) else ""
    if dtype == 0x12:
        return data != 0
    if dtype in (0x10, 0x11):
        return data if data < 0x80000000 else data - 0x100000000
    if dtype == 0x01:
        return ("@ref", data)
    if dtype == 0x02:
        return ("?attr", data)
    if dtype == 0x04:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    if 0x1C <= dtype <= 0x1F:
        return "#%08x" % data
    if dtype == 0x00:
        return None
    return data


def parse_axml(b: bytes, anomalies: Optional[List[str]] = None) -> Element:
    """Parse Android binary XML into an Element tree."""
    notes = anomalies if anomalies is not None else []
    if len(b) < 8:
        raise ApkError("binary XML too short")
    ctype, hsize, total = struct.unpack_from("<HHI", b, 0)
    if ctype != RES_XML:
        notes.append("binary XML header type 0x%04x (expected 0x0003)" % ctype)
    if total > len(b):
        notes.append("binary XML declares %d bytes, file has %d" % (total, len(b)))
        total = len(b)
    off = hsize if 8 <= hsize < 64 else 8
    strings: List[str] = []
    resmap: List[int] = []
    root = Element("#document", {}, None)
    cur = root
    ns_uris: Dict[str, str] = {}
    renamed = [0]
    guard = 0
    while off + 8 <= total:
        guard += 1
        if guard > 500000:
            notes.append("binary XML has too many chunks")
            break
        ctype, chsize, csize = struct.unpack_from("<HHI", b, off)
        if csize < 8 or off + csize > total:
            notes.append("binary XML chunk at %d has bad size %d" % (off, csize))
            if csize < 8:
                break
            csize = total - off
        if ctype == RES_STRING_POOL:
            strings = parse_string_pool(b, off)
        elif ctype == RES_XML_RESMAP:
            n = (csize - chsize) // 4
            resmap = list(struct.unpack_from("<%dI" % n, b, off + chsize)) if n > 0 else []
        elif ctype == RES_XML_START_NS:
            prefix_i, uri_i = struct.unpack_from("<II", b, off + 16)
            if uri_i < len(strings):
                ns_uris[strings[uri_i]] = strings[prefix_i] if prefix_i < len(strings) else ""
        elif ctype == RES_XML_START_EL:
            ext = off + chsize
            ns_i, name_i, a_start, a_size, a_count = struct.unpack_from("<IIHHH", b, ext)
            tag = strings[name_i] if name_i < len(strings) else ""
            attrs: Dict[str, object] = {}
            stride = a_size if a_size >= 20 else 20
            if a_size != 20 and "attribute size %d (expected 20)" % a_size not in notes:
                notes.append("attribute size %d (expected 20)" % a_size)
            for k in range(min(a_count, 4096)):
                ao = ext + a_start + k * stride
                if ao + 20 > off + csize:
                    if "attribute data overruns its chunk" not in notes:
                        notes.append("attribute data overruns its chunk")
                    break
                ans, aname, araw, _vsize, _res0, dtype, data = struct.unpack_from("<IIIHBBI", b, ao)
                name = strings[aname] if aname < len(strings) else ""
                rid = resmap[aname] if aname < len(resmap) else 0
                is_android = (ans < len(strings) and strings[ans] == ANDROID_NS) or (rid >> 24) == 0x01
                if rid in ANDROID_ATTR and ANDROID_ATTR[rid] != name:
                    renamed[0] += 1  # Android goes by the resource id; tools that read the name are fooled
                    name = ANDROID_ATTR[rid]
                key = ("android:" + name) if is_android else name
                if araw != 0xFFFFFFFF and araw < len(strings) and dtype == 0x03:
                    val: object = strings[araw]
                else:
                    val = _typed_value(dtype, data, strings)
                attrs[key] = val
            el = Element(tag, attrs, cur)
            cur.children.append(el)
            cur = el
        elif ctype == RES_XML_END_EL:
            if cur.parent is not None:
                cur = cur.parent
        off += csize
    if renamed[0]:
        notes.append("%d android attribute name(s) do not match their resource ids (obfuscated manifest)" % renamed[0])
    return root


# ============================================================================ manifest model
class Component:
    __slots__ = ("kind", "name", "exported", "permission", "enabled", "filters")

    def __init__(self, kind, name, exported, permission, enabled):
        self.kind, self.name, self.exported, self.permission, self.enabled = kind, name, exported, permission, enabled
        self.filters: List[Dict[str, object]] = []

    def actions(self) -> Set[str]:
        out: Set[str] = set()
        for f in self.filters:
            out.update(f["actions"])
        return out

    def categories(self) -> Set[str]:
        out: Set[str] = set()
        for f in self.filters:
            out.update(f["categories"])
        return out


class Manifest:
    def __init__(self):
        self.package = ""
        self.split = ""
        self.version_code = None
        self.version_name = ""
        self.min_sdk = None
        self.target_sdk = None
        self.shared_user_id = ""
        self.debuggable = False
        self.allow_backup = None
        self.cleartext = None
        self.label = None
        self.app_class = ""
        self.permissions: List[str] = []
        self.defined_permissions: List[Tuple[str, object]] = []
        self.components: List[Component] = []
        self.anomalies: List[str] = []

    # derived capabilities -------------------------------------------------
    def _with(self, kind: Set[str], perm: str = "", action: str = "") -> List[Component]:
        return [c for c in self.components if c.kind in kind and c.enabled is not False
                and ((perm and c.permission == perm) or (action and action in c.actions()))]

    def launcher_components(self) -> List[Component]:
        return [c for c in self.components if c.kind in ("activity", "activity-alias") and c.enabled is not False
                and "android.intent.action.MAIN" in c.actions()
                and c.categories() & {"android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"}]

    def capabilities(self) -> Dict[str, List[str]]:
        svc, rcv = {"service"}, {"receiver"}
        caps = {
            "accessibility": self._with(svc, "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.accessibilityservice.AccessibilityService"),
            "notification_listener": self._with(svc, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "android.service.notification.NotificationListenerService"),
            "device_admin": self._with(rcv, "android.permission.BIND_DEVICE_ADMIN", "android.app.action.DEVICE_ADMIN_ENABLED"),
            "vpn": self._with(svc, "android.permission.BIND_VPN_SERVICE", "android.net.VpnService"),
            "input_method": self._with(svc, "android.permission.BIND_INPUT_METHOD", "android.view.InputMethod"),
            "autofill": self._with(svc, "android.permission.BIND_AUTOFILL_SERVICE", "android.service.autofill.AutofillService"),
        }
        boot = [c for c in self.components if c.kind == "receiver" and c.actions() & {
            "android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
            "android.intent.action.QUICKBOOT_POWERON", "com.htc.intent.action.QUICKBOOT_POWERON",
            "android.intent.action.REBOOT"}]
        sms = [c for c in self.components if c.kind == "receiver" and c.actions() & {
            "android.provider.Telephony.SMS_RECEIVED", "android.provider.Telephony.SMS_DELIVER",
            "android.provider.Telephony.WAP_PUSH_RECEIVED", "android.provider.Telephony.WAP_PUSH_DELIVER"}]
        calls = [c for c in self.components if c.kind == "receiver" and c.actions() & {
            "android.intent.action.NEW_OUTGOING_CALL", "android.intent.action.PHONE_STATE"}]
        caps["boot"] = boot
        caps["sms_receiver"] = sms
        caps["call_receiver"] = calls
        return {k: [c.name for c in v] for k, v in caps.items() if v}

    def sms_priority(self) -> int:
        best = 0
        for c in self.components:
            for f in c.filters:
                if f["actions"] & {"android.provider.Telephony.SMS_RECEIVED"} and isinstance(f.get("priority"), int):
                    best = max(best, f["priority"])
        return best


def _full_name(pkg: str, name: object) -> str:
    n = name if isinstance(name, str) else ""
    if n.startswith("."):
        return pkg + n
    if n and "." not in n:
        return pkg + "." + n
    return n


def manifest_from_tree(root: Element) -> Manifest:
    m = Manifest()
    man = next((e for e in root.iter("manifest")), None)
    if man is None:
        m.anomalies.append("no <manifest> element")
        return m
    a = man.attrs
    m.package = a.get("package") if isinstance(a.get("package"), str) else ""
    m.split = a.get("split") if isinstance(a.get("split"), str) else ""
    m.version_code = a.get("android:versionCode")
    vn = a.get("android:versionName")
    m.version_name = vn if isinstance(vn, str) else ("" if vn is None else str(vn))
    m.shared_user_id = a.get("android:sharedUserId") if isinstance(a.get("android:sharedUserId"), str) else ""
    for e in man.children:
        if e.tag == "uses-sdk":
            m.min_sdk = e.attrs.get("android:minSdkVersion")
            m.target_sdk = e.attrs.get("android:targetSdkVersion")
        elif e.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            n = e.attrs.get("android:name")
            if isinstance(n, str) and n not in m.permissions:
                m.permissions.append(n)
        elif e.tag == "permission":
            n = e.attrs.get("android:name")
            if isinstance(n, str):
                m.defined_permissions.append((n, e.attrs.get("android:protectionLevel")))
        elif e.tag == "application":
            aa = e.attrs
            m.debuggable = aa.get("android:debuggable") is True
            m.allow_backup = aa.get("android:allowBackup")
            m.cleartext = aa.get("android:usesCleartextTraffic")
            m.label = aa.get("android:label")
            m.app_class = _full_name(m.package, aa.get("android:name"))
            for c in e.children:
                if c.tag not in ("activity", "activity-alias", "service", "receiver", "provider"):
                    continue
                ca = c.attrs
                comp = Component(c.tag, _full_name(m.package, ca.get("android:name")),
                                 ca.get("android:exported") if isinstance(ca.get("android:exported"), bool) else None,
                                 ca.get("android:permission") if isinstance(ca.get("android:permission"), str) else "",
                                 ca.get("android:enabled") if isinstance(ca.get("android:enabled"), bool) else None)
                for f in c.children:
                    if f.tag != "intent-filter":
                        continue
                    flt = {"actions": set(), "categories": set(), "schemes": set(),
                           "priority": f.attrs.get("android:priority")}
                    for x in f.children:
                        n = x.attrs.get("android:name")
                        if x.tag == "action" and isinstance(n, str):
                            flt["actions"].add(n)
                        elif x.tag == "category" and isinstance(n, str):
                            flt["categories"].add(n)
                        elif x.tag == "data":
                            s = x.attrs.get("android:scheme")
                            if isinstance(s, str):
                                flt["schemes"].add(s)
                    comp.filters.append(flt)
                m.components.append(comp)
    return m


# ============================================================================ resources.arsc
def arsc_resolve_string(b: bytes, res_id: int, depth: int = 0) -> Optional[str]:
    """Resolve a string resource (e.g. the app label) from resources.arsc. Prefers the default
    locale, then English. Returns None when it cannot be resolved."""
    if depth > 4 or len(b) < 12:
        return None
    try:
        ctype, hsize, size = struct.unpack_from("<HHI", b, 0)
        if ctype != 0x0002:
            return None
        size = min(size, len(b))
        off = hsize
        gstrings: List[str] = []
        want_pkg = (res_id >> 24) & 0xFF
        want_type = (res_id >> 16) & 0xFF
        want_entry = res_id & 0xFFFF
        candidates: List[Tuple[int, object]] = []  # (preference, value)
        while off + 8 <= size:
            t, h, s = struct.unpack_from("<HHI", b, off)
            if s < 8 or off + s > size:
                break
            if t == 0x0001 and not gstrings:
                gstrings = parse_string_pool(b, off)
            elif t == 0x0200:
                pkg_id = _u32(b, off + 8)
                if pkg_id == want_pkg:
                    _scan_package(b, off, h, s, want_type, want_entry, candidates)
            off += s
        if not candidates:
            return None
        candidates.sort(key=lambda x: x[0])
        val = candidates[0][1]
        if isinstance(val, tuple) and val[0] == "string":
            return gstrings[val[1]] if val[1] < len(gstrings) else None
        if isinstance(val, tuple) and val[0] == "ref" and val[1] != res_id:
            return arsc_resolve_string(b, val[1], depth + 1)
        return None
    except (struct.error, IndexError):
        return None


def _scan_package(b, poff, phsize, psize, want_type, want_entry, candidates):
    off = poff + phsize
    end = poff + psize
    while off + 8 <= end:
        t, h, s = struct.unpack_from("<HHI", b, off)
        if s < 8 or off + s > end:
            return
        if t == 0x0201:  # ResTable_type
            tid, flags = b[off + 8], b[off + 9]
            entry_count, entries_start = struct.unpack_from("<II", b, off + 12)
            cfg = off + 20
            cfg_size = _u32(b, cfg)
            lang = b[cfg + 8:cfg + 10] if cfg_size >= 12 else b"\0\0"
            pref = 0 if lang == b"\0\0" else (1 if lang == b"en" else 2)
            if tid == want_type:
                eoff = None
                idx_base = off + h
                if flags & 0x01:  # sparse: (u16 index, u16 offset/4) pairs
                    for k in range(entry_count):
                        idx, o4 = struct.unpack_from("<HH", b, idx_base + 4 * k)
                        if idx == want_entry:
                            eoff = o4 * 4
                            break
                elif flags & 0x02:  # 16-bit offsets (Android 14)
                    if want_entry < entry_count:
                        o = _u16(b, idx_base + 2 * want_entry)
                        eoff = None if o == 0xFFFF else o * 4
                elif want_entry < entry_count:
                    o = _u32(b, idx_base + 4 * want_entry)
                    eoff = None if o == 0xFFFFFFFF else o
                if eoff is not None:
                    e = off + entries_start + eoff
                    esize, eflags = struct.unpack_from("<HH", b, e)
                    if eflags & 0x0008:  # compact entry: type in high byte of flags, data follows key
                        dtype, data = eflags >> 8, _u32(b, e + 4)
                    elif eflags & 0x0001:
                        dtype, data = None, None  # complex (bag) entry
                    else:
                        v = e + esize
                        dtype, data = b[v + 3], _u32(b, v + 4)
                    if dtype == 0x03:
                        candidates.append((pref, ("string", data)))
                    elif dtype == 0x01:
                        candidates.append((pref, ("ref", data)))
        off += s


# ============================================================================ DEX strings
def dex_strings(b: bytes, max_strings: int = 400000) -> List[str]:
    if len(b) < 0x70 or b[:4] != b"dex\n":
        raise ApkError("not a DEX file")
    n, sid_off = struct.unpack_from("<II", b, 0x38)
    n = min(n, max_strings, (len(b) - sid_off) // 4 if sid_off < len(b) else 0)
    out = []
    ln = len(b)
    for i in range(n):
        p = struct.unpack_from("<I", b, sid_off + 4 * i)[0]
        if p >= ln:
            continue
        # uleb128 utf16 length (ignored; MUTF-8 data ends at a NUL byte)
        for _ in range(5):
            if p >= ln:
                break
            c = b[p]
            p += 1
            if not c & 0x80:
                break
        e = b.find(b"\x00", p, min(ln, p + 65536))
        if e < 0:
            continue
        out.append(b[p:e].decode("utf-8", "replace"))
    return out


# ============================================================================ signatures
APK_SIG_MAGIC = b"APK Sig Block 42"
SIG_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def _lp(buf: bytes, off: int, end: int) -> Tuple[int, int, int]:
    """Length-prefixed (u32) slice: (start, end, next)."""
    if off + 4 > end:
        raise ApkError("truncated length prefix")
    n = _u32(buf, off)
    s, e = off + 4, off + 4 + n
    if e > end:
        raise ApkError("length prefix overruns its container")
    return s, e, e


def signing_block_certs(path: str) -> Dict[str, List[bytes]]:
    """Certificates from the APK Signing Block, by scheme (v2, v3, v3.1)."""
    out: Dict[str, List[bytes]] = {}
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        fsize = fh.tell()
        tail_len = min(fsize, 65536 + 22)
        fh.seek(fsize - tail_len)
        tail = fh.read(tail_len)
        e = _find_eocd(tail)
        if e < 0:
            return out
        cd_off = _u32(tail, e + 16)
        if cd_off < 32 or cd_off > fsize:
            return out
        fh.seek(cd_off - 24)
        footer = fh.read(24)
        if footer[8:] != APK_SIG_MAGIC:
            return out
        bsize = struct.unpack_from("<Q", footer, 0)[0]
        start = cd_off - bsize - 8
        if bsize < 24 or start < 0 or bsize > 64 * MiB:
            return out
        fh.seek(start)
        block = fh.read(bsize + 8)
    if struct.unpack_from("<Q", block, 0)[0] != bsize:
        return out
    off, end = 8, len(block) - 24
    while off + 12 <= end:
        ln = struct.unpack_from("<Q", block, off)[0]
        if ln < 4 or off + 8 + ln > end:
            break
        pid = _u32(block, off + 8)
        vs, ve = off + 12, off + 8 + ln
        scheme = SIG_IDS.get(pid)
        if scheme:
            certs: List[bytes] = []
            try:
                ss, se, _ = _lp(block, vs, ve)  # sequence of signers
                p = ss
                while p < se:
                    s1, e1, p = _lp(block, p, se)  # one signer
                    sd_s, sd_e, _ = _lp(block, s1, e1)  # signed data
                    _d_s, _d_e, q = _lp(block, sd_s, sd_e)  # digests
                    c_s, c_e, _ = _lp(block, q, sd_e)  # certificates
                    r = c_s
                    while r < c_e:
                        x_s, x_e, r = _lp(block, r, c_e)
                        certs.append(block[x_s:x_e])
            except ApkError:
                pass
            if certs:
                out[scheme] = certs
        off += 8 + ln
    return out


def v1_certs(z: ApkZip) -> List[bytes]:
    certs: List[bytes] = []
    for name in z.names():
        up = name.upper()
        if up.startswith("META-INF/") and up.endswith((".RSA", ".DSA", ".EC")) and "/" not in name[9:]:
            blob = z.read(name, 4 * MiB)
            if blob:
                try:
                    certs.extend(der.pkcs7_certificates(blob))
                except der.DerError:
                    z.anomalies.append("unparsable v1 signature block %s" % sanitize(name, 80))
    return certs


# ============================================================================ heuristics
FAMILY_MARKERS = [
    # (rule id, severity, title, test) -- class-descriptor prefixes of public RAT/backdoor frameworks
    ("APK-FAM-MSF", "CRITICAL", "Metasploit Android payload (Meterpreter stager) classes",
     lambda s, z: any(x.startswith("Lcom/metasploit/stage/") for x in s)),
    ("APK-FAM-AHMYTH", "CRITICAL", "AhMyth Android RAT classes",
     lambda s, z: any(x.startswith("Lahmyth/mine/king/ahmyth/") for x in s)),
    ("APK-FAM-L3MON", "HIGH", "L3MON Android RAT classes",
     lambda s, z: any(x.startswith("Lcom/etechd/l3mon/") for x in s)),
    ("APK-FAM-ANDRORAT", "HIGH", "AndroRAT class layout",
     lambda s, z: any(x.startswith("Lmy/app/client/") for x in s)
     and any(x in s for x in ("Lmy/app/client/ProcessCommand;", "Lmy/app/client/LauncherActivity;"))),
    ("APK-FRIDA", "HIGH", "Frida gadget (dynamic instrumentation) embedded in the app",
     lambda s, z: any(re.search(r"(^|/)libfrida-gadget[^/]*\.so$", n) for n in z)),
    ("APK-LSPATCH", "HIGH", "App was repackaged with LSPatch (an Xposed module is injected into it)",
     lambda s, z: any(n.startswith("assets/lspatch/") for n in z)),
    ("APK-XPOSED", "MEDIUM", "Xposed/LSPosed module (hooks other apps or the system)",
     lambda s, z: "assets/xposed_init" in z),
]

PACKER_LIBS = {
    "libjiagu": "Qihoo 360 Jiagu", "libDexHelper": "SecNeo/Bangcle DexHelper", "libsecexe": "Bangcle",
    "libsecmain": "Bangcle", "libexec": "ijiami", "libexecmain": "ijiami", "libshella": "Tencent Legu",
    "libshellx": "Tencent Legu", "libbaiduprotect": "Baidu protect", "libmobisec": "Alibaba mobisec",
    "libSecShell": "Bangcle SecShell", "libAPKProtect": "APKProtect", "libnqshield": "NQ Shield",
}

DDNS_SUFFIXES = (".duckdns.org", ".ddns.net", ".hopto.org", ".zapto.org", ".sytes.net", ".no-ip.org",
                 ".no-ip.biz", ".servebeer.com", ".serveftp.com", ".myftp.org", ".ngrok.io", ".ngrok-free.app",
                 ".ngrok.app", ".trycloudflare.com", ".portmap.io", ".portmap.host", ".loclx.io")

_URL_IN = re.compile(r"(?i)\b(?:https?|wss?|tcp|ftp)://[^\s\"'<>\\]{3,300}")
_IPV4_IN = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?::(\d{2,5}))?(?![\d.])")
_HOST_IN = re.compile(r"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|io|co|xyz|top|ru|cn|tk|ml|ga|cf|gq|pw|cc|me|site|online|club|live|app|dev|shop|store|vip|icu|cyou|buzz|link|click|work|fun|space|website|tech|pro|ir|in|ae|uk|de|fr|es|it|br|mx|tr|ua|kz|vn|id|pk|bd|eg|sa|ng|za|ke|hk|tw|kr|jp|sg|my|th|ph|nl|pl|cz|ro|hu|ws|su|to|gg|ly|sh)\b)")


_URL_HOST = re.compile(r"(?i)\b(?:https?|wss?|tcp|ftp)://(?:[^/@\s]*@)?([a-z0-9.-]+)")
_HOST_ONLY = re.compile(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.?$")
# first labels of Java/Kotlin package names, which look like host names in DEX strings
_PKG_FIRST = {"com", "org", "net", "io", "android", "androidx", "java", "javax", "kotlin", "kotlinx", "dalvik",
              "edu", "gov", "sun", "junit", "okhttp3", "okio", "retrofit2", "dagger", "rx", "lombok"}


def _public_ip(s: str) -> bool:
    try:
        a = ipaddress.ip_address(s)
        return a.is_global and not a.is_multicast
    except ValueError:
        return False


class ApkReport:
    def __init__(self, path: str):
        self.path = path
        self.size = 0
        self.sha256 = self.sha1 = self.md5 = ""
        self.manifest: Optional[Manifest] = None
        self.label: Optional[str] = None
        self.signers: List[Dict[str, object]] = []
        self.schemes: List[str] = []
        self.native_libs: List[str] = []
        self.packers: Set[str] = set()
        self.dex_count = 0
        self.dex_hashes: List[str] = []
        self.string_count = 0
        self.urls: List[str] = []
        self.ips: List[str] = []
        self.hosts: List[str] = []
        self.signals: List[Tuple[int, str, str, List[str]]] = []  # (points, code, text, attack)
        self.families: List[Tuple[str, str, str]] = []  # (rule, severity, title)
        self.anomalies: List[str] = []
        self.embedded_payloads: List[str] = []
        self.errors: List[str] = []

    def add(self, points: int, code: str, text: str, attack: Optional[List[str]] = None):
        if not any(c == code for _, c, _, _ in self.signals):
            self.signals.append((points, code, text, list(attack or [])))

    def score(self) -> int:
        return sum(p for p, _, _, _ in self.signals)


_DEBUG_SUBJECT = {("CN", "Android Debug"), ("O", "Android")}
_AOSP_TEST_SUBJECT = {("CN", "Android"), ("O", "Android"), ("OU", "Android"), ("L", "Mountain View"),
                      ("emailAddress", "android@android.com")}


def analyze_apk(path: str, max_dex_bytes: int = 96 * MiB) -> ApkReport:
    rep = ApkReport(path)
    h256, h1, h5 = hashlib.sha256(), sha1_ident(), md5_ident()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(MiB)
            if not chunk:
                break
            rep.size += len(chunk)
            h256.update(chunk)
            h1.update(chunk)
            h5.update(chunk)
    rep.sha256, rep.sha1, rep.md5 = h256.hexdigest(), h1.hexdigest(), h5.hexdigest()
    try:
        z = ApkZip(path)
    except ApkError as e:
        rep.errors.append(str(e))
        rep.add(15, "zip_unreadable", "APK is not a readable zip archive (%s)" % sanitize(str(e), 120), ["T1406"])
        return rep
    with z:
        names = z.names()
        nameset = set(names)
        # manifest ---------------------------------------------------------
        raw = z.read("AndroidManifest.xml", 8 * MiB)
        if raw is None:
            rep.errors.append("no AndroidManifest.xml")
        else:
            notes: List[str] = []
            try:
                rep.manifest = manifest_from_tree(parse_axml(raw, notes))
                rep.manifest.anomalies.extend(notes)
            except (ApkError, struct.error, IndexError) as e:
                rep.errors.append("manifest: %s" % e)
                rep.add(15, "manifest_unparsable", "binary manifest could not be parsed (malformed on purpose?)", ["T1406"])
        # label --------------------------------------------------------------
        m = rep.manifest
        if m is not None:
            if isinstance(m.label, str):
                rep.label = m.label
            elif isinstance(m.label, tuple) and m.label[0] == "@ref":
                arsc = z.read("resources.arsc", 64 * MiB)
                if arsc:
                    rep.label = arsc_resolve_string(arsc, m.label[1])
        # signers ------------------------------------------------------------
        certs: Dict[str, List[bytes]] = {}
        try:
            certs = signing_block_certs(path)
        except (ApkError, struct.error, OSError) as e:
            rep.errors.append("signing block: %s" % e)
        v1 = v1_certs(z)
        if v1:
            certs["v1"] = v1
        rep.schemes = sorted(certs)
        seen: Set[str] = set()
        for scheme in ("v3.1", "v3", "v2", "v1"):
            for c in certs.get(scheme, []):
                try:
                    info = der.parse_certificate(c)
                except der.DerError as e:
                    rep.errors.append("certificate (%s): %s" % (scheme, e))
                    continue
                if info["sha256"] in seen:
                    for prev in rep.signers:
                        if prev["sha256"] == info["sha256"] and scheme not in prev["schemes"]:
                            prev["schemes"].append(scheme)
                    continue
                seen.add(info["sha256"])
                info["scheme"] = scheme
                info["schemes"] = [scheme]
                rep.signers.append(info)
        # native libs, packers, embedded payloads -----------------------------
        for n in names:
            if n.startswith("lib/") and n.endswith(".so"):
                base = n.rsplit("/", 1)[-1]
                rep.native_libs.append(n)
                stem = re.sub(r"(_x86|_x64|_a64|_arm|-x86|-arm64|-arm)?\.so$", "", base)
                stem = re.sub(r"-[\w.]+$", "", stem) if stem.startswith(("libshella", "libshellx")) else stem
                for k, v in PACKER_LIBS.items():
                    if stem == k:
                        rep.packers.add(v)
        dex_names = sorted((n for n in names if re.match(r"^classes\d*\.dex$", n)),
                           key=lambda x: (len(x), x))
        for n in names:
            if n.startswith(("assets/", "res/raw/")) and not n.endswith("/"):
                info = z.entries[n]
                if info.file_size < 64:
                    continue
                head = z.read(n, 4096) or b""
                if head[:4] == b"dex\n":
                    rep.embedded_payloads.append("%s (DEX bytecode)" % n)
                elif head[:4] == b"PK\x03\x04" and b"AndroidManifest.xml" in head[:200]:
                    rep.embedded_payloads.append("%s (APK)" % n)
                elif head[:4] == b"\x7fELF":
                    rep.embedded_payloads.append("%s (ELF executable)" % n)
        # dex strings -------------------------------------------------------
        strings: Set[str] = set()
        budget = max_dex_bytes
        for n in dex_names:
            data = z.read(n, budget)
            if not data:
                continue
            budget -= len(data)
            rep.dex_count += 1
            rep.dex_hashes.append(hashlib.sha256(data).hexdigest())
            try:
                strings.update(dex_strings(data))
            except ApkError as e:
                rep.errors.append("%s: %s" % (n, e))
            if budget <= 0:
                rep.errors.append("DEX read budget used up; later DEX files not read")
                break
        rep.string_count = len(strings)
        rep.anomalies = list(z.anomalies)
        _heuristics(rep, strings, nameset, z)
    return rep


def _has(strings: Set[str], *needles: str) -> bool:
    return any(n in strings for n in needles)


def _contains(strings: Set[str], needle: str, limit: int = 1) -> bool:
    found = 0
    for s in strings:
        if needle in s:
            found += 1
            if found >= limit:
                return True
    return False


def _heuristics(rep: ApkReport, strings: Set[str], names: Set[str], z: ApkZip) -> None:
    m = rep.manifest
    for rule, sev, title, test in FAMILY_MARKERS:
        try:
            if test(strings, names):
                rep.families.append((rule, sev, title))
        except Exception:
            pass
    perms = set(m.permissions) if m else set()
    caps = m.capabilities() if m else {}
    P = "android.permission."
    if m is not None and m.split:
        m = None  # a configuration/feature split: no app components to judge
    if m is not None:
        if not m.launcher_components():
            rep.add(20, "no_launcher", "no launcher activity in the manifest (no app icon)", ["T1628.001"])
        if "accessibility" in caps:
            rep.add(20, "accessibility", "declares an accessibility service (can read the screen and act for the user)", ["T1417.002"])
        if "notification_listener" in caps:
            rep.add(10, "notif_listener", "declares a notification listener (can read notifications, including OTP codes)", ["T1517"])
        if "device_admin" in caps:
            rep.add(15, "device_admin", "declares a device administrator receiver", ["T1626.001"])
        if "boot" in caps:
            rep.add(5, "boot", "starts at boot (boot-completed receiver)", ["T1624.001"])
        if "sms_receiver" in caps:
            pr = m.sms_priority()
            rep.add(15 if pr >= 999 else 10, "sms_receiver",
                    "receives incoming SMS%s" % (" with very high priority %d (intercepts before the SMS app)" % pr if pr >= 999 else ""), ["T1582"])
        if "call_receiver" in caps:
            rep.add(5, "call_receiver", "watches phone calls (outgoing call / phone state receiver)")
        if "input_method" in caps:
            rep.add(10, "ime", "is a keyboard (input method): sees everything typed", ["T1417.001"])
        if "vpn" in caps:
            rep.add(5, "vpn", "provides a VPN service (sees network traffic)", ["T1638"])
        if "autofill" in caps:
            rep.add(5, "autofill", "provides an autofill service (sees credentials it fills)")
        if isinstance(m.target_sdk, int) and m.target_sdk < 23:
            rep.add(8, "old_target", "targets Android SDK %d (<23): all permissions granted at install, no runtime prompts" % m.target_sdk)
        if m.debuggable:
            rep.add(5, "debuggable", "manifest marks the app debuggable (development build)")
        if m.shared_user_id == "android.uid.system":
            rep.add(10, "system_uid", "requests the system user id (android.uid.system): needs the platform key")
        if m.anomalies:
            rep.add(10, "manifest_anomaly", "binary manifest anomalies: " + "; ".join(sanitize(a, 80) for a in m.anomalies[:3]), ["T1406"])
    if P + "SYSTEM_ALERT_WINDOW" in perms:
        rep.add(8, "overlay", "can draw over other apps (overlay attacks on login screens)", ["T1417.002"])
    if P + "REQUEST_INSTALL_PACKAGES" in perms or P + "INSTALL_PACKAGES" in perms:
        rep.add(8, "installer", "can install other apps (dropper capability)", ["T1407"])
    if perms & {P + "READ_SMS", P + "RECEIVE_SMS", P + "SEND_SMS"}:
        rep.add(10, "sms_perm", "SMS permissions (read/receive/send)", ["T1636.004", "T1582"])
    if perms & {P + "READ_CALL_LOG", P + "PROCESS_OUTGOING_CALLS"}:
        rep.add(8, "calllog_perm", "call log / outgoing call permissions", ["T1636.002"])
    if P + "RECORD_AUDIO" in perms:
        rep.add(5, "mic_perm", "microphone permission", ["T1429"])
    if P + "ACCESS_BACKGROUND_LOCATION" in perms:
        rep.add(8, "bg_location", "background location permission", ["T1430"])
    if P + "READ_CONTACTS" in perms:
        rep.add(3, "contacts_perm", "contacts permission", ["T1636.003"])
    if P + "QUERY_ALL_PACKAGES" in perms:
        rep.add(3, "query_all", "can list all installed apps", ["T1418"])
    spy_groups = [
        perms & {P + "READ_SMS", P + "RECEIVE_SMS"}, perms & {P + "READ_CALL_LOG"}, perms & {P + "READ_CONTACTS"},
        perms & {P + "RECORD_AUDIO"}, perms & {P + "CAMERA"}, perms & {P + "ACCESS_FINE_LOCATION", P + "ACCESS_BACKGROUND_LOCATION"},
        perms & {P + "READ_EXTERNAL_STORAGE", P + "MANAGE_EXTERNAL_STORAGE", P + "READ_MEDIA_IMAGES"},
        perms & {P + "GET_ACCOUNTS", P + "READ_PHONE_STATE"},
    ]
    n_spy = sum(1 for g in spy_groups if g)
    if n_spy >= 6:
        rep.add(15, "spy_combo", "requests %d of 8 surveillance permission groups (SMS, calls, contacts, mic, camera, location, files, accounts)" % n_spy)
    if P + "WRITE_SECURE_SETTINGS" in perms:
        rep.add(8, "write_secure_settings", "requests WRITE_SECURE_SETTINGS (only grantable over ADB/root; lets an app switch on its own accessibility service)")
    if P + "BIND_DEVICE_ADMIN" in perms:
        rep.add(5, "bind_admin_perm", "requests BIND_DEVICE_ADMIN as a permission (only the system may hold it)")
    # code strings -------------------------------------------------------------
    S = strings
    if _has(S, "Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;", "Ldalvik/system/BaseDexClassLoader;"):
        rep.add(10, "dyn_code", "loads code at runtime (DexClassLoader / InMemoryDexClassLoader)", ["T1407"])
    shellish = _has(S, "/system/bin/sh", "/system/xbin/su", "/system/bin/su", "/sbin/su")
    if _has(S, "Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;") and (_has(S, "su") or shellish):
        rep.add(10, "shell_exec", "runs shell commands (Runtime.exec/ProcessBuilder with sh or su)", ["T1623.001"])
    if _has(S, "Ljava/net/ServerSocket;", "Ljava/nio/channels/ServerSocketChannel;"):
        rep.add(8, "server_socket", "can open a listening network socket (inbound connections)", ["T1509"])
    if _has(S, "Landroid/media/projection/MediaProjectionManager;", "Landroid/media/projection/MediaProjection;"):
        rep.add(8, "screen_capture", "can capture the screen (MediaProjection)", ["T1513"])
    if "accessibility" in caps and _has(S, "dispatchGesture", "performGlobalAction"):
        rep.add(10, "a11y_control", "accessibility service performs gestures / global actions (remote control of the UI)", ["T1417.002"])
    if _has(S, "setComponentEnabledSetting") and "no_launcher" not in [c for _, c, _, _ in rep.signals]:
        rep.add(5, "icon_toggle", "can enable/disable its own components at runtime (used to hide the icon)", ["T1628.001"])
    if _has(S, "Landroid/app/admin/DevicePolicyManager;") and _has(S, "wipeData", "resetPassword", "lockNow"):
        rep.add(8, "admin_actions", "calls device-admin actions (lock / wipe / reset password)", ["T1626.001"])
    if _contains(S, "settings put secure enabled_accessibility_services") or (
            _contains(S, "settings put secure") and _contains(S, "enabled_accessibility_services")):
        rep.add(25, "self_a11y", "contains a shell command that turns on accessibility services without the user", ["T1626.001"])
    if _contains(S, "pm hide ") or _contains(S, "pm disable "):
        rep.add(10, "pm_hide", "contains 'pm hide'/'pm disable' shell commands")
    if _contains(S, "api.telegram.org/bot"):
        rep.add(15, "telegram_bot", "talks to the Telegram Bot API (common exfiltration/C2 channel for Android RATs)", ["T1437.001"])
    if _contains(S, "discord.com/api/webhooks/") or _contains(S, "discordapp.com/api/webhooks/"):
        rep.add(15, "discord_webhook", "contains a Discord webhook URL (common exfiltration channel)", ["T1437.001"])
    if _contains(S, "pastebin.com/raw/"):
        rep.add(8, "pastebin_raw", "reads pastebin raw links (dead-drop for C2 addresses)")
    if _has(S, "goldfish", "ranchu") or _contains(S, "ro.kernel.qemu") or _contains(S, "/dev/qemu_pipe"):
        rep.add(5, "emu_check", "checks whether it runs in an emulator (sandbox evasion)", ["T1633.001"])
    if _has(S, "isDebuggerConnected") and _contains(S, "TracerPid"):
        rep.add(3, "anti_debug", "anti-debugging checks", ["T1633.001"])
    if _contains(S, "frida") and _contains(S, "27042"):
        rep.add(3, "anti_frida", "looks for Frida (anti-instrumentation; banking apps do this too)")
    if _has(S, "Landroid/content/ClipboardManager;") and _has(S, "getPrimaryClip"):
        rep.add(3, "clipboard", "reads the clipboard", ["T1414"])
    # packers, payloads, signing, zip tricks ---------------------------------
    if rep.packers:
        rep.add(10, "packer", "packed/protected with " + ", ".join(sorted(rep.packers)), ["T1406.002"])
    if rep.embedded_payloads:
        rep.add(20, "embedded_payload", "carries embedded code: " + "; ".join(sanitize(p, 80) for p in rep.embedded_payloads[:3]), ["T1407"])
    if rep.anomalies:
        rep.add(10, "zip_anomaly", "zip structure anomalies: " + "; ".join(sanitize(a, 90) for a in rep.anomalies[:3]), ["T1406"])
    if not rep.signers:
        rep.add(10, "unsigned", "no readable signer certificate (unsigned or malformed signature)")
    for s in rep.signers:
        attrs = set(tuple(x) for x in s.get("subject_attrs", []))
        if _DEBUG_SUBJECT <= attrs:
            rep.add(10, "debug_cert", "signed with an Android debug certificate (development or repackaged build)")
        elif _AOSP_TEST_SUBJECT <= attrs:
            rep.add(15, "aosp_test_cert", "signed with a public AOSP test certificate (anyone can sign with it)")
    # embedded network indicators -----------------------------------------------
    urls: List[str] = []
    ips: Set[str] = set()
    hosts: Set[str] = set()
    for s in strings:
        if len(s) > 2000 or ("." not in s):
            continue
        for mm in _URL_IN.finditer(s):
            urls.append(mm.group(0))
        for mm in _IPV4_IN.finditer(s):
            if _public_ip(mm.group(1)):
                ips.add(mm.group(1) + (":" + mm.group(2) if mm.group(2) else ""))
        cands = [m2.group(1) for m2 in _URL_HOST.finditer(s)]
        if len(s) <= 253 and _HOST_ONLY.match(s):
            cands.append(s)
        for h in cands:
            h = h.lower().rstrip(".")
            if _HOST_IN.fullmatch(h) and h.split(".", 1)[0] not in _PKG_FIRST:
                hosts.add(h)
    rep.urls = sorted(set(urls))[:500]
    rep.ips = sorted(ips)[:200]
    rep.hosts = sorted(hosts)[:2000]
    ip_urls = [u for u in rep.urls if re.match(r"(?i)^[a-z]+://(?:\d{1,3}\.){3}\d{1,3}", u)
               and _public_ip(re.match(r"(?i)^[a-z]+://((?:\d{1,3}\.){3}\d{1,3})", u).group(1))]
    if ip_urls:
        rep.add(10, "ip_url", "hard-coded URL(s) to a raw public IP address: " + ", ".join(sanitize(u, 60) for u in ip_urls[:3]))
    ddns = sorted({h for h in rep.hosts if h.endswith(DDNS_SUFFIXES)})
    if ddns:
        rep.add(10, "ddns", "dynamic-DNS / tunnel host(s) (typical for RAT C2): " + ", ".join(ddns[:3]))


def report_to_dict(rep: ApkReport) -> Dict[str, object]:
    """JSON-ready summary of an ApkReport (lists are capped; device text is sanitized)."""
    m = rep.manifest
    d: Dict[str, object] = {
        "path": rep.path, "size": rep.size, "sha256": rep.sha256, "sha1": rep.sha1, "md5": rep.md5,
        "label": sanitize(rep.label, 200) if rep.label else "",
        "schemes": rep.schemes,
        "signers": [{k: (sanitize(v, 400) if isinstance(v, str) else v) for k, v in s.items() if k != "subject_attrs"}
                    for s in rep.signers],
        "native_libs": rep.native_libs[:100], "native_lib_count": len(rep.native_libs),
        "packers": sorted(rep.packers), "dex_count": rep.dex_count, "dex_sha256": rep.dex_hashes,
        "string_count": rep.string_count,
        "urls": [sanitize(u, 300) for u in rep.urls[:100]], "ips": rep.ips[:100],
        "hosts": [sanitize(h, 253) for h in rep.hosts[:200]],
        "embedded_payloads": [sanitize(x, 300) for x in rep.embedded_payloads[:50]],
        "anomalies": [sanitize(x, 300) for x in rep.anomalies],
        "families": [{"rule": r, "severity": s, "title": t} for r, s, t in rep.families],
        "signals": [{"points": p, "code": c, "text": t, "attack": a} for p, c, t, a in sorted(rep.signals, key=lambda x: -x[0])],
        "score": rep.score(),
        "errors": [sanitize(e, 300) for e in rep.errors],
    }
    if m is not None:
        d["manifest"] = {
            "package": sanitize(m.package, 200), "split": sanitize(m.split, 200),
            "version_code": m.version_code if isinstance(m.version_code, int) else sanitize(m.version_code, 40),
            "version_name": sanitize(m.version_name, 100),
            "min_sdk": m.min_sdk if isinstance(m.min_sdk, int) else None,
            "target_sdk": m.target_sdk if isinstance(m.target_sdk, int) else None,
            "shared_user_id": sanitize(m.shared_user_id, 200), "debuggable": m.debuggable,
            "permissions": [sanitize(x, 200) for x in m.permissions],
            "capabilities": {k: [sanitize(x, 200) for x in v] for k, v in m.capabilities().items()},
            "launcher": [sanitize(c.name, 200) for c in m.launcher_components()],
            "components": {k: sum(1 for c in m.components if c.kind == k)
                           for k in ("activity", "activity-alias", "service", "receiver", "provider")},
            "anomalies": [sanitize(x, 300) for x in m.anomalies],
        }
    return d
