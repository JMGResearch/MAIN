"""Small helpers shared by the analyzer modules. Standard library only."""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import sys
from typing import Dict, Iterator, List, Optional, Tuple

MiB = 1 << 20
DEFAULT_TEXT_LIMIT = 256 * MiB

# MD5 and SHA-1 only name files and certificates here, to match indicator lists that publish them;
# nothing relies on them for security. Saying so lets Python 3.9+ compute them in FIPS mode, where
# plain hashlib.md5() / hashlib.sha1() are refused.
if sys.version_info >= (3, 9):
    def md5_ident(data: bytes = b""):
        """hashlib MD5 object for identifying data (not for security)."""
        return hashlib.md5(data, usedforsecurity=False)  # novermin

    def sha1_ident(data: bytes = b""):
        """hashlib SHA-1 object for identifying data (not for security)."""
        return hashlib.sha1(data, usedforsecurity=False)  # novermin
else:  # Python 3.8 has no usedforsecurity flag
    md5_ident, sha1_ident = hashlib.md5, hashlib.sha1

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def sanitize(s: object, maxlen: int = 300) -> str:
    """Make device-supplied text safe to print or embed: control characters, bidi overrides and
    line separators become \\xNN / \\uNNNN escapes, and the result is truncated."""
    if s is None:
        return ""
    if isinstance(s, bytes):
        s = s.decode("utf-8", "replace")
    s = str(s)

    def esc(m):
        c = m.group(0)
        return "\\x%02x" % ord(c) if ord(c) < 0x100 else "\\u%04x" % ord(c)

    s = _CTRL.sub(esc, s)
    if maxlen and len(s) > maxlen:
        s = s[: maxlen - 3] + "..."
    return s


def read_bytes(path: str, limit: int = DEFAULT_TEXT_LIMIT) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(limit)


def read_text(path: str, limit: int = DEFAULT_TEXT_LIMIT) -> str:
    """Read at most `limit` bytes of a file as text (UTF-8, undecodable bytes replaced).
    A missing or unreadable file reads as an empty string."""
    try:
        return read_bytes(path, limit).decode("utf-8", "replace")
    except OSError:
        return ""


def looks_text(sample: bytes) -> bool:
    """Heuristic: no NUL bytes and mostly printable in the sample."""
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    bad = sum(1 for b in sample if b < 9 or 13 < b < 32)
    return bad * 20 < len(sample)


def file_looks_text(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return looks_text(fh.read(8192))
    except OSError:
        return False


def iter_lines(path: str, max_bytes: int = DEFAULT_TEXT_LIMIT) -> Iterator[Tuple[int, str]]:
    """Yield (line_number, line) for a text file, stopping after max_bytes."""
    try:
        fh = open(path, "rb")
    except OSError:
        return
    with fh:
        read = 0
        for n, raw in enumerate(fh, 1):
            read += len(raw)
            if read > max_bytes:
                return
            yield n, raw.decode("utf-8", "replace").rstrip("\r\n")


def rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root)
    except ValueError:
        return path


def walk_files(root: str, exclude_top: Tuple[str, ...] = (), max_files: int = 2_000_000) -> Iterator[str]:
    """Walk files under root without following symlinks and without leaving root.
    exclude_top: names of top-level folders to skip."""
    root = os.path.realpath(root)
    count = 0
    for d, dirs, files in os.walk(root, followlinks=False):
        if d == root and exclude_top:
            dirs[:] = [x for x in dirs if x not in exclude_top]
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            count += 1
            if count > max_files:
                return
            yield p


# ---------------------------------------------------------------- key/value parsers
_GETPROP = re.compile(r"^\[([^\]]+)\]: \[(.*)\]\s*$")


def parse_getprop(text: str) -> Dict[str, str]:
    """getprop output: [key]: [value]"""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        m = _GETPROP.match(line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def parse_settings(text: str) -> Dict[str, str]:
    """`settings list <namespace>` output: key=value (the value may contain '=')."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.rstrip("\r")
        if "=" in line and not line.startswith(" "):
            k, v = line.split("=", 1)
            if k and re.match(r"^[\w.:-]+$", k):
                out[k] = v
    return out


def parse_colon_kv(text: str) -> Dict[str, str]:
    """`Key: value` lines at the left margin (ideviceinfo, case_info.txt)."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+):\s?(.*)$", line)
        if m and m.group(1) not in out:
            out[m.group(1)] = m.group(2).strip()
    return out


def parse_case_info(case: str) -> Dict[str, str]:
    return parse_colon_kv(read_text(os.path.join(case, "case_info.txt"), 4 * MiB))


# ---------------------------------------------------------------- time
def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: Optional[dt.datetime]) -> str:
    if t is None:
        return ""
    if t.tzinfo is None:
        return t.strftime("%Y-%m-%dT%H:%M:%S")
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(s: str) -> Optional[dt.datetime]:
    """Parse 2026-12-18T10:00:00Z (the form the scripts write)."""
    s = (s or "").strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            pass
    return None


class DeviceClock:
    """Converts device-local timestamps to UTC.

    Prefers the IANA zone (persist.sys.timezone / TimeZone) through zoneinfo, which gets
    daylight-saving changes right for old timestamps; otherwise uses the UTC offset the device
    reported at acquisition time (correct only for timestamps in the same DST period)."""

    def __init__(self, tzname: str = "", offset: str = ""):
        self.tz = None
        self.how = "unknown (timestamps left in device local time)"
        if tzname:
            try:
                from zoneinfo import ZoneInfo  # novermin (Python 3.9+; 3.8 falls back to the offset)

                self.tz = ZoneInfo(tzname)
                self.how = "zone %s" % tzname
            except Exception:
                self.tz = None
        if self.tz is None:
            m = re.match(r"^([+-])(\d\d):?(\d\d)$", (offset or "").strip())
            if m:
                delta = dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
                if m.group(1) == "-":
                    delta = -delta
                self.tz = dt.timezone(delta)
                self.how = "fixed offset %s (from the device at acquisition)" % offset.strip()

    def to_utc(self, naive: dt.datetime) -> Tuple[dt.datetime, bool]:
        """Return (time, converted). If no zone is known the naive time is returned unchanged."""
        if naive.tzinfo is not None:
            return naive.astimezone(dt.timezone.utc), True
        if self.tz is None:
            return naive, False
        return naive.replace(tzinfo=self.tz).astimezone(dt.timezone.utc), True


_LOCAL_TS = re.compile(r"(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?")


def parse_local_ts(s: str) -> Optional[dt.datetime]:
    m = _LOCAL_TS.search(s or "")
    if not m:
        return None
    try:
        y, mo, d, h, mi, se = (int(m.group(i)) for i in range(1, 7))
        us = int((m.group(7) or "0").ljust(6, "0"))
        return dt.datetime(y, mo, d, h, mi, se, us)
    except ValueError:
        return None


def csv_cell(v: object) -> object:
    """Device text can start with = + - @ and be run as a formula when a CSV is opened in a
    spreadsheet; such cells get a leading apostrophe (shown as text, the value stays readable)."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def csv_row(values) -> List[object]:
    return [csv_cell(v) for v in values]


def human_bytes(n: int) -> str:
    f = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if f < 1024 or unit == "TiB":
            return ("%d %s" % (f, unit)) if unit == "B" else ("%.1f %s" % (f, unit))
        f /= 1024
    return "%d B" % n


def first_existing(case: str, *names: str) -> Optional[str]:
    for n in names:
        p = os.path.join(case, n)
        if os.path.isfile(p):
            return p
    return None


def uniq(seq) -> List:
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
