"""Indicator loading (STIX2 bundles and plain-text lists) and matching.

The matcher is deliberately conservative:
  * a domain indicator matches that host and its subdomains (as MVT does), never a parent;
  * a URL indicator matches the same URL, or a longer URL that starts with it at a path,
    query or fragment boundary;
  * IPs, hashes, app ids, process names, file paths and e-mail addresses match exactly
    (app ids, hashes, domains and e-mail addresses without regard to case).
A small list of shared hosting/service domains is never matched as a bare domain, because a
feed that lists one would otherwise flag ordinary traffic.
"""
from __future__ import annotations

import io
import ipaddress
import json
import os
import re
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .util import MiB, looks_text, sanitize

KINDS = ("domain", "url", "ip", "sha256", "sha1", "md5", "app_id", "process", "file_name", "file_path",
         "email", "profile_id", "android_property", "cert_sha256", "cert_sha1")

_KEYMAP = {
    "domain-name:value": "domain",
    "url:value": "url",
    "ipv4-addr:value": "ip",
    "ipv6-addr:value": "ip",
    "file:hashes.sha-256": "sha256",
    "file:hashes.sha256": "sha256",
    "file:hashes.sha-1": "sha1",
    "file:hashes.sha1": "sha1",
    "file:hashes.md5": "md5",
    "app:id": "app_id",
    "process:name": "process",
    "file:name": "file_name",
    "file:path": "file_path",
    "email-addr:value": "email",
    "configuration-profile:id": "profile_id",
    "android-property:name": "android_property",
    "x509-certificate:hashes.sha-256": "cert_sha256",
    "x509-certificate:hashes.sha256": "cert_sha256",
    "x509-certificate:hashes.sha-1": "cert_sha1",
    "x509-certificate:hashes.sha1": "cert_sha1",
}

# Hosts that unrelated sites share: a feed that lists one as a bare domain would flag
# everyday traffic, so such values are ignored for domain matching (subdomains still count).
SHARED_HOSTS = {
    "github.com", "raw.githubusercontent.com", "githubusercontent.com", "gist.github.com", "github.io",
    "dropbox.com", "dl.dropboxusercontent.com", "mediafire.com", "drive.google.com", "docs.google.com",
    "google.com", "www.google.com", "googleapis.com", "gstatic.com", "play.google.com", "youtube.com",
    "youtu.be", "t.me", "telegram.org", "telegram.me", "facebook.com", "fbcdn.net", "x.com",
    "twitter.com", "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "amazonaws.com", "s3.amazonaws.com",
    "cloudfront.net", "workers.dev", "pages.dev", "web.app", "firebaseapp.com", "firebaseio.com",
    "firebasedatabase.app", "herokuapp.com", "vercel.app", "netlify.app", "blogspot.com", "weebly.com",
    "wixsite.com", "sites.google.com", "discord.com", "discordapp.com", "cdn.discordapp.com",
    "pastebin.com", "ipfs.io", "apple.com", "icloud.com", "microsoft.com", "windows.net",
    "azurewebsites.net", "cloudflare.com", "akamaihd.net", "akamaized.net", "ngrok.io", "ngrok-free.app",
    "duckdns.org", "no-ip.com", "000webhostapp.com", "appspot.com", "googleusercontent.com",
    "api.telegram.org", "core.telegram.org", "web.telegram.org", "api.ipify.org", "ipinfo.io", "ip-api.com",
    "checkip.amazonaws.com", "ifconfig.me", "icanhazip.com", "ipv4.icanhazip.com",
}

_CMP = re.compile(r"([A-Za-z0-9_-]+:[A-Za-z0-9_.'\" -]+?)\s*=\s*'((?:[^'\\]|\\.)*)'")
_HEX = re.compile(r"^[0-9a-f]+$")
_HOST = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")
_IPV4 = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def is_shared_host(host: str) -> bool:
    """A shared hosting or service domain: as a bare domain indicator it would match unrelated traffic."""
    h = host.lower().rstrip(".")
    return h in SHARED_HOSTS or (h.startswith("www.") and h[4:] in SHARED_HOSTS)


def refang(s: str) -> str:
    s = s.strip().strip("\"'").strip()
    s = re.sub(r"(?i)^hxxp", "http", s)
    for a, b in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://"), ("[@]", "@")):
        s = s.replace(a, b)
    return s


def norm_ip(s: str) -> Optional[str]:
    s = s.strip().strip("[]")
    m = _IPV4.match(s)
    if m:
        s = m.group(1)
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def url_key(u: str) -> Optional[Tuple[str, str]]:
    """(lowercase host, normalized URL without trailing slash) or None."""
    m = re.match(r"(?i)^(https?)://([^/?#\s]+)(.*)$", u.strip())
    if not m:
        return None
    netloc = m.group(2).lower()
    host = netloc.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host.split("]")[0].strip("[")
    else:
        host = host.split(":")[0]
    rest = m.group(3)
    full = "%s://%s%s" % (m.group(1).lower(), netloc, rest)
    return host, full.rstrip("/")


class IOCSet:
    def __init__(self):
        self.values: Dict[str, Dict[str, List[str]]] = {k: {} for k in KINDS}
        self.urls_by_host: Dict[str, List[str]] = defaultdict(list)
        self.sources: List[Dict[str, object]] = []
        self.ignored_shared: Set[str] = set()
        self.unsupported = 0

    # ------------------------------------------------------------- loading
    def _add(self, kind: str, value: str, ref: str) -> None:
        if kind in ("domain", "sha256", "sha1", "md5", "email", "app_id", "cert_sha256", "cert_sha1", "profile_id"):
            value = value.strip().lower()
        else:
            value = value.strip()
        if kind in ("cert_sha256", "cert_sha1"):
            value = value.replace(":", "")
        if kind == "domain":
            value = value.rstrip(".")
            if value.startswith("*."):
                value = value[2:]
            if not _HOST.match(value):
                return
            if is_shared_host(value):
                self.ignored_shared.add(value)
                return
        elif kind == "ip":
            v = norm_ip(value)
            if v is None:
                return
            value = v
        elif kind == "url":
            k = url_key(value)
            if k is None:
                return
            host, value = k
            if value not in self.values["url"]:
                self.urls_by_host[host].append(value)
        elif kind in ("sha256", "sha1", "md5", "cert_sha256", "cert_sha1"):
            want = {"sha256": 64, "sha1": 40, "md5": 32, "cert_sha256": 64, "cert_sha1": 40}[kind]
            if len(value) != want or not _HEX.match(value):
                return
        if not value:
            return
        refs = self.values[kind].setdefault(value, [])
        if ref not in refs and len(refs) < 6:
            refs.append(ref)

    def load_stix2(self, path: str) -> int:
        with open(path, "rb") as fh:
            data = json.loads(fh.read(512 * MiB).decode("utf-8", "replace"))
        objs = data.get("objects", []) if isinstance(data, dict) else []
        names: Dict[str, str] = {}
        for o in objs:
            if isinstance(o, dict) and o.get("type") in ("malware", "intrusion-set", "campaign", "threat-actor", "tool"):
                if o.get("id") and o.get("name"):
                    names[o["id"]] = str(o["name"])
        ind_to_name: Dict[str, str] = {}
        for o in objs:
            if isinstance(o, dict) and o.get("type") == "relationship":
                src, dst = o.get("source_ref", ""), o.get("target_ref", "")
                if src.startswith("indicator--") and dst in names:
                    ind_to_name.setdefault(src, names[dst])
                elif dst.startswith("indicator--") and src in names:
                    ind_to_name.setdefault(dst, names[src])
        base = os.path.basename(path)
        n = 0
        for o in objs:
            if not isinstance(o, dict) or o.get("type") != "indicator":
                continue
            pattern = str(o.get("pattern", ""))
            label = ind_to_name.get(o.get("id", "")) or str(o.get("name") or "") or base
            ref = "%s (%s)" % (label, base) if label != base else base
            found = False
            for key, val in _CMP.findall(pattern):
                k = re.sub(r"[\s'\"]", "", key).lower()
                kind = _KEYMAP.get(k)
                if kind is None:
                    continue
                val = val.replace("\\'", "'").replace("\\\\", "\\")
                self._add(kind, val, ref)
                found = True
                n += 1
            if not found:
                self.unsupported += 1
        self.sources.append({"file": base, "path": path, "indicators": n, "format": "stix2"})
        return n

    def load_text(self, path: str) -> int:
        """One indicator per line. Optional 'kind:' prefix (domain:, url:, ip:, sha256:, sha1:, md5:,
        app_id:, process:, file_path:, file_name:, email:, profile_id:, android_property:);
        otherwise the kind is guessed (URL, IP, hash by length, e-mail, domain). '#' starts a comment."""
        base = os.path.basename(path)
        n = 0
        with open(path, "rb") as fh:
            text = fh.read(256 * MiB).decode("utf-8", "replace")
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # a URL may contain '#' (fragment), so only " #" starts a comment on such a line
            if re.match(r"(?i)^(url:)?(https?|hxxps?)://", line):
                line = line.split(" #", 1)[0].strip()
            else:
                line = line.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^(" + "|".join(KINDS) + r"):(.+)$", line)
            if m:
                kind, val = m.group(1), refang(m.group(2))
            else:
                val = refang(line)
                kind = guess_kind(val)
                if kind is None:
                    continue
            before = sum(len(v) for v in self.values.values())
            self._add(kind, val, base)
            n += sum(len(v) for v in self.values.values()) - before
        self.sources.append({"file": base, "path": path, "indicators": n, "format": "text"})
        return n

    def load_any(self, path: str) -> int:
        with open(path, "rb") as fh:
            head = fh.read(4096).lstrip()
        if head.startswith(b"{"):
            return self.load_stix2(path)
        return self.load_text(path)

    def counts(self) -> Dict[str, int]:
        return {k: len(v) for k, v in self.values.items() if v}

    def total(self) -> int:
        return sum(len(v) for v in self.values.values())

    def has(self, kind: str) -> bool:
        return bool(self.values[kind])

    # ------------------------------------------------------------- matching
    def refs(self, kind: str, value: str) -> List[str]:
        return self.values[kind].get(value, [])

    def match_host(self, host: str) -> Optional[Tuple[str, List[str]]]:
        """Return (matched indicator, refs) if host or one of its parent domains is an indicator."""
        d = self.values["domain"]
        if not d or not host:
            return None
        host = host.lower().rstrip(".")
        labels = host.split(".")
        for i in range(len(labels) - 1):
            cand = ".".join(labels[i:])
            r = d.get(cand)
            if r:
                return cand, r
        return None

    def match_ip(self, s: str) -> Optional[Tuple[str, List[str]]]:
        if not self.values["ip"]:
            return None
        v = norm_ip(s)
        if v and v in self.values["ip"]:
            return v, self.values["ip"][v]
        return None

    def match_url(self, u: str) -> Optional[Tuple[str, List[str]]]:
        if not self.values["url"]:
            return None
        k = url_key(u)
        if not k:
            return None
        host, full = k
        for ioc in self.urls_by_host.get(host, ()):
            if full == ioc or (full.startswith(ioc) and full[len(ioc)] in "/?#&"):
                return ioc, self.values["url"][ioc]
        return None

    def match_hash(self, h: str) -> Optional[Tuple[str, str, List[str]]]:
        h = h.lower()
        kind = {64: "sha256", 40: "sha1", 32: "md5"}.get(len(h))
        if kind and h in self.values[kind]:
            return kind, h, self.values[kind][h]
        return None

    def match_exact(self, kind: str, value: str) -> Optional[List[str]]:
        if not value:
            return None
        if kind in ("app_id", "email", "cert_sha256", "cert_sha1", "sha256", "sha1", "md5", "profile_id"):
            value = value.lower()
        return self.values[kind].get(value)


def guess_kind(val: str) -> Optional[str]:
    v = val.strip()
    low = v.lower()
    if re.match(r"(?i)^https?://", v):
        return "url"
    if norm_ip(v):
        return "ip"
    if _HEX.match(low) and len(low) in (32, 40, 64):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(low)]
    if _EMAIL.match(v):
        return "email"
    if _HOST.match(low):
        return "domain"
    return None


def load_ioc_paths(paths: Iterable[str], errors: Optional[List[str]] = None) -> IOCSet:
    s = IOCSet()
    for p in paths:
        try:
            s.load_any(p)
        except (OSError, ValueError) as e:
            if errors is not None:
                errors.append("IOC file %s: %s" % (os.path.basename(p), sanitize(str(e), 200)))
    return s


# ======================================================================== sweep
_TOKEN = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))+")
_IPV4_FULL = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>\\^`{|}]{3,2048}")
_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")


class Hit:
    __slots__ = ("kind", "value", "refs", "where", "line", "context", "count")

    def __init__(self, kind, value, refs, where, line, context):
        self.kind, self.value, self.refs, self.where, self.line, self.context = kind, value, refs, where, line, context
        self.count = 1


class Sweeper:
    """Scans text for any loaded indicator. Hits are grouped by (kind, value, place)."""

    def __init__(self, iocs: IOCSet, budget_bytes: int = 2048 * MiB, per_file_bytes: int = 512 * MiB):
        self.iocs = iocs
        self.budget = budget_bytes
        self.per_file = per_file_bytes
        self.scanned = 0
        self.files = 0
        self.truncated: List[str] = []
        self.hits: Dict[Tuple[str, str, str], Hit] = {}
        self.want_token = iocs.has("domain") or iocs.has("ip") or iocs.has("app_id")
        self.want_url = iocs.has("url")
        self.want_hash = iocs.has("sha256") or iocs.has("sha1") or iocs.has("md5")
        self.want_email = iocs.has("email")
        self.want_ipv6 = any(":" in v for v in iocs.values["ip"])
        self.enabled = self.want_token or self.want_url or self.want_hash or self.want_email

    def exhausted(self) -> bool:
        return self.scanned >= self.budget

    def _hit(self, kind, value, refs, where, line, text):
        key = (kind, value, where)
        h = self.hits.get(key)
        if h is None:
            self.hits[key] = Hit(kind, value, refs, where, line, sanitize(text.strip(), 240))
        else:
            h.count += 1

    def scan_line(self, line: str, where: str, n: int) -> None:
        iocs = self.iocs
        if self.want_token and "." in line:
            for m in _TOKEN.finditer(line):
                tok = m.group(0)
                if _IPV4_FULL.match(tok):
                    r = iocs.match_ip(tok)
                    if r:
                        self._hit("ip", r[0], r[1], where, n, line)
                    continue
                low = tok.lower()
                r = iocs.match_host(low)
                if r:
                    self._hit("domain", r[0], r[1], where, n, line)
                if iocs.values["app_id"]:
                    a = iocs.values["app_id"].get(low)
                    if a:
                        self._hit("app_id", low, a, where, n, line)
        if self.want_url and "://" in line:
            for m in _URL_RE.finditer(line):
                u = m.group(0).rstrip(").,;]")
                r = iocs.match_url(u)
                if r:
                    self._hit("url", r[0], r[1], where, n, line)
        if self.want_hash:
            for m in _HASH_RE.finditer(line):
                r = iocs.match_hash(m.group(0))
                if r:
                    self._hit(r[0], r[1], r[2], where, n, line)
        if self.want_email and "@" in line:
            for m in _EMAIL_RE.finditer(line):
                v = m.group(0).lower()
                r = iocs.values["email"].get(v)
                if r:
                    self._hit("email", v, r, where, n, line)
        if self.want_ipv6 and ("::" in line or line.count(":") >= 5):
            for m in _IPV6_RE.finditer(line):
                r = iocs.match_ip(m.group(0))
                if r:
                    self._hit("ip", r[0], r[1], where, n, line)

    def scan_stream(self, fh: io.BufferedIOBase, where: str, binary_strings: bool = False) -> None:
        """Scan a binary stream line by line (or, for binary data, its printable runs)."""
        if not self.enabled or self.exhausted():
            return
        self.files += 1
        limit = min(self.per_file, self.budget - self.scanned)
        read = 0
        if binary_strings:
            limit = min(limit, 64 * MiB)  # printable runs of a binary file are scanned in memory
            data = fh.read(limit + 1)
            if len(data) > limit:
                self.truncated.append(where)
                data = data[:limit]
            self.scanned += len(data)
            for m in _PRINTABLE_RUN.finditer(data):
                self.scan_line(m.group(0).decode("ascii", "replace"), where, 0)
            return
        n = 0
        for raw in fh:
            n += 1
            read += len(raw)
            if read > limit:
                self.truncated.append(where)
                break
            if len(raw) > 1 * MiB:  # one huge line (minified JSON): scan in slices
                raw = raw[: 4 * MiB]
            self.scan_line(raw.decode("utf-8", "replace"), where, n)
        self.scanned += read

    def scan_file(self, path: str, where: str) -> None:
        try:
            with open(path, "rb") as fh:
                head = fh.read(8192)
                fh.seek(0)
                self.scan_stream(fh, where, binary_strings=not looks_text(head))
        except OSError:
            pass

    def scan_zip(self, path: str, where: str, skip_ext: Tuple[str, ...] = (".apk", ".ab", ".png", ".jpg", ".jpeg",
                                                                          ".gz", ".zip", ".so", ".dex", ".age")) -> int:
        import zipfile
        n = 0
        try:
            zf = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile, ValueError):
            return 0
        with zf:
            for info in zf.infolist():
                if self.exhausted():
                    break
                if info.is_dir() or info.filename.lower().endswith(skip_ext):
                    continue
                try:
                    with zf.open(info) as fh:
                        head = fh.read(8192)
                    if not looks_text(head):
                        continue
                    with zf.open(info) as fh:
                        self.scan_stream(fh, "%s!%s" % (where, info.filename))
                    n += 1
                except (OSError, RuntimeError, zipfile.BadZipFile, ValueError, EOFError, NotImplementedError):
                    continue
        return n

    def results(self) -> List[Hit]:
        return sorted(self.hits.values(), key=lambda h: (h.kind, h.value, h.where))
