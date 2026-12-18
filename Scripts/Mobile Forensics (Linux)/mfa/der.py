"""Minimal DER/BER reader: enough X.509 to show who signed an APK, and enough PKCS#7 to pull
the certificates out of a JAR (v1) signature. Read-only; every length is bounds-checked."""
from __future__ import annotations

import datetime as dt
import hashlib
from typing import Dict, List, Optional, Tuple

from .util import md5_ident, sha1_ident


class DerError(ValueError):
    pass


def read_tlv(buf: bytes, off: int, end: Optional[int] = None, depth: int = 0) -> Tuple[int, int, int, int]:
    """Return (first tag byte, value start, value end, next offset). Supports BER indefinite
    lengths for constructed values."""
    end = len(buf) if end is None else end
    if depth > 64:
        raise DerError("nesting too deep")
    if off + 2 > end:
        raise DerError("truncated TLV at %d" % off)
    tag = buf[off]
    off += 1
    if tag & 0x1F == 0x1F:  # high-tag-number form
        for _ in range(5):
            if off >= end:
                raise DerError("truncated tag")
            b = buf[off]
            off += 1
            if not b & 0x80:
                break
        else:
            raise DerError("tag too long")
    if off >= end:
        raise DerError("truncated length")
    first = buf[off]
    off += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        if not tag & 0x20:
            raise DerError("indefinite length on a primitive value")
        start = off
        while True:
            if off + 2 > end:
                raise DerError("unterminated indefinite length")
            if buf[off] == 0 and buf[off + 1] == 0:
                return tag, start, off, off + 2
            _, _, _, off = read_tlv(buf, off, end, depth + 1)
    else:
        n = first & 0x7F
        if n > 4 or off + n > end:
            raise DerError("bad length")
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    if off + length > end:
        raise DerError("value overruns its container")
    return tag, off, off + length, off + length


def children(buf: bytes, start: int, end: int, depth: int = 0) -> List[Tuple[int, int, int, int]]:
    """Return [(tag, value_start, value_end, tlv_start)] for the TLVs in buf[start:end]."""
    out = []
    off = start
    while off < end:
        if off + 2 <= end and buf[off] == 0 and buf[off + 1] == 0:
            break  # end-of-contents of an enclosing indefinite-length value
        tag, vs, ve, nxt = read_tlv(buf, off, end, depth)
        out.append((tag, vs, ve, off))
        off = nxt
        if len(out) > 100000:
            raise DerError("too many elements")
    return out


def decode_oid(b: bytes) -> str:
    vals = []
    v = 0
    for byte in b:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            vals.append(v)
            v = 0
    if not vals:
        return ""
    f = vals[0]
    head = [0, f] if f < 40 else ([1, f - 40] if f < 80 else [2, f - 80])
    return ".".join(str(x) for x in head + vals[1:])


OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L",
    "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
    "2.5.4.42": "GN", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
}


def _string(tag: int, raw: bytes) -> str:
    t = tag & 0x1F
    try:
        if t == 0x1E:
            return raw.decode("utf-16-be", "replace")
        if t == 0x1C:
            return raw.decode("utf-32-be", "replace")
        if t == 0x14:
            return raw.decode("latin-1")
        return raw.decode("utf-8", "replace")
    except Exception:
        return raw.hex()


def _name(buf: bytes, vs: int, ve: int) -> Tuple[str, List[Tuple[str, str]]]:
    attrs: List[Tuple[str, str]] = []
    for tag, rs, re_, _ in children(buf, vs, ve):
        if tag != 0x31:
            continue
        for tag2, as_, ae, _ in children(buf, rs, re_):
            if tag2 != 0x30:
                continue
            parts = children(buf, as_, ae)
            if len(parts) < 2 or parts[0][0] != 0x06:
                continue
            oid = decode_oid(buf[parts[0][1]:parts[0][2]])
            val = _string(parts[1][0], buf[parts[1][1]:parts[1][2]])
            attrs.append((OID_NAMES.get(oid, oid), val))
    # RFC 4514 order (most specific first), as openssl -nameopt RFC2253 and Java print it
    text = ", ".join("%s=%s" % (k, _escape_rdn(v)) for k, v in reversed(attrs))
    return text, attrs


def _escape_rdn(v: str) -> str:
    """RFC 4514 escaping, so 'O=Example\\, Inc.' cannot be read as two attributes."""
    out = []
    for i, c in enumerate(v):
        if c in ',+"\\<>;' or (c == "#" and i == 0) or (c == " " and (i == 0 or i == len(v) - 1)):
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def _time(tag: int, raw: bytes) -> str:
    s = raw.decode("ascii", "replace")
    try:
        if tag == 0x17:
            t = dt.datetime.strptime(s, "%y%m%d%H%M%SZ")
        else:
            t = dt.datetime.strptime(s, "%Y%m%d%H%M%SZ")
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return s


def parse_certificate(der: bytes) -> Dict[str, object]:
    """Subject, issuer, validity, serial and fingerprints of one X.509 certificate."""
    info: Dict[str, object] = {
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": sha1_ident(der).hexdigest(),
        "md5": md5_ident(der).hexdigest(),
    }
    tag, vs, ve, _ = read_tlv(der, 0)
    if tag != 0x30:
        raise DerError("certificate is not a SEQUENCE")
    top = children(der, vs, ve)
    if not top or top[0][0] != 0x30:
        raise DerError("no tbsCertificate")
    tbs = children(der, top[0][1], top[0][2])
    i = 0
    if tbs and tbs[0][0] == 0xA0:  # [0] version
        i = 1
    if len(tbs) < i + 6:
        raise DerError("short tbsCertificate")
    serial = der[tbs[i][1]:tbs[i][2]]
    info["serial"] = (serial.lstrip(b"\x00") or b"\x00").hex()  # drop DER sign padding, as keytool/openssl show it
    issuer_text, issuer_attrs = _name(der, tbs[i + 2][1], tbs[i + 2][2])
    validity = children(der, tbs[i + 3][1], tbs[i + 3][2])
    subject_text, subject_attrs = _name(der, tbs[i + 4][1], tbs[i + 4][2])
    info["issuer"] = issuer_text
    info["subject"] = subject_text
    info["subject_attrs"] = subject_attrs
    info["self_signed"] = issuer_text == subject_text
    if len(validity) >= 2:
        info["not_before"] = _time(validity[0][0], der[validity[0][1]:validity[0][2]])
        info["not_after"] = _time(validity[1][0], der[validity[1][1]:validity[1][2]])
    return info


def pkcs7_certificates(blob: bytes) -> List[bytes]:
    """Certificates carried in a PKCS#7 / CMS SignedData blob (META-INF/*.RSA|DSA|EC)."""
    tag, vs, ve, _ = read_tlv(blob, 0)
    if tag != 0x30:
        raise DerError("ContentInfo is not a SEQUENCE")
    ci = children(blob, vs, ve)
    if len(ci) < 2 or ci[0][0] != 0x06 or decode_oid(blob[ci[0][1]:ci[0][2]]) != "1.2.840.113549.1.7.2":
        raise DerError("not SignedData")
    if ci[1][0] != 0xA0:
        raise DerError("no [0] content")
    inner = children(blob, ci[1][1], ci[1][2])
    if not inner or inner[0][0] != 0x30:
        raise DerError("SignedData is not a SEQUENCE")
    sd = children(blob, inner[0][1], inner[0][2])
    certs: List[bytes] = []
    for tag, cvs, cve, _ in sd:
        if tag == 0xA0:  # [0] IMPLICIT certificates
            for t2, _s2, _e2, start2 in children(blob, cvs, cve):
                if t2 == 0x30:
                    nxt = read_tlv(blob, start2, cve)[3]  # whole TLV, also for BER indefinite lengths
                    certs.append(blob[start2:nxt])
            break
    return certs
