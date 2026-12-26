"""Independent check of a finalized case folder: SHA256SUMS entries, files missing from it, and
the manifest anchor (<case>.manifest.sha256) saved next to the folder."""
from __future__ import annotations

import hashlib
import os
import re
from typing import Dict, List

from .util import sanitize


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def verify_case(case: str, progress=None) -> Dict[str, object]:
    case = os.path.realpath(case)
    res: Dict[str, object] = {"case": case, "ok": False, "checked": 0, "mismatched": [], "missing": [], "unlisted": [],
                              "anchor": "not found", "errors": []}
    sums = os.path.join(case, "SHA256SUMS")
    if not os.path.isfile(sums):
        res["errors"].append("SHA256SUMS not found (case not finalized?)")
        return res
    listed = set()
    with open(sums, "r", encoding="utf-8", errors="surrogateescape") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            m = re.match(r"^(\\?)([0-9a-f]{64}) [ *](.+)$", line)
            if not m:
                if line.strip():
                    res["errors"].append("line %d of SHA256SUMS is not a checksum line" % n)
                continue
            digest, name = m.group(2), m.group(3)
            if m.group(1):      # sha256sum marks lines with escaped names this way
                name = re.sub(r"\\(.)", lambda x: {"n": "\n", "r": "\r"}.get(x.group(1), x.group(1)), name)
            rel = os.path.normpath(name)
            if rel.startswith("..") or os.path.isabs(rel):
                res["errors"].append("line %d names a path outside the case: %s" % (n, sanitize(name, 200)))
                continue
            listed.add(rel)
            path = os.path.join(case, rel)
            if not os.path.isfile(path) or os.path.islink(path):
                res["missing"].append(rel)
                continue
            res["checked"] += 1
            if progress and res["checked"] % 500 == 0:
                progress(res["checked"])
            try:
                if _sha256(path) != digest:
                    res["mismatched"].append(rel)
            except OSError as e:
                res["errors"].append("%s: %s" % (rel, e))
    for d, _dirs, files in os.walk(case):
        for fn in files:
            rel = os.path.normpath(os.path.relpath(os.path.join(d, fn), case))
            if rel != "SHA256SUMS" and rel not in listed:
                res["unlisted"].append(rel)
    anchor = case + ".manifest.sha256"
    own = _sha256(sums)
    if os.path.isfile(anchor):
        with open(anchor, "r", encoding="utf-8", errors="replace") as fh:
            first = fh.read(1000).split()
        if first and first[0] == own:
            res["anchor"] = "matches"
        else:
            res["anchor"] = "MISMATCH (SHA256SUMS was changed after the case was finalized, or the anchor belongs to another case)"
    res["sha256sums_digest"] = own
    res["ok"] = not res["mismatched"] and not res["missing"] and not res["errors"] and res["anchor"] != "not found" \
        and not str(res["anchor"]).startswith("MISMATCH")
    return res


def format_result(res: Dict[str, object]) -> List[str]:
    out = ["case:       %s" % res["case"],
           "files checked: %s" % res["checked"],
           "mismatched: %d" % len(res["mismatched"]),
           "missing:    %d" % len(res["missing"]),
           "not listed: %d (files added after finalizing)" % len(res["unlisted"]),
           "anchor:     %s" % res["anchor"],
           "SHA256SUMS digest: %s" % res.get("sha256sums_digest", "?")]
    for k in ("mismatched", "missing", "unlisted"):
        for x in list(res[k])[:50]:
            out.append("  %s: %s" % (k, sanitize(x, 300)))
    for e in res["errors"]:
        out.append("  error: %s" % e)
    if res["ok"]:
        extra = "; %d file(s) were added after finalizing (not covered)" % len(res["unlisted"]) if res["unlisted"] else ""
        out.append("RESULT: OK - every listed file matches and the anchor agrees%s" % extra)
    else:
        out.append("RESULT: PROBLEMS FOUND")
    return out
