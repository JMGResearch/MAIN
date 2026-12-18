"""Case-wide indicator sweep: every text file the acquisition collected (and text members of
bugreport/androidqf zip archives) is scanned for every loaded indicator."""
from __future__ import annotations

import os
from typing import Dict, List, Tuple

from .context import Context
from .findings import C_IOC, Evidence
from .iocs import Sweeper
from .util import MiB, looks_text, sanitize, walk_files

# Folders that hold our own inputs/outputs or are covered by dedicated checks.
SKIP_TOP = ("iocs", "logs", "mvt", "analysis", "apks", "backup", "backup_decrypted", "scans", "sysdiagnose")
SKIP_FILES = {"packages/apk_hashes.csv", "files/pulled_sha256.txt", "SHA256SUMS", "REPORT.txt", "FINDINGS.txt"}
BINARY_EXT = (".apk", ".ab", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".heic", ".so", ".dex", ".odex",
              ".vdex", ".oat", ".art", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".age", ".db", ".sqlite", ".sqlite3", ".jar")
KIND_NAMES = {"domain": "domain", "url": "URL", "ip": "IP address", "sha256": "SHA-256 hash", "sha1": "SHA-1 hash",
              "md5": "MD5 hash", "app_id": "app identifier", "email": "e-mail address"}


def make_sweeper(ctx: Context) -> Sweeper:
    budget = int(ctx.opts.get("sweep_budget_mb", 2048)) * MiB
    return Sweeper(ctx.iocs, budget_bytes=budget)


def run_sweep(ctx: Context, sw: Sweeper) -> None:
    f = ctx.f
    if not sw.enabled:
        f.note("indicator sweep", "skipped", "no indicators loaded that can be matched in text")
        return
    deep = bool(ctx.opts.get("deep_sweep"))
    skip_top = tuple(x for x in SKIP_TOP if not (deep and x in ("backup", "backup_decrypted", "apks")))
    zips = 0
    for path in walk_files(ctx.case, exclude_top=skip_top):
        if sw.exhausted():
            break
        rel = os.path.relpath(path, ctx.case)
        if rel in SKIP_FILES or (rel.startswith("files/pulled/") and not deep and os.path.getsize(path) > 64 * MiB):
            continue
        low = rel.lower()
        if low.endswith(".zip"):
            zips += 1
            sw.scan_zip(path, rel)
            continue
        if low.endswith(BINARY_EXT) and not deep:
            continue
        try:
            with open(path, "rb") as fh:
                head = fh.read(8192)
        except OSError:
            continue
        if looks_text(head):
            sw.scan_file(path, rel)
        elif rel.startswith(("files/pulled/", "androidqf/")) or deep:
            sw.scan_file(path, rel)  # printable strings of binary files
    results = sw.results()
    grouped: Dict[Tuple[str, str], List] = {}
    for h in results:
        grouped.setdefault((h.kind, h.value), []).append(h)
    for (kind, value), hits in sorted(grouped.items()):
        refs = hits[0].refs
        total = sum(h.count for h in hits)
        places = len(hits)
        ctx.observe(kind, value, "indicator sweep hit")
        same = f.with_subject(value, C_IOC) if kind in ("app_id", "process", "email") else []
        if same:  # already reported by a dedicated check: add the extra places instead of a second finding
            for x in same:
                f.attach(x, [Evidence(h.where, h.line, h.context) for h in hits[:10]],
                         "The indicator sweep also saw it %d time(s) in %d file(s)." % (total, places))
            continue
        f.add("SWEEP-IOC", ctx.ioc_severity(refs), C_IOC,
              "Known-bad %s found in collected data: %s" % (KIND_NAMES.get(kind, kind), sanitize(value, 160)),
              "Indicator source: %s. Seen %d time(s) in %d file(s)." % ("; ".join(refs), total, places),
              subject=value, evidence=[Evidence(h.where, h.line, h.context) for h in hits[:25]],
              recommendation="Open the evidence lines to see the context (an app, a URL visited, a DNS lookup...).")
    status = "ok" if not sw.truncated and not sw.exhausted() else "partial"
    detail = "%d files (%d zip archives), %.1f MiB scanned, %d indicator hits" % (sw.files, zips, sw.scanned / MiB, len(results))
    if sw.exhausted():
        detail += "; the sweep budget was used up (raise --sweep-budget-mb)"
    if sw.truncated:
        detail += "; %d file(s) only partly scanned (size limit): %s" % (len(sw.truncated), ", ".join(sw.truncated[:5]))
    f.note("indicator sweep", status, detail)
    ctx.inventory["sweep"] = {"files": sw.files, "mib": round(sw.scanned / MiB, 1), "hits": len(results),
                              "truncated": len(sw.truncated)}
