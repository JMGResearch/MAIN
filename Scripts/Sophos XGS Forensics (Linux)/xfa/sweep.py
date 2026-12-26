"""Indicator sweep: every collected text file, and the printable text in recovered and copied files,
is searched for every loaded address, name and hash."""
from __future__ import annotations

import os
from typing import Dict, List, Tuple

from .context import Context
from .findings import C_IOC, Evidence
from .iocs import Sweeper
from .util import MiB, sanitize, walk_files

SKIP_TOP = ("iocs", "logs", "raw", "analysis", "scans", "disk", "firmware")
# hash lists are matched by the file checks, which know the file name
SKIP_FILES = ("collected/files/sha256.txt", "collected/files/md5.txt", "collected/files/sha1.txt", "collected/files/links.txt",
              "collected/sections.tsv", "collected/SHA256SUMS", "carved/index.tsv", "pulled/index.tsv", "SHA256SUMS", "REPORT.txt", "FINDINGS.txt",
              "case_info.txt")
KIND_NAMES = {"domain": "domain", "url": "URL", "ip": "IP address", "sha256": "SHA-256 hash", "sha1": "SHA-1 hash",
              "md5": "MD5 hash", "email": "e-mail address"}


def make_sweeper(ctx: Context) -> Sweeper:
    return Sweeper(ctx.iocs, budget_bytes=int(ctx.opts.get("sweep_budget_mb", 4096)) * MiB)


def run_sweep(ctx: Context, sw: Sweeper) -> None:
    f = ctx.f
    if not sw.enabled:
        f.note("indicator sweep", "skipped", "no indicators loaded that can be matched in text")
        return
    for path in walk_files(ctx.case, exclude_top=SKIP_TOP):
        if sw.exhausted():
            break
        rel = os.path.relpath(path, ctx.case)
        if rel not in SKIP_FILES:
            sw.scan_file(path, rel)
    grouped: Dict[Tuple[str, str], List] = {}
    for h in sw.results():
        grouped.setdefault((h.kind, h.value), []).append(h)
    for (kind, value), hits in sorted(grouped.items()):
        refs = hits[0].refs
        total = sum(h.count for h in hits)
        ctx.observe(kind, value, "indicator sweep hit")
        evidence = [Evidence(h.where, h.line, h.context) for h in hits[:25]]
        same = f.with_subject(value, C_IOC)
        if same:    # already reported by a dedicated check: add the places instead of a second finding
            for x in same:
                f.attach(x, evidence[:10], "The indicator sweep also saw it %d time(s) in %d file(s)." % (total, len(hits)))
            continue
        f.add("SWEEP-IOC", ctx.ioc_severity(refs), C_IOC, "Known-bad %s in the collected data: %s" % (KIND_NAMES.get(kind, kind), sanitize(value, 160)),
              "Source: %s. Seen %d time(s) in %d file(s)." % ("; ".join(refs), total, len(hits)), subject=value, evidence=evidence,
              recommendation="Read the lines around it: a connection the firewall blocked for someone in the network is not the same as a "
                             "connection of the firewall itself.")
    detail = "%d files, %.1f MiB searched, %d indicators found" % (sw.files, sw.scanned / MiB, len(grouped))
    if sw.exhausted():
        detail += "; the limit was reached (raise --sweep-budget-mb)"
    if sw.truncated:
        detail += "; only partly searched: %s" % ", ".join(sw.truncated[:5])
    f.note("indicator sweep", "partial" if sw.truncated or sw.exhausted() else "ok", detail)
