"""Super-timeline: analyzer events plus MVT's timeline.csv files, written as one CSV."""
from __future__ import annotations

import csv
import io
import os
import re
from typing import Dict, List

from .context import Context
from .util import MiB, csv_row, sanitize


def merge_mvt_timelines(ctx: Context) -> int:
    n = 0
    root = ctx.p("mvt")
    if not os.path.isdir(root):
        return 0
    for d, _dirs, files in os.walk(root):
        for fn in sorted(files):
            if fn not in ("timeline.csv", "timeline_detected.csv"):
                continue
            path = os.path.join(d, fn)
            rel = os.path.relpath(path, ctx.case)
            detected = fn == "timeline_detected.csv"
            try:
                with open(path, "rb") as fh:
                    text = fh.read(256 * MiB).decode("utf-8", "replace")
            except OSError:
                continue
            for i, row in enumerate(csv.reader(io.StringIO(text))):
                if i == 0 or len(row) < 3:
                    continue
                ts = row[0].strip()
                m = re.match(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)", ts)
                if not m:
                    continue
                ctx.timeline.append({
                    "time": "%sT%sZ" % (m.group(1), m.group(2)), "sort": "%sT%s" % (m.group(1), m.group(2)), "utc": True,
                    "source": "MVT %s" % sanitize(row[1], 60) + (" (DETECTED)" if detected else ""),
                    "kind": sanitize(row[2], 80), "subject": "", "detail": sanitize(" ".join(row[3:]), 500),
                    "file": rel, "line": i + 1})
                n += 1
                if n > 2_000_000:
                    return n
    return n


def sorted_events(ctx: Context) -> List[Dict[str, object]]:
    return sorted(ctx.timeline, key=lambda e: (str(e["sort"]), str(e["source"])))


def write_csv(ctx: Context, path: str) -> int:
    ev = sorted_events(ctx)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["time", "time_is_utc", "source", "event", "subject", "detail", "evidence_file", "evidence_line"])
        for e in ev:
            w.writerow(csv_row([e["time"], "yes" if e["utc"] else "no (device local)", e["source"], e["kind"], e["subject"],
                                e["detail"], e["file"], e["line"] or ""]))
    return len(ev)
