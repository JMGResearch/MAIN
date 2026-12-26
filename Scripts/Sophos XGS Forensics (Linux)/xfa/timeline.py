"""Timeline of everything with a time on it, written as one CSV."""
from __future__ import annotations

import csv
from typing import Dict, List

from .context import Context
from .util import csv_row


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
