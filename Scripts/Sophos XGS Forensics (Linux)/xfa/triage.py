"""Which files to copy from a running firewall: the ones the checks find suspicious, most suspicious
first. The live session asks for them before it disconnects, because files in memory-backed folders
and deleted programs that still run are gone after a restart."""
from __future__ import annotations

from typing import List, Tuple

from .checks import Analyzer
from .context import Context
from .findings import Findings
from .iocs import IOCSet


def choose(case: str, iocs: IOCSet, limit: int = 300) -> List[Tuple[str, str]]:
    """[(path on the firewall, reason)]"""
    a = Analyzer(Context(case, iocs, Findings()))
    a.run()
    ranked = sorted(a.fetch.items(), key=lambda kv: kv[1][0])       # stable: keeps the order they were found in
    return [(path, why) for path, (_, why) in ranked[:limit]]
