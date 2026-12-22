"""State shared by the platform analyzers: the case folder, loaded indicators, findings,
timeline events and observables."""
from __future__ import annotations

import datetime as dt
import os
from typing import Dict, List, Optional, Set

from .findings import Evidence, Findings
from .iocs import IOCSet
from .util import DeviceClock, MiB, iso, parse_case_info, parse_utc, read_text, sanitize


class Context:
    def __init__(self, case: str, platform: str, iocs: IOCSet, findings: Findings, opts: Optional[Dict] = None):
        self.case = os.path.realpath(case)
        self.platform = platform
        self.iocs = iocs
        self.f = findings
        self.opts = dict(opts or {})
        self.case_info = parse_case_info(self.case)
        self.acq_time: Optional[dt.datetime] = parse_utc(self.case_info.get("host_utc", ""))
        self.clock = DeviceClock()
        self.timeline: List[Dict[str, object]] = []
        self.observables: Dict[str, Dict[str, Set[str]]] = {}
        self.device: Dict[str, str] = {}
        self.apps: List[Dict[str, object]] = []
        self.inventory: Dict[str, object] = {}

    # ------------------------------------------------------------ files
    def p(self, rel: str) -> str:
        return os.path.join(self.case, rel)

    def has(self, rel: str) -> bool:
        p = self.p(rel)
        return os.path.isfile(p) and os.path.getsize(p) > 0

    def text(self, rel: str, limit: int = 256 * MiB) -> str:
        return read_text(self.p(rel), limit)

    def ev(self, rel: str, line: int = 0, text: str = "") -> Evidence:
        return Evidence(rel, line, text)

    # ------------------------------------------------------------ indicators
    @staticmethod
    def ioc_severity(refs: List[str]) -> str:
        """Matches that come only from a watch list (names worth a look, not confirmed malware)
        are HIGH; everything else is CRITICAL."""
        if refs and all("watchlist" in r.lower() for r in refs):
            return "HIGH"
        return "CRITICAL"

    def observe(self, kind: str, value: str, source: str) -> None:
        if not value:
            return
        bucket = self.observables.setdefault(kind, {})
        srcs = bucket.setdefault(sanitize(value, 400), set())
        if len(srcs) < 20:
            srcs.add(source)

    # ------------------------------------------------------------ timeline
    def event(self, when: Optional[dt.datetime], source: str, kind: str, subject: str, detail: str = "",
              rel: str = "", line: int = 0) -> None:
        """Add a timeline event. A naive datetime is device-local time and is converted with the
        device clock when the zone is known."""
        if when is None:
            return
        converted = True
        if when.tzinfo is None:
            when, converted = self.clock.to_utc(when)
        self.timeline.append({
            "time": iso(when) if converted else when.strftime("%Y-%m-%dT%H:%M:%S") + " (device local)",
            "sort": when.replace(tzinfo=None).isoformat() if not converted else when.astimezone(dt.timezone.utc).replace(tzinfo=None).isoformat(),
            "utc": converted,
            "source": source,
            "kind": kind,
            "subject": sanitize(subject, 200),
            "detail": sanitize(detail, 500),
            "file": rel,
            "line": line,
        })
