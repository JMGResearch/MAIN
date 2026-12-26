"""State shared by the checks: the case folder, loaded indicators, findings, timeline events and
observed addresses, names and hashes."""
from __future__ import annotations

import datetime as dt
import json
import os
from typing import Dict, List, Optional, Set

from .findings import Evidence, Findings
from .iocs import IOCSet
from .util import DeviceClock, MiB, iso, parse_case_info, parse_utc, read_text, sanitize


class Context:
    def __init__(self, case: str, iocs: IOCSet, findings: Findings, opts: Optional[Dict] = None):
        self.case = os.path.realpath(case)
        self.iocs = iocs
        self.f = findings
        self.opts = dict(opts or {})
        self.case_info = parse_case_info(self.case)
        self.mode = self.case_info.get("mode", "") or "import"
        # for a disk copy that is when the stick made it, not when it was opened on the workstation
        self.acq_time: Optional[dt.datetime] = parse_utc(self.case_info.get("acquired_utc") or self.case_info.get("host_utc", ""))
        self.clock = DeviceClock()
        self.timeline: List[Dict[str, object]] = []
        self.observables: Dict[str, Dict[str, Set[str]]] = {}
        self.device: Dict[str, str] = {}
        self.inventory: Dict[str, object] = {}
        self.state: Dict[str, object] = {}      # what a later comparison needs
        try:
            self.session = json.loads(read_text(os.path.join(self.case, "session.json"), 4 * MiB) or "{}")
        except ValueError:
            self.session = {}

    # ------------------------------------------------------------ files
    def p(self, rel: str) -> str:
        return os.path.join(self.case, rel)

    def rel(self, section: str) -> str:
        """collected/ file of a section"""
        return "collected/%s.txt" % section

    def has(self, section: str) -> bool:
        return os.path.isfile(self.p(self.rel(section)))

    def sec(self, section: str, limit: int = 256 * MiB) -> str:
        """Text of a section. Zero bytes are dropped: shells and most programs ignore them, so they must not hide a line here."""
        return read_text(self.p(self.rel(section)), limit).replace("\0", "")

    def ev(self, section: str, line: int = 0, text: str = "") -> Evidence:
        return Evidence(self.rel(section), line, text)

    # ------------------------------------------------------------ indicators
    @staticmethod
    def ioc_severity(refs: List[str]) -> str:
        """Matches that come only from a watch list (worth a look, not proof) are HIGH; everything else
        is CRITICAL."""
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
        """Add a timeline event. A naive datetime is the firewall's local time and is converted when
        its offset is known."""
        if when is None or len(self.timeline) >= 2_000_000:
            return
        converted = True
        if when.tzinfo is None:
            when, converted = self.clock.to_utc(when)
        self.timeline.append({
            "time": iso(when) if converted else when.strftime("%Y-%m-%dT%H:%M:%S") + " (firewall local)",
            "sort": (when if not converted else when.astimezone(dt.timezone.utc)).replace(tzinfo=None).isoformat(),
            "utc": converted, "source": source, "kind": kind, "subject": sanitize(subject, 200), "detail": sanitize(detail, 500),
            "file": rel, "line": line,
        })

    def epoch(self, seconds: int) -> Optional[dt.datetime]:
        if not 0 < seconds < 4102444800:
            return None
        return dt.datetime.fromtimestamp(seconds, dt.timezone.utc)
