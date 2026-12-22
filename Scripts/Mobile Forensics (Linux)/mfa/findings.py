"""Finding model: what the analyzer reports, how severe it is, and what supports it."""
from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional

from .util import sanitize

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Categories (shown in reports; also used to group findings)
C_IOC = "Known-bad indicator match"
C_BACKDOOR = "Backdoor / remote access"
C_SPY = "Spyware / stalkerware capability"
C_ROOT = "Root / jailbreak / hooking"
C_MITM = "Traffic interception"
C_INTEGRITY = "Device integrity"
C_PERSIST = "Persistence"
C_SIDELOAD = "Untrusted app source"
C_EVASION = "Anti-analysis / evasion"
C_SCANNER = "Malware scanner hit"
C_CONFIG = "Security configuration"
C_COVERAGE = "Coverage / data quality"

# MITRE ATT&CK for Mobile technique IDs used by the rules (indicative mapping only).
ATTACK = {
    "T1404": "Exploitation for Privilege Escalation",
    "T1406": "Obfuscated Files or Information",
    "T1406.002": "Software Packing",
    "T1407": "Download New Code at Runtime",
    "T1414": "Clipboard Data",
    "T1417.001": "Input Capture: Keylogging",
    "T1417.002": "Input Capture: GUI Input Capture",
    "T1418": "Software Discovery",
    "T1429": "Audio Capture",
    "T1430": "Location Tracking",
    "T1437.001": "Application Layer Protocol: Web Protocols",
    "T1474": "Supply Chain Compromise",
    "T1509": "Non-Standard Port",
    "T1512": "Video Capture",
    "T1513": "Screen Capture",
    "T1517": "Access Notifications",
    "T1541": "Foreground Persistence",
    "T1582": "SMS Control",
    "T1623.001": "Command and Scripting Interpreter: Unix Shell",
    "T1624.001": "Event Triggered Execution: Broadcast Receivers",
    "T1626.001": "Abuse Elevation Control Mechanism: Device Administrator Permissions",
    "T1628.001": "Hide Artifacts: Suppress Application Icon",
    "T1629.001": "Impair Defenses: Prevent Application Removal",
    "T1629.003": "Impair Defenses: Disable or Modify Tools",
    "T1633.001": "Virtualization/Sandbox Evasion: System Checks",
    "T1636.002": "Protected User Data: Call Log",
    "T1636.003": "Protected User Data: Contact List",
    "T1636.004": "Protected User Data: SMS Messages",
    "T1638": "Adversary-in-the-Middle",
    "T1655.001": "Masquerading: Match Legitimate Name or Location",
    "T1663": "Remote Access Software",
}


@dataclasses.dataclass
class Evidence:
    file: str
    line: int = 0
    text: str = ""

    def to_dict(self) -> Dict:
        d = {"file": self.file}
        if self.line:
            d["line"] = self.line
        if self.text:
            d["text"] = self.text
        return d


@dataclasses.dataclass
class Finding:
    rule: str
    severity: str
    category: str
    title: str
    detail: str = ""
    subject: str = ""
    evidence: List[Evidence] = dataclasses.field(default_factory=list)
    attack: List[str] = dataclasses.field(default_factory=list)
    recommendation: str = ""
    count: int = 1

    def to_dict(self) -> Dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "subject": self.subject,
            "count": self.count,
            "evidence": [e.to_dict() for e in self.evidence],
            "attack": [{"id": a, "name": ATTACK.get(a, "")} for a in self.attack],
            "recommendation": self.recommendation,
        }


class Findings:
    """Collects findings, merging repeats of the same rule + subject + title."""

    MAX_EVIDENCE = 25

    def __init__(self):
        self._items: Dict[tuple, Finding] = {}
        self.coverage: List[Dict[str, str]] = []
        self.errors: List[str] = []
        self.stats: Dict[str, object] = {}

    def add(self, rule: str, severity: str, category: str, title: str, detail: str = "",
            subject: str = "", evidence: Optional[List[Evidence]] = None,
            attack: Optional[List[str]] = None, recommendation: str = "") -> Finding:
        if severity not in RANK:
            raise ValueError("bad severity " + severity)
        title = sanitize(title, 300)
        subject = sanitize(subject, 200)
        key = (rule, subject, title)
        ev = [Evidence(sanitize(e.file, 400), e.line, sanitize(e.text, 400)) for e in (evidence or [])]
        f = self._items.get(key)
        if f is None:
            f = Finding(rule, severity, category, title, sanitize(detail, 4000), subject, ev[: self.MAX_EVIDENCE],
                        list(attack or []), sanitize(recommendation, 1000))
            self._items[key] = f
        else:
            f.count += 1
            if RANK[severity] < RANK[f.severity]:
                f.severity = severity
            room = self.MAX_EVIDENCE - len(f.evidence)
            if room > 0:
                f.evidence.extend(ev[:room])
            for a in attack or []:
                if a not in f.attack:
                    f.attack.append(a)
        return f

    def with_subject(self, subject: str, category: Optional[str] = None) -> List[Finding]:
        s = sanitize(subject, 200).lower()
        return [f for f in self._items.values() if f.subject.lower() == s and (category is None or f.category == category)]

    def attach(self, finding: Finding, evidence: List[Evidence], note: str = "") -> None:
        """Add evidence (and a sentence) to an existing finding."""
        room = self.MAX_EVIDENCE - len(finding.evidence)
        if room > 0:
            finding.evidence.extend(Evidence(sanitize(e.file, 400), e.line, sanitize(e.text, 400)) for e in evidence[:room])
        if note and note not in finding.detail:
            finding.detail = sanitize((finding.detail + " " + note).strip(), 4000)

    def note(self, area: str, status: str, detail: str = "") -> None:
        """Coverage note: status is ok, partial, missing or skipped."""
        self.coverage.append({"area": area, "status": status, "detail": sanitize(detail, 600)})

    def error(self, area: str, exc: BaseException) -> None:
        self.errors.append("%s: %s: %s" % (area, type(exc).__name__, sanitize(str(exc), 300)))

    def sorted(self) -> List[Finding]:
        return sorted(self._items.values(), key=lambda f: (RANK[f.severity], f.category, f.subject, f.title))

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self._items.values():
            c[f.severity] += 1
        return c

    def __len__(self):
        return len(self._items)

    def verdict(self) -> str:
        c = self.counts()
        if c["CRITICAL"]:
            return ("KNOWN-BAD INDICATOR MATCHED: treat the device as potentially compromised. Preserve this case "
                    "folder, avoid alerting a possible attacker from the device, and get expert help to confirm.")
        if c["HIGH"]:
            return ("HIGH-RISK INDICATORS: several findings are consistent with spyware, stalkerware or a backdoor, "
                    "but each also has benign explanations. Review every HIGH finding and its evidence.")
        if c["MEDIUM"]:
            return "INDICATORS WORTH REVIEW: nothing strongly malicious, but some findings need a closer look."
        return ("NO KNOWN INDICATORS FOUND. This does not prove the device is clean: check the coverage notes for "
                "what could not be examined.")


def severity_for_score(score: int) -> Optional[str]:
    """Per-app risk score to severity (thresholds tuned so that one weak signal never reaches HIGH)."""
    if score >= 80:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    if score >= 25:
        return "LOW"
    return None
