"""Finding model: what the analyzer reports, how severe it is, and what supports it.

CRITICAL is reserved for matches with published, known-bad indicators. HIGH is for strong signs that
have few harmless explanations, MEDIUM for things that need a look because this tool cannot know what
is normal on every firmware version, LOW and INFO for context."""
from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional

from .util import sanitize

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Categories (shown in reports; also used to group findings)
C_IOC = "Known-bad indicator match"
C_SCANNER = "Malware scanner hit"
C_HIDDEN = "Hidden or disguised activity"
C_PROC = "Suspicious process"
C_NET = "Suspicious network activity"
C_PERSIST = "Persistence"
C_ACCESS = "Accounts and remote access"
C_FILES = "Suspicious or changed files"
C_EVASION = "Blocked updates or removed traces"
C_FIRMWARE = "Boot chain and hardware"
C_VULN = "Missing security fixes"
C_INFO = "Inventory"

# MITRE ATT&CK (Enterprise) technique IDs used by the rules (indicative mapping only).
ATTACK = {
    "T1014": "Rootkit",
    "T1036.004": "Masquerading: Masquerade Task or Service",
    "T1036.005": "Masquerading: Match Legitimate Resource Name or Location",
    "T1037": "Boot or Logon Initialization Scripts",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1055": "Process Injection",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1070.002": "Indicator Removal: Clear Linux or Mac System Logs",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1078.003": "Valid Accounts: Local Accounts",
    "T1095": "Non-Application Layer Protocol",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer",
    "T1136.001": "Create Account: Local Account",
    "T1190": "Exploit Public-Facing Application",
    "T1205": "Traffic Signaling",
    "T1505.003": "Server Software Component: Web Shell",
    "T1542.001": "Pre-OS Boot: System Firmware",
    "T1542.003": "Pre-OS Boot: Bootkit",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1547.006": "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
    "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1564.001": "Hide Artifacts: Hidden Files and Directories",
    "T1565.001": "Data Manipulation: Stored Data Manipulation",
    "T1572": "Protocol Tunneling",
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking",
    "T1620": "Reflective Code Loading",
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
        self.unread = False         # a disk copy of which no file could be read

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
        if self.unread and not c["CRITICAL"] + c["HIGH"] + c["MEDIUM"]:
            return ("NOT EXAMINED: no file of the firewall could be read from this copy. This says nothing about whether the "
                    "firewall was compromised. The coverage notes and disk/partitions.tsv show what was found on the disk.")
        if self.unread:
            return ("FILES NOT EXAMINED, TEXT FOUND: no file of the firewall could be read from this copy, so the findings rest only on "
                    "text found on the raw disk. Review them, and keep the firewall isolated until its files were examined.")
        if c["CRITICAL"]:
            return ("KNOWN-BAD INDICATOR MATCHED: treat the firewall as compromised until proven otherwise. Keep this "
                    "case folder, isolate the firewall, and contact Sophos Support or an incident response team.")
        if c["HIGH"]:
            return ("HIGH-RISK INDICATORS: some findings fit a backdoor or an intruder, but each can also have a "
                    "harmless explanation. Review every HIGH finding and its evidence.")
        if c["MEDIUM"]:
            return "INDICATORS WORTH REVIEW: nothing clearly malicious, but some findings need a closer look."
        if any(n["area"] == "system files" and n["status"] == "missing" for n in self.coverage):
            return ("ONLY PARTLY EXAMINED: nothing known to be bad in the files that could be read, but the firewall's system files (programs, "
                    "accounts, start scripts) are not among them. This does not prove the firewall is clean: check the coverage notes.")
        return ("NO KNOWN INDICATORS FOUND. This does not prove the firewall is clean: check the coverage notes for "
                "what could not be examined.")
