"""Report writers: findings.json, findings.txt, report.html (self-contained, no scripts) and
observables.csv."""
from __future__ import annotations

import csv
import html
import json
import textwrap
from typing import Dict, List

from .context import Context
from .findings import RANK, SEVERITIES
from .timeline import sorted_events
from .util import csv_row

LIMITS = [
    "Sophos does not publish what a normal system looks like inside. MEDIUM and LOW findings can be normal on your version: a comparison "
    "with a clean firewall of the same version (--baseline) settles most of them.",
    "Matches with known indicators are only as good as the lists that were loaded. No match does not prove the firewall is clean.",
    "A live collection trusts the running system. A rootkit in the kernel can hide things from it; a disk copy made with the boot stick cannot "
    "be fooled that way, but does not show processes, connections or anything else that was only in memory.",
    "Times marked '(firewall local)' could not be converted to UTC. An intruder can also change file times and logs.",
    "The analysis reads the case folder only. It never contacts the firewall or the internet.",
]


def build_result(ctx: Context, meta: Dict[str, object]) -> Dict[str, object]:
    f = ctx.f
    obs = {k: {v: sorted(s) for v, s in sorted(d.items())} for k, d in ctx.observables.items()}
    return {
        "meta": meta,
        "verdict": f.verdict(),
        "counts": f.counts(),
        "device": ctx.device,
        "inventory": ctx.inventory,
        "findings": [x.to_dict() for x in f.sorted()],
        "coverage": f.coverage,
        "errors": f.errors,
        "observables": obs,
        "timeline_events": len(ctx.timeline),
        "limits": LIMITS,
    }


def write_json(result: Dict[str, object], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, ensure_ascii=True, default=str)
        fh.write("\n")


SOURCES = {"live": "running firewall", "disk": "copy of its disks", "root": "mounted drive", "import": "recorded session"}


def _device(d: Dict[str, str]) -> str:
    return ", ".join("%s %s" % (k, d[k]) for k in ("vendor", "model", "serial", "firmware") if d.get(k))


def _wrap(s: str, indent: str = "    ", width: int = 110) -> List[str]:
    out = []
    for para in str(s).split("\n"):
        out.extend(textwrap.wrap(para, width=width, initial_indent=indent, subsequent_indent=indent,
                                 break_long_words=True, break_on_hyphens=False) or [indent])
    return out


def write_txt(result: Dict[str, object], path: str) -> None:
    m = result["meta"]
    d = result["device"]
    c = result["counts"]
    L: List[str] = []
    L.append("SOPHOS XGS FORENSIC ANALYSIS - xgs_analyzer %s" % m.get("version"))
    L.append("=" * 110)
    L.append("Case:      %s" % m.get("case"))
    L.append("Source:    %s" % m.get("source"))
    L.append("Firewall:  %s" % (_device(d) or "unknown"))
    L.append("Collected: %s   Analyzed: %s" % (m.get("acquired_utc") or "?", m.get("analyzed_utc")))
    L.append("IOCs:      %s indicators from %d file(s)" % (m.get("ioc_total"), len(m.get("ioc_files", []))))
    L.append("")
    L.append("VERDICT: " + result["verdict"])
    L.append("Findings: " + " | ".join("%s %d" % (s, c.get(s, 0)) for s in SEVERITIES))
    L.append("=" * 110)
    for f in result["findings"]:
        L.append("")
        L.append("[%s] %s" % (f["severity"], f["title"]))
        att = ", ".join("%s %s" % (a["id"], a["name"]) for a in f["attack"])
        L.append("    %s | rule %s%s%s" % (f["category"], f["rule"], " | x%d" % f["count"] if f["count"] > 1 else "",
                                         " | ATT&CK: " + att if att else ""))
        if f["detail"]:
            L.extend(_wrap(f["detail"]))
        for e in f["evidence"][:8]:
            loc = e["file"] + (":%d" % e["line"] if e.get("line") else "")
            L.append("    evidence: %s%s" % (loc, "  " + e["text"] if e.get("text") else ""))
        if len(f["evidence"]) > 8:
            L.append("    evidence: ... %d more in findings.json" % (len(f["evidence"]) - 8))
        if f["recommendation"]:
            L.extend(_wrap("-> " + f["recommendation"]))
    inv = result["inventory"]
    L.append("")
    L.append("INVENTORY")
    L.append("-" * 110)
    for k, v in inv.items():
        if isinstance(v, (list, dict)) and not v:
            continue
        if isinstance(v, list):
            L.append("  %s:" % k)
            L.extend("    %s" % x for x in v[:60])
            if len(v) > 60:
                L.append("    ... %d more in findings.json" % (len(v) - 60))
        else:
            L.extend(_wrap("%s: %s" % (k, v if isinstance(v, str) else json.dumps(v, ensure_ascii=True)), indent="  "))
    L.append("")
    L.append("COVERAGE (what could and could not be examined)")
    L.append("-" * 110)
    for cv in result["coverage"]:
        L.append("  %-8s %-28s %s" % (cv["status"].upper(), cv["area"], cv["detail"]))
    if result["errors"]:
        L.append("")
        L.append("ANALYZER ERRORS (these checks did not complete)")
        for e in result["errors"]:
            L.append("  " + e)
    L.append("")
    L.append("HOW TO READ THIS")
    for x in result["limits"]:
        L.extend(_wrap("- " + x, indent="  "))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


CSS = """
body{overflow-wrap:anywhere;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
header{background:#1d2330;color:#fff;padding:18px 28px}header h1{margin:0 0 4px;font-size:20px}
header .meta{opacity:.85;font-size:13px}main{padding:18px 28px;max-width:1400px}
.verdict{padding:14px 18px;border-radius:8px;font-weight:600;margin:14px 0}
.v-CRITICAL{background:#fde2e1;border-left:6px solid #b42318}.v-HIGH{background:#fff1e0;border-left:6px solid #c4320a}
.v-MEDIUM{background:#fff8db;border-left:6px solid #b54708}.v-LOW,.v-INFO,.v-NONE{background:#e8f3ee;border-left:6px solid #067647}
.counts span{display:inline-block;margin:0 8px 8px 0;padding:4px 10px;border-radius:12px;font-weight:600;font-size:13px}
.s-CRITICAL{background:#b42318;color:#fff}.s-HIGH{background:#c4320a;color:#fff}.s-MEDIUM{background:#f79009;color:#1d2330}
.s-LOW{background:#d0d5dd;color:#1d2330}.s-INFO{background:#eaecf0;color:#1d2330}
details.f{background:#fff;border:1px solid #e4e7ec;border-radius:8px;margin:8px 0;padding:8px 12px}
details.f summary{cursor:pointer;font-weight:600}details.f .cat{color:#475467;font-size:12px;margin:6px 0}
.ev{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f2f4f7;padding:6px 8px;border-radius:6px;
white-space:pre-wrap;word-break:break-all;margin:4px 0}.rec{background:#eef4ff;padding:6px 8px;border-radius:6px;margin-top:6px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}th,td{border:1px solid #e4e7ec;padding:5px 7px;
text-align:left;vertical-align:top}th{background:#f2f4f7}h2{margin-top:28px;font-size:17px}td.mono{font-family:ui-monospace,monospace;font-size:12px;
white-space:pre-wrap;word-break:break-all}
.small{font-size:12px;color:#475467}
"""


def _e(s: object) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def write_html(result: Dict[str, object], path: str, ctx: Context, max_events: int = 1500) -> None:
    m, d, c = result["meta"], result["device"], result["counts"]
    top = next((s for s in SEVERITIES if c.get(s)), "NONE")
    if top in ("LOW", "INFO"):
        top = "NONE"
    H: List[str] = []
    H.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    H.append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'\">")
    H.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    H.append("<title>Forensic analysis - %s</title><style>%s</style></head><body>" % (_e(m.get("case_name")), CSS))
    H.append("<header><h1>Sophos XGS forensic analysis: %s</h1><div class='meta'>%s | %s | collected %s | analyzed %s | "
             "xgs_analyzer %s</div></header><main>" % (_e(m.get("case_name")), _e(m.get("source")), _e(_device(d) or "firewall unknown"),
                                                       _e(m.get("acquired_utc") or "?"), _e(m.get("analyzed_utc")), _e(m.get("version"))))
    H.append("<div class='verdict v-%s'>%s</div>" % (top, _e(result["verdict"])))
    H.append("<div class='counts'>%s</div>" % "".join("<span class='s-%s'>%s %d</span>" % (s, s, c.get(s, 0)) for s in SEVERITIES))
    H.append("<p class='small'>Indicators loaded: %s from %d file(s). Every finding below lists its evidence (file and line "
             "inside the case folder).</p>" % (_e(m.get("ioc_total")), len(m.get("ioc_files", []))))
    H.append("<h2>Findings</h2>")
    for f in result["findings"]:
        att = ", ".join("%s %s" % (a["id"], a["name"]) for a in f["attack"])
        H.append("<details class='f'%s><summary><span class='s-%s' style='padding:2px 8px;border-radius:10px;font-size:12px'>%s"
                 "</span> %s%s</summary>" % (" open" if RANK[f["severity"]] <= 1 else "", f["severity"], f["severity"], _e(f["title"]),
                                             " <span class='small'>(x%d)</span>" % f["count"] if f["count"] > 1 else ""))
        H.append("<div class='cat'>%s | rule %s%s</div>" % (_e(f["category"]), _e(f["rule"]), " | ATT&amp;CK: " + _e(att) if att else ""))
        if f["detail"]:
            H.append("<p>%s</p>" % _e(f["detail"]))
        for e in f["evidence"][:25]:
            loc = e["file"] + (":%d" % e["line"] if e.get("line") else "")
            H.append("<div class='ev'>%s%s</div>" % (_e(loc), ("\n" + _e(e["text"])) if e.get("text") else ""))
        if f["recommendation"]:
            H.append("<div class='rec'>%s</div>" % _e(f["recommendation"]))
        H.append("</details>")
    inv = result["inventory"]
    if inv:
        H.append("<h2>Inventory</h2><table>")
        for k, v in inv.items():
            if isinstance(v, (list, dict)) and not v:
                continue
            val = "\n".join(str(x) for x in v) if isinstance(v, list) else v if isinstance(v, str) else json.dumps(v, ensure_ascii=True, indent=1)
            H.append("<tr><th>%s</th><td class='mono'>%s</td></tr>" % (_e(k), _e(val)))
        H.append("</table>")
    events = sorted_events(ctx)
    if events:
        shown = events[-max_events:]
        H.append("<h2>Timeline</h2><p class='small'>%d events in total; the latest %d are shown (oldest first). The full "
                 "list is in timeline.csv.</p><details><summary>Show timeline</summary><table><tr><th>Time</th><th>Source</th>"
                 "<th>Event</th><th>Subject</th><th>Detail</th></tr>" % (len(events), len(shown)))
        for e in shown:
            H.append("<tr><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (_e(e["time"]), _e(e["source"]), _e(e["kind"]), _e(e["subject"]), _e(e["detail"])))
        H.append("</table></details>")
    H.append("<h2>Coverage</h2><table><tr><th>Status</th><th>Area</th><th>Detail</th></tr>")
    for cv in result["coverage"]:
        H.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (_e(cv["status"]), _e(cv["area"]), _e(cv["detail"])))
    H.append("</table>")
    if result["errors"]:
        H.append("<h2>Analyzer errors</h2><ul>%s</ul>" % "".join("<li class='mono'>%s</li>" % _e(x) for x in result["errors"]))
    H.append("<h2>How to read this report</h2><ul>%s</ul>" % "".join("<li>%s</li>" % _e(x) for x in result["limits"]))
    H.append("</main></body></html>")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(H))


def write_observables_csv(result: Dict[str, object], path: str) -> int:
    n = 0
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "value", "seen_in"])
        for kind, vals in sorted(result["observables"].items()):
            for v, srcs in vals.items():
                w.writerow(csv_row([kind, v, "; ".join(srcs)]))
                n += 1
    return n
