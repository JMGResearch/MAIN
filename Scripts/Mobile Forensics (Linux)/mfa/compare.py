"""Baseline comparison of two analyses (findings.json): what appeared, what went away.
Useful to compare a phone against an earlier acquisition of the same phone ("what changed since
it was last checked?")."""
from __future__ import annotations

import json
import os
from typing import Dict, List

from .findings import RANK
from .util import MiB, sanitize


def load_analysis(path: str) -> Dict[str, object]:
    """path: a findings.json, an analysis folder, or a case folder with analysis/findings.json."""
    cands = [path, os.path.join(path, "findings.json"), os.path.join(path, "analysis", "findings.json")]
    for c in cands:
        if os.path.isfile(c):
            with open(c, "rb") as fh:
                return json.loads(fh.read(512 * MiB).decode("utf-8"))
    raise FileNotFoundError("no findings.json at %s (run 'analyze' on that case first)" % path)


def _key(f: Dict[str, object]) -> str:
    return "%s|%s|%s" % (f.get("rule"), f.get("subject"), f.get("title"))


def _set(d: Dict[str, object], *path) -> set:
    cur: object = d
    for p in path:
        if not isinstance(cur, dict):
            return set()
        cur = cur.get(p)
    if isinstance(cur, list):
        return set(str(x) for x in cur)
    if isinstance(cur, dict):
        return set("%s=%s" % (k, ",".join(v) if isinstance(v, list) else v) for k, v in cur.items())
    return set()


def compare(old: Dict[str, object], new: Dict[str, object]) -> Dict[str, object]:
    of = {_key(f): f for f in old.get("findings", [])}
    nf = {_key(f): f for f in new.get("findings", [])}
    res: Dict[str, object] = {
        "old": {"case": old.get("meta", {}).get("case"), "analyzed": old.get("meta", {}).get("analyzed_utc"),
                "acquired": old.get("meta", {}).get("acquired_utc")},
        "new": {"case": new.get("meta", {}).get("case"), "analyzed": new.get("meta", {}).get("analyzed_utc"),
                "acquired": new.get("meta", {}).get("acquired_utc")},
        "same_device": None,
        "new_findings": [], "resolved_findings": [], "severity_changes": [],
        "new_apps": [], "removed_apps": [], "changed_apps": [], "inventory_changes": [], "new_observables": {},
    }
    od, nd = old.get("device", {}), new.get("device", {})
    for k in ("serial", "name", "model"):
        if od.get(k) and nd.get(k):
            res["same_device"] = od.get(k) == nd.get(k)
            break
    for k, f in sorted(nf.items(), key=lambda kv: RANK.get(str(kv[1].get("severity")), 9)):
        if k not in of:
            res["new_findings"].append(f)
        elif of[k].get("severity") != f.get("severity"):
            res["severity_changes"].append({"title": f.get("title"), "old": of[k].get("severity"), "new": f.get("severity")})
    for k, f in of.items():
        if k not in nf:
            res["resolved_findings"].append(f)
    oa = {a["package"]: a for a in old.get("apps", []) if isinstance(a, dict) and a.get("package")}
    na = {a["package"]: a for a in new.get("apps", []) if isinstance(a, dict) and a.get("package")}
    for p in sorted(set(na) - set(oa)):
        res["new_apps"].append({"package": p, "label": na[p].get("label"), "installer": na[p].get("installer"),
                                "score": na[p].get("score"), "first_install": na[p].get("first_install")})
    for p in sorted(set(oa) - set(na)):
        res["removed_apps"].append({"package": p, "label": oa[p].get("label")})
    for p in sorted(set(oa) & set(na)):
        a, b = oa[p], na[p]
        changes = []
        for k in ("installer", "version", "first_install"):
            if (a.get(k) or "") != (b.get(k) or ""):
                changes.append("%s: %s -> %s" % (k, a.get(k) or "-", b.get(k) or "-"))
        try:
            if abs(int(b.get("score") or 0) - int(a.get("score") or 0)) >= 10:
                changes.append("score: %s -> %s" % (a.get("score"), b.get("score")))
        except (TypeError, ValueError):
            pass
        if changes:
            res["changed_apps"].append({"package": p, "changes": changes})
    for label, path in (("accessibility services", ("inventory", "accessibility_services")),
                        ("notification listeners", ("inventory", "notification_listeners")),
                        ("device admins", ("inventory", "device_admins")), ("default-app roles", ("inventory", "roles")),
                        ("configuration profiles", ("inventory", "config_profiles")), ("users/profiles", ("inventory", "users"))):
        a, b = _set(old, *path), _set(new, *path)
        for x in sorted(b - a):
            res["inventory_changes"].append("+ %s: %s" % (label, x))
        for x in sorted(a - b):
            res["inventory_changes"].append("- %s: %s" % (label, x))
    oo, no = old.get("observables", {}), new.get("observables", {})
    for kind in ("domain", "ip", "url", "app_id", "cert_sha256", "process"):
        a = set((oo.get(kind) or {}).keys()) if isinstance(oo.get(kind), dict) else set()
        b = set((no.get(kind) or {}).keys()) if isinstance(no.get(kind), dict) else set()
        diff = sorted(b - a)
        if diff:
            res["new_observables"][kind] = diff[:2000]
    return res


def format_compare(res: Dict[str, object]) -> List[str]:
    out = ["BASELINE COMPARISON", "=" * 70,
           "old: %s (acquired %s)" % (res["old"]["case"], res["old"]["acquired"]),
           "new: %s (acquired %s)" % (res["new"]["case"], res["new"]["acquired"])]
    if res["same_device"] is False:
        out.append("WARNING: the two analyses describe different devices")
    out.append("")
    out.append("New findings: %d" % len(res["new_findings"]))
    for f in res["new_findings"][:200]:
        out.append("  [%s] %s" % (f.get("severity"), sanitize(f.get("title"), 200)))
    out.append("Findings no longer present: %d" % len(res["resolved_findings"]))
    for f in res["resolved_findings"][:100]:
        out.append("  [%s] %s" % (f.get("severity"), sanitize(f.get("title"), 200)))
    if res["severity_changes"]:
        out.append("Severity changes:")
        for c in res["severity_changes"]:
            out.append("  %s: %s -> %s" % (sanitize(c["title"], 160), c["old"], c["new"]))
    out.append("New apps: %d" % len(res["new_apps"]))
    def named(a):
        lab = sanitize(a.get("label") or "", 60)
        return a["package"] if not lab or lab == a["package"] else "%s (%s)" % (a["package"], lab)
    for a in res["new_apps"][:300]:
        out.append("  + %s installer=%s score=%s installed=%s" % (named(a), a.get("installer") or "?", a.get("score"),
                                                                a.get("first_install") or "?"))
    out.append("Removed apps: %d" % len(res["removed_apps"]))
    for a in res["removed_apps"][:300]:
        out.append("  - %s" % named(a))
    if res["changed_apps"]:
        out.append("Changed apps:")
        for a in res["changed_apps"][:300]:
            out.append("  ~ %s: %s" % (a["package"], "; ".join(a["changes"])))
    if res["inventory_changes"]:
        out.append("Device control changes:")
        out.extend("  " + sanitize(x, 300) for x in res["inventory_changes"])
    for kind, vals in res["new_observables"].items():
        out.append("New %s observables: %d (first: %s)" % (kind, len(vals), ", ".join(sanitize(v, 80) for v in vals[:10])))
    return out
