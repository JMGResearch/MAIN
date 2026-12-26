"""Comparison of two analyses: what is new, gone or changed. Compare with an earlier case of the same
firewall, or with a clean firewall of the same model and version."""
from __future__ import annotations

import json
import os
from typing import Dict, List

from .findings import RANK
from .util import MiB, sanitize


def load_analysis(path: str) -> Dict[str, object]:
    """path: a findings.json, an analysis folder, or a case folder with analysis/findings.json."""
    for c in (path, os.path.join(path, "findings.json"), os.path.join(path, "analysis", "findings.json")):
        if os.path.isfile(c):
            with open(c, "rb") as fh:
                res = json.loads(fh.read(512 * MiB).decode("utf-8"))
            state = os.path.join(os.path.dirname(c), "state.json")
            res["state"] = {}
            if os.path.isfile(state):
                with open(state, "rb") as fh:
                    res["state"] = json.loads(fh.read(512 * MiB).decode("utf-8"))
            return res
    raise FileNotFoundError("no findings.json at %s (run 'analyze' on that case first)" % path)


def _key(f: Dict[str, object]) -> str:
    return "%s|%s|%s" % (f.get("rule"), f.get("subject"), f.get("title"))


def _flat(v: object) -> Dict[str, str]:
    """list -> {item: ""}; dict -> {key: value as text}"""
    if isinstance(v, list):
        return {str(x): "" for x in v}
    if isinstance(v, dict):
        return {str(k): x if isinstance(x, str) else json.dumps(x, sort_keys=True) for k, x in v.items()}
    return {}


def compare(old: Dict[str, object], new: Dict[str, object]) -> Dict[str, object]:
    of = {_key(f): f for f in old.get("findings", [])}
    nf = {_key(f): f for f in new.get("findings", [])}
    od, nd = old.get("device", {}), new.get("device", {})
    res: Dict[str, object] = {
        "old": {"case": old.get("meta", {}).get("case"), "acquired": old.get("meta", {}).get("acquired_utc"), "firmware": od.get("firmware", "")},
        "new": {"case": new.get("meta", {}).get("case"), "acquired": new.get("meta", {}).get("acquired_utc"), "firmware": nd.get("firmware", "")},
        "same_device": od["serial"] == nd["serial"] if od.get("serial") and nd.get("serial") else None,
        "same_firmware": od["firmware"] == nd["firmware"] if od.get("firmware") and nd.get("firmware") else None,
        "new_findings": sorted((f for k, f in nf.items() if k not in of), key=lambda f: RANK.get(str(f.get("severity")), 9)),
        "gone_findings": [f for k, f in of.items() if k not in nf],
        "areas": {},
    }
    os_, ns = old.get("state", {}), new.get("state", {})
    for area in sorted(set(os_) & set(ns)):
        a, b = os_[area], ns[area]
        if area == "hardware" and isinstance(a, dict) and isinstance(b, dict):
            pairs = [("hardware: " + k, _flat(a.get(k)) if not isinstance(a.get(k), str) else {str(a.get(k)): ""},
                      _flat(b.get(k)) if not isinstance(b.get(k), str) else {str(b.get(k)): ""}) for k in sorted(set(a) & set(b)) if a.get(k) and b.get(k)]
        else:
            pairs = [(area, _flat(a), _flat(b))]
        for name, x, y in pairs:
            if not x or not y:      # one of the two collections did not include this
                continue
            d = {"added": sorted(set(y) - set(x)), "removed": sorted(set(x) - set(y)), "changed": sorted(k for k in set(x) & set(y) if x[k] != y[k])}
            if any(d.values()):
                res["areas"][name] = d
    return res


def format_compare(res: Dict[str, object], limit: int = 200) -> List[str]:
    out = ["COMPARISON", "=" * 70, "old: %(case)s (collected %(acquired)s, %(firmware)s)" % res["old"],
           "new: %(case)s (collected %(acquired)s, %(firmware)s)" % res["new"]]
    if res["same_device"] is False:
        out.append("note: two different firewalls (serial numbers differ)")
    if res["same_firmware"] is False:
        out.append("note: different firmware versions, so many changed files are normal")
    out += ["", "New findings: %d" % len(res["new_findings"])]
    out += ["  [%s] %s" % (f.get("severity"), sanitize(f.get("title"), 200)) for f in res["new_findings"][:limit]]
    out.append("Findings that are gone: %d" % len(res["gone_findings"]))
    out += ["  [%s] %s" % (f.get("severity"), sanitize(f.get("title"), 200)) for f in res["gone_findings"][:limit]]
    for area, d in res["areas"].items():
        out.append("%s: %d added, %d removed, %d changed" % (area, len(d["added"]), len(d["removed"]), len(d["changed"])))
        for sign, k in (("+", "added"), ("-", "removed"), ("~", "changed")):
            out += ["  %s %s" % (sign, sanitize(x, 300)) for x in d[k][:limit]]
            if len(d[k]) > limit:
                out.append("  %s ... %d more in baseline_compare.json" % (sign, len(d[k]) - limit))
    return out
