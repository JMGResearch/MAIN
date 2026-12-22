#!/usr/bin/env python3
"""forensic_analyzer.py - offline analysis of case folders made by android_forensic.sh and
ios_forensic.sh: spyware, stalkerware, backdoor, root/jailbreak and interception checks,
indicator (IOC) sweep, per-app risk scores, timeline, baseline comparison and integrity check.

Standard library only (Python 3.8+). Reads the case folder; never contacts the device or the
internet; never writes inside a finalized case unless --force is given.

  forensic_analyzer.py analyze CASE [--out DIR] [--baseline OLD] [--ioc FILE] ...
  forensic_analyzer.py compare OLD NEW
  forensic_analyzer.py verify CASE
  forensic_analyzer.py apk FILE.apk ...
  forensic_analyzer.py iocs --check VALUE ...
  forensic_analyzer.py version
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform as _platform
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # 'python3 -I' does not add the script folder; the mfa package lives next to it

from mfa import VERSION  # noqa: E402
from mfa import compare as cmpmod  # noqa: E402
from mfa import report as rpt  # noqa: E402
from mfa.findings import RANK, SEVERITIES, Findings  # noqa: E402
from mfa.iocs import IOCSet, guess_kind  # noqa: E402
from mfa.util import iso, parse_case_info, sanitize, utc_now  # noqa: E402

BUNDLED_IOCS = os.path.join(HERE, "extra_iocs")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def analyzer_digest() -> str:
    """One digest over this script and the mfa package, recorded in every result for provenance."""
    h = hashlib.sha256()
    files = [os.path.realpath(__file__)] + sorted(
        os.path.join(HERE, "mfa", f) for f in os.listdir(os.path.join(HERE, "mfa")) if f.endswith(".py"))
    for p in files:
        h.update(os.path.basename(p).encode() + b"\0")
        with open(p, "rb") as fh:
            h.update(fh.read())
    return h.hexdigest()


def detect_platform(case: str):
    ci = parse_case_info(case)
    sv = ci.get("script_version", "")
    if os.path.isdir(os.path.join(case, "dumpsys")) or "device_serial" in ci or "adb" in ci:
        return "android"
    if os.path.isfile(os.path.join(case, "device", "ideviceinfo.txt")) or "device_udid" in ci or \
            os.path.isdir(os.path.join(case, "profiles")):
        return "ios"
    return {"android": "android", "ios": "ios"}.get(sv, None)


def collect_ioc_files(case, args):
    paths = []
    if case and not args.no_case_iocs:
        for sub in ("iocs", os.path.join("iocs", "extra")):
            d = os.path.join(case, sub)
            if os.path.isdir(d):
                for fn in sorted(os.listdir(d)):
                    p = os.path.join(d, fn)
                    if os.path.isfile(p) and not fn.startswith(("ioc_sha256", "ioc_md5", "ioc_sha1", "ioc_files")):
                        paths.append(p)
    if not args.no_bundled_iocs and os.path.isdir(BUNDLED_IOCS):
        for fn in sorted(os.listdir(BUNDLED_IOCS)):
            if fn.endswith(".stix2"):
                paths.append(os.path.join(BUNDLED_IOCS, fn))
    for d in args.ioc_dir or []:
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if fn.endswith((".stix2", ".json", ".txt", ".csv")):
                    paths.append(os.path.join(d, fn))
        else:
            print("warning: --ioc-dir %s is not a folder" % d, file=sys.stderr)
    paths.extend(args.ioc or [])
    seen, out = set(), []
    for p in paths:
        try:
            h = _sha256_file(p)
        except OSError as e:
            print("warning: IOC file %s: %s" % (p, e), file=sys.stderr)
            continue
        if h not in seen:
            seen.add(h)
            out.append((p, h))
    return out


def load_iocs(files, errors):
    s = IOCSet()
    loaded = []
    for p, h in files:
        before = s.total()
        try:
            s.load_any(p)
        except (OSError, ValueError) as e:
            errors.append("IOC file %s: %s" % (os.path.basename(p), sanitize(str(e), 200)))
            continue
        loaded.append({"file": p, "sha256": h, "added": s.total() - before})
    return s, loaded


def default_out(case: str) -> str:
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    return os.path.join(os.path.dirname(case), "%s_analysis_%s" % (os.path.basename(case), stamp))


def cmd_analyze(args) -> int:
    from mfa.context import Context
    from mfa import sweep as sweepmod
    from mfa import timeline as tl
    case = os.path.realpath(args.case)
    if not os.path.isdir(case):
        print("error: case folder not found: %s" % args.case, file=sys.stderr)
        return 2
    plat = args.platform if args.platform != "auto" else detect_platform(case)
    if plat not in ("android", "ios"):
        print("error: cannot tell whether %s is an Android or iOS case; use --platform" % case, file=sys.stderr)
        return 2
    out = os.path.realpath(args.out) if args.out else default_out(case)
    finalized = os.path.isfile(os.path.join(case, "SHA256SUMS"))
    inside = out == case or out.startswith(case + os.sep)
    if inside and finalized and not args.force:
        print("error: %s is inside a finalized case (SHA256SUMS exists); writing there would break the manifest's "
              "completeness. Choose --out outside the case, or --force." % out, file=sys.stderr)
        return 2
    os.makedirs(out, exist_ok=True)
    findings = Findings()
    ioc_errors = []
    files = collect_ioc_files(case, args)
    iocs, loaded = load_iocs(files, ioc_errors)
    for e in ioc_errors:
        findings.note("indicators", "partial", e)
    if iocs.total() == 0:
        findings.note("indicators", "missing", "no indicators loaded: known-bad matching was not possible")
    else:
        findings.note("indicators", "ok", "%d indicators from %d file(s): %s" % (
            iocs.total(), len(loaded), ", ".join("%s %d" % (k, v) for k, v in iocs.counts().items() if v)))
    opts = {"apk_scope": args.apk_scope, "max_apks": args.max_apks, "recent_days": args.recent_days,
            "sweep_budget_mb": args.sweep_budget_mb, "deep_sweep": args.deep_sweep}
    ctx = Context(case, plat, iocs, findings, opts)
    sw = None
    if not args.no_sweep:
        sw = sweepmod.make_sweeper(ctx)
        ctx.opts["sweeper"] = sw
    if not args.quiet:
        print("analyzing %s case %s (%d indicators)..." % (plat, case, iocs.total()), file=sys.stderr)
    if plat == "android":
        from mfa.android import AndroidAnalyzer
        AndroidAnalyzer(ctx).run()
    else:
        from mfa.ios import IOSAnalyzer
        IOSAnalyzer(ctx).run()
    if sw is not None:
        try:
            sweepmod.run_sweep(ctx, sw)
        except Exception as e:
            findings.error("sweep", e)
    else:
        findings.note("indicator sweep", "skipped", "--no-sweep")
    try:
        n_mvt = tl.merge_mvt_timelines(ctx)
    except Exception as e:
        n_mvt = 0
        findings.error("timeline", e)
    meta = {
        "tool": "forensic_analyzer", "version": VERSION, "analyzer_sha256": analyzer_digest(),
        "case": case, "case_name": os.path.basename(case), "platform": plat,
        "case_script_version": ctx.case_info.get("script_version", ""),
        "acquired_utc": iso(ctx.acq_time) if ctx.acq_time else "", "analyzed_utc": iso(utc_now()),
        "case_finalized": finalized, "python": _platform.python_version(),
        "options": {k: v for k, v in opts.items()}, "ioc_files": loaded, "ioc_total": iocs.total(),
        "ioc_counts": iocs.counts(), "ioc_shared_hosts_ignored": sorted(iocs.ignored_shared)[:50],
        "mvt_timeline_events": n_mvt, "device_clock": ctx.clock.how,
    }
    result = rpt.build_result(ctx, meta)
    baseline_lines = []
    if args.baseline:
        try:
            old = cmpmod.load_analysis(args.baseline)
            res = cmpmod.compare(old, result)
            result["baseline"] = res
            baseline_lines = cmpmod.format_compare(res)
        except (OSError, ValueError) as e:
            findings.note("baseline comparison", "missing", str(e))
            result["coverage"] = findings.coverage
    rpt.write_json(result, os.path.join(out, "findings.json"))
    rpt.write_txt(result, os.path.join(out, "findings.txt"))
    rpt.write_html(result, os.path.join(out, "report.html"), ctx)
    rpt.write_apps_csv(result, os.path.join(out, "apps.csv"))
    rpt.write_observables_csv(result, os.path.join(out, "observables.csv"))
    tl.write_csv(ctx, os.path.join(out, "timeline.csv"))
    if baseline_lines:
        with open(os.path.join(out, "baseline_compare.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(baseline_lines) + "\n")
    if not inside:
        with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as fh:
            for fn in sorted(os.listdir(out)):
                p = os.path.join(out, fn)
                if fn != "SHA256SUMS" and os.path.isfile(p):
                    fh.write("%s  %s\n" % (_sha256_file(p), fn))
    c = result["counts"]
    summary = "%s | %s | output: %s" % (" ".join("%s=%d" % (s, c[s]) for s in SEVERITIES), result["verdict"].split(":")[0], out)
    if args.quiet:
        print(summary)
    else:
        print("", file=sys.stderr)
        print("VERDICT: %s" % result["verdict"])
        for f in findings.sorted():
            if RANK[f.severity] <= RANK["MEDIUM"]:
                print("  [%s] %s" % (f.severity, f.title))
        if baseline_lines:
            print("")
            print("\n".join(baseline_lines[:60]))
        print("")
        print(summary)
        print("report: %s" % os.path.join(out, "report.html"))
    if args.fail_on:
        lvl = RANK[args.fail_on]
        if any(RANK[f.severity] <= lvl for f in findings.sorted()):
            return 3
    return 0


def cmd_compare(args) -> int:
    try:
        old = cmpmod.load_analysis(args.old)
        new = cmpmod.load_analysis(args.new)
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    res = cmpmod.compare(old, new)
    lines = cmpmod.format_compare(res)
    print("\n".join(lines))
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "baseline_compare.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        with open(os.path.join(args.out, "baseline_compare.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, ensure_ascii=True, default=str)
    return 0


def cmd_verify(args) -> int:
    from mfa.verify import format_result, verify_case
    res = verify_case(args.case, progress=None if args.quiet else
                      (lambda n: print("  %d files checked..." % n, file=sys.stderr)))
    print("\n".join(format_result(res)))
    return 0 if res["ok"] else 1


def cmd_apk(args) -> int:
    from mfa import apk as apkmod
    from mfa.findings import severity_for_score
    rc = 0
    reports = []
    for p in args.files:
        try:
            r = apkmod.analyze_apk(p)
        except (OSError, apkmod.ApkError) as e:
            print("%s: %s" % (p, e), file=sys.stderr)
            rc = 1
            continue
        d = apkmod.report_to_dict(r)
        d["severity"] = severity_for_score(r.score()) or ""
        reports.append(d)
        if args.json:
            continue
        m = d.get("manifest", {})
        print("=" * 90)
        print("%s" % p)
        print("  package %s  version %s  label %s  sha256 %s" % (m.get("package"), m.get("version_name"), d["label"], d["sha256"]))
        signers = "; ".join("%s [%s] %s" % (s.get("subject"), ",".join(s.get("schemes") or [s.get("scheme", "?")]), s.get("sha256"))
                            for s in d["signers"])
        print("  signers: %s" % (signers or "none (unsigned)"))
        if d["families"]:
            for fam in d["families"]:
                print("  !! %s: %s" % (fam["severity"], fam["title"]))
        print("  score %d %s" % (d["score"], d["severity"]))
        for s in d["signals"]:
            print("   +%-3d %s" % (s["points"], s["text"]))
        if d["urls"]:
            print("  urls: %s" % ", ".join(d["urls"][:15]))
        if d["errors"]:
            print("  errors: %s" % "; ".join(d["errors"]))
    if args.json:
        print(json.dumps(reports, indent=1, ensure_ascii=True))
    return rc


def cmd_iocs(args) -> int:
    errors = []
    files = collect_ioc_files(None, args)
    s, loaded = load_iocs(files, errors)
    for e in errors:
        print("warning: %s" % e, file=sys.stderr)
    print("%d indicators from %d file(s): %s" % (s.total(), len(loaded), ", ".join("%s %d" % (k, v) for k, v in s.counts().items() if v)))
    rc = 0
    for v in args.check or []:
        kind = guess_kind(v)
        hits = []
        if kind == "domain":
            hits.append(("domain", s.match_host(v)))
        elif kind == "ip":
            hits.append(("ip", s.match_ip(v)))
        elif kind == "url":
            hits.append(("url", s.match_url(v)))
        elif kind in ("sha256", "sha1", "md5"):
            r = s.match_hash(v)
            hits.append((kind, (r[1], r[2]) if r else None))
        # a package/bundle id looks like a domain name, so the exact-value kinds are always checked too
        for k in ("app_id", "process", "profile_id", "email", "file_name", "file_path", "android_property",
                  "cert_sha256", "cert_sha1"):
            refs = s.match_exact(k, v)
            if refs:
                hits.append((k, (v, refs)))
        hits = [(k, h) for k, h in hits if h]
        if hits:
            rc = 3
            for k, h in hits:
                print("MATCH   %s  ->  %s %s  (%s)" % (v, k, h[0], "; ".join(h[1])))
        else:
            print("no match  %s" % v)
    return rc


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="forensic_analyzer.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")

    def ioc_opts(p):
        p.add_argument("--ioc", action="append", metavar="FILE", help="extra indicator file (STIX2, or text: one value per line)")
        p.add_argument("--ioc-dir", action="append", metavar="DIR", help="load every indicator file in DIR")
        p.add_argument("--no-bundled-iocs", action="store_true", help="do not load the curated sets in extra_iocs/")

    a = sub.add_parser("analyze", help="analyze a case folder")
    a.add_argument("case")
    a.add_argument("--out", metavar="DIR", help="output folder (default: <case>_analysis_<UTC> next to the case)")
    a.add_argument("--platform", choices=("auto", "android", "ios"), default="auto")
    ioc_opts(a)
    a.add_argument("--no-case-iocs", action="store_true", help="ignore the IOC files copied into the case")
    a.add_argument("--baseline", metavar="PATH", help="earlier analysis (findings.json, its folder, or a case with analysis/) to compare with")
    a.add_argument("--apk-scope", choices=("3p", "all", "none"), default="3p", help="which pulled APKs to analyze statically (default 3p)")
    a.add_argument("--max-apks", type=int, default=2000)
    a.add_argument("--recent-days", type=int, default=30, help="window for 'recent sensitive access' (default 30)")
    a.add_argument("--sweep-budget-mb", type=int, default=2048, help="max MiB the indicator sweep reads (default 2048)")
    a.add_argument("--no-sweep", action="store_true", help="skip the indicator sweep over collected text")
    a.add_argument("--deep-sweep", action="store_true", help="also sweep backups, APKs and binary files (slow)")
    a.add_argument("--fail-on", choices=SEVERITIES, help="exit with status 3 if a finding of this severity or worse exists")
    a.add_argument("--force", action="store_true", help="allow --out inside a finalized case")
    a.add_argument("--quiet", action="store_true", help="print one summary line")
    a.set_defaults(func=cmd_analyze)

    c = sub.add_parser("compare", help="compare two analyses (baseline vs new)")
    c.add_argument("old")
    c.add_argument("new")
    c.add_argument("--out", metavar="DIR")
    c.set_defaults(func=cmd_compare)

    v = sub.add_parser("verify", help="verify a finalized case against SHA256SUMS and its manifest anchor")
    v.add_argument("case")
    v.add_argument("--quiet", action="store_true")
    v.set_defaults(func=cmd_verify)

    k = sub.add_parser("apk", help="static analysis of APK files")
    k.add_argument("files", nargs="+")
    k.add_argument("--json", action="store_true")
    k.set_defaults(func=cmd_apk)

    i = sub.add_parser("iocs", help="load indicator files and look values up")
    ioc_opts(i)
    i.add_argument("--check", nargs="+", metavar="VALUE", help="domains, IPs, URLs, hashes, package/bundle IDs, process names")
    i.set_defaults(func=cmd_iocs)

    sub.add_parser("version", help="print the version and a digest of the analyzer's code").set_defaults(
        func=lambda a: print("forensic_analyzer %s (code sha256 %s)" % (VERSION, analyzer_digest())) or 0)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
