#!/usr/bin/env python3
"""xgs_analyzer.py - offline analysis of case folders made by xgs_forensic.sh: hidden processes and
modules, backdoors, persistence, changed files, known-bad indicators, missing security fixes,
timeline, comparison with a clean firewall, and an integrity check of the case.

Standard library only (Python 3.8+). Reads the case folder; never contacts the firewall or the
internet; never writes inside a finalized case unless --force is given.

  xgs_analyzer.py analyze CASE [--out DIR] [--baseline OLD] [--ioc FILE] ...
  xgs_analyzer.py compare OLD NEW
  xgs_analyzer.py verify CASE
  xgs_analyzer.py iocs --check VALUE ...
  xgs_analyzer.py version
"""
from __future__ import annotations

import argparse
import hashlib
import os
import platform as _platform
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # 'python3 -I' does not add the script folder; the xfa package lives next to it

from xfa import VERSION  # noqa: E402
from xfa import compare as cmpmod  # noqa: E402
from xfa import report as rpt  # noqa: E402
from xfa.findings import RANK, SEVERITIES, Findings  # noqa: E402
from xfa.iocs import IOCSet, guess_kind, ignored_note, url_key  # noqa: E402
from xfa.util import iso, sanitize, utc_now  # noqa: E402

BUNDLED_IOCS = os.path.join(HERE, "iocs")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def analyzer_digest() -> str:
    """One digest over this script and the xfa package, recorded in every result."""
    h = hashlib.sha256()
    files = [os.path.realpath(__file__)] + sorted(
        os.path.join(HERE, "xfa", f) for f in os.listdir(os.path.join(HERE, "xfa")) if f.endswith(".py"))
    for p in files:
        h.update(os.path.basename(p).encode() + b"\0")
        with open(p, "rb") as fh:
            h.update(fh.read())
    return h.hexdigest()


def collect_ioc_files(case, args):
    paths = []
    if case and not args.no_case_iocs:
        d = os.path.join(case, "iocs")
        if os.path.isdir(d):
            paths += [os.path.join(d, fn) for fn in sorted(os.listdir(d))]
    if not args.no_bundled_iocs and os.path.isdir(BUNDLED_IOCS):
        paths += [os.path.join(BUNDLED_IOCS, fn) for fn in sorted(os.listdir(BUNDLED_IOCS)) if fn.endswith(".stix2")]
    for d in args.ioc_dir or []:
        if os.path.isdir(d):
            paths += [os.path.join(d, fn) for fn in sorted(os.listdir(d)) if fn.endswith((".stix2", ".json", ".txt", ".csv"))]
        else:
            print("warning: --ioc-dir %s is not a folder" % d, file=sys.stderr)
    paths.extend(args.ioc or [])
    seen, out = set(), []
    for p in paths:
        if os.path.isdir(p):
            continue
        try:
            h = _sha256_file(p)
        except OSError as e:
            print("warning: indicator file %s: %s" % (p, e), file=sys.stderr)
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
            errors.append("indicator file %s: %s" % (os.path.basename(p), sanitize(str(e), 200)))
            continue
        loaded.append({"file": p, "sha256": h, "added": s.total() - before})
    if s.ignored:
        errors.append(ignored_note(s))
    return s, loaded


def cmd_analyze(args) -> int:
    from xfa import sweep as sweepmod
    from xfa import timeline as tl
    from xfa.checks import Analyzer, baseline_findings
    from xfa.context import Context
    case = os.path.realpath(args.case)
    if not os.path.isdir(os.path.join(case, "collected")):
        print("error: no case at %s (folder 'collected' is missing)" % args.case, file=sys.stderr)
        return 2
    out = os.path.realpath(args.out) if args.out else "%s_analysis_%s" % (case, utc_now().strftime("%Y%m%dT%H%M%SZ"))
    finalized = os.path.isfile(os.path.join(case, "SHA256SUMS"))
    inside = out == case or out.startswith(case + os.sep)
    if inside and finalized and not args.force:
        print("error: %s is inside a finalized case (SHA256SUMS exists); writing there would break its manifest. "
              "Choose --out outside the case, or --force." % out, file=sys.stderr)
        return 2
    os.makedirs(out, exist_ok=True)
    findings, ioc_errors = Findings(), []
    iocs, loaded = load_iocs(collect_ioc_files(case, args), ioc_errors)
    for e in ioc_errors:
        findings.note("indicators", "partial", e)
    if iocs.total() == 0:
        findings.note("indicators", "missing", "no indicators loaded: known-bad matching was not possible")
    else:
        findings.note("indicators", "ok", "%d indicators from %d file(s): %s" % (
            iocs.total(), len(loaded), ", ".join("%s %d" % (k, v) for k, v in iocs.counts().items())))
    ctx = Context(case, iocs, findings, {"sweep_budget_mb": args.sweep_budget_mb})
    if not args.quiet:
        print("analyzing %s (%d indicators)..." % (case, iocs.total()), file=sys.stderr)
    Analyzer(ctx).run()
    if args.no_sweep:
        findings.note("indicator sweep", "skipped", "--no-sweep")
    else:
        try:
            sweepmod.run_sweep(ctx, sweepmod.make_sweeper(ctx))
        except Exception as e:
            findings.error("sweep", e)
    meta = {"tool": "xgs_analyzer", "version": VERSION, "analyzer_sha256": analyzer_digest(), "case": case, "case_name": os.path.basename(case),
            "mode": ctx.mode, "source": rpt.SOURCES.get(ctx.mode, ctx.mode), "case_script_version": ctx.case_info.get("script_version", ""),
            "acquired_utc": iso(ctx.acq_time) if ctx.acq_time else "", "analyzed_utc": iso(utc_now()), "case_finalized": finalized,
            "python": _platform.python_version(), "ioc_files": loaded, "ioc_total": iocs.total(), "ioc_counts": iocs.counts(),
            "firewall_clock": ctx.clock.how}
    lines = []
    if args.baseline:
        try:
            old = cmpmod.load_analysis(args.baseline)
            new = rpt.build_result(ctx, meta)
            new["state"] = ctx.state
            res = cmpmod.compare(old, new)
            lines = cmpmod.format_compare(res)
            baseline_findings(ctx, res)
            with open(os.path.join(out, "baseline_compare.txt"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            rpt.write_json(res, os.path.join(out, "baseline_compare.json"))
            findings.note("comparison", "ok", "with %s" % res["old"]["case"])
        except (OSError, ValueError) as e:
            findings.note("comparison", "missing", str(e))
    result = rpt.build_result(ctx, meta)
    rpt.write_json(result, os.path.join(out, "findings.json"))
    rpt.write_json(ctx.state, os.path.join(out, "state.json"))
    rpt.write_txt(result, os.path.join(out, "findings.txt"))
    rpt.write_html(result, os.path.join(out, "report.html"), ctx)
    rpt.write_observables_csv(result, os.path.join(out, "observables.csv"))
    tl.write_csv(ctx, os.path.join(out, "timeline.csv"))
    if not inside:
        with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as fh:
            for fn in sorted(os.listdir(out)):
                p = os.path.join(out, fn)
                if fn != "SHA256SUMS" and os.path.isfile(p):
                    fh.write("%s  %s\n" % (_sha256_file(p), fn))
    c = result["counts"]
    summary = "%s | %s | output: %s" % (" ".join("%s=%d" % (s, c[s]) for s in SEVERITIES), result["verdict"].split(":")[0].split(".")[0], out)
    if args.quiet:
        print(summary)
    else:
        print("\nVERDICT: %s" % result["verdict"])
        for f in findings.sorted():
            if RANK[f.severity] <= RANK["MEDIUM"]:
                print("  [%s] %s" % (f.severity, f.title))
        if lines:
            print("\n" + "\n".join(lines[:60]))
        print("\n%s\nreport: %s" % (summary, os.path.join(out, "report.html")))
    if args.fail_on and any(RANK[f.severity] <= RANK[args.fail_on] for f in findings.sorted()):
        return 3
    return 0


def cmd_compare(args) -> int:
    try:
        res = cmpmod.compare(cmpmod.load_analysis(args.old), cmpmod.load_analysis(args.new))
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    lines = cmpmod.format_compare(res)
    print("\n".join(lines))
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "baseline_compare.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        rpt.write_json(res, os.path.join(args.out, "baseline_compare.json"))
    return 0


def cmd_verify(args) -> int:
    from xfa.verify import format_result, verify_case
    res = verify_case(args.case, progress=None if args.quiet else
                      (lambda n: print("  %d files checked..." % n, file=sys.stderr)))
    print("\n".join(format_result(res)))
    return 0 if res["ok"] else 1


def cmd_iocs(args) -> int:
    errors = []
    s, loaded = load_iocs(collect_ioc_files(None, args), errors)
    for e in errors:
        print("warning: %s" % e, file=sys.stderr)
    print("%d indicators from %d file(s): %s" % (s.total(), len(loaded), ", ".join("%s %d" % (k, v) for k, v in s.counts().items())))
    if args.list:
        for kind, vals in s.values.items():
            for v, refs in sorted(vals.items()):
                print("%s\t%s\t%s" % (kind, v, "; ".join(refs)))
    rc = 0
    for v in args.check or []:
        kind = guess_kind(v)
        hits = [{"domain": s.match_host, "ip": s.match_ip, "url": s.match_url}[kind](v)] if kind in ("domain", "ip", "url") else []
        if kind == "url" and url_key(v):       # the host alone may be on the list
            host = url_key(v)[0]
            hits.append(s.match_ip(host) or s.match_host(host))
        if kind in ("sha256", "sha1", "md5"):
            r = s.match_hash(v)
            hits.append((r[1], r[2]) if r else None)
        for k in ("process", "email", "file_name", "file_path"):
            refs = s.match_exact(k, v)
            hits.append((v, refs) if refs else None)
        hits = [h for h in hits if h]
        for h in hits:
            rc = 3
            print("MATCH   %s  ->  %s  (%s)" % (v, h[0], "; ".join(h[1])))
        if not hits:
            print("no match  %s" % v)
    return rc


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="xgs_analyzer.py", description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")

    def ioc_opts(p):
        p.add_argument("--ioc", action="append", metavar="FILE", help="extra indicator file (STIX2, or text: one value per line)")
        p.add_argument("--ioc-dir", action="append", metavar="DIR", help="load every indicator file in DIR")
        p.add_argument("--no-bundled-iocs", action="store_true", help="do not load the list in iocs/")

    a = sub.add_parser("analyze", help="analyze a case folder")
    a.add_argument("case")
    a.add_argument("--out", metavar="DIR", help="output folder (default: <case>_analysis_<UTC> next to the case)")
    ioc_opts(a)
    a.add_argument("--no-case-iocs", action="store_true", help="ignore the indicator files copied into the case")
    a.add_argument("--baseline", metavar="PATH", help="analysis of an earlier case or a clean firewall to compare with")
    a.add_argument("--sweep-budget-mb", type=int, default=4096, help="most MiB the indicator sweep reads (default 4096)")
    a.add_argument("--no-sweep", action="store_true", help="skip the indicator sweep")
    a.add_argument("--fail-on", choices=SEVERITIES, help="exit with status 3 if a finding of this severity or worse exists")
    a.add_argument("--force", action="store_true", help="allow --out inside a finalized case")
    a.add_argument("--quiet", action="store_true", help="print one summary line")
    a.set_defaults(func=cmd_analyze)

    c = sub.add_parser("compare", help="compare two analyses")
    c.add_argument("old")
    c.add_argument("new")
    c.add_argument("--out", metavar="DIR")
    c.set_defaults(func=cmd_compare)

    v = sub.add_parser("verify", help="check a finalized case against SHA256SUMS and the hash saved next to it")
    v.add_argument("case")
    v.add_argument("--quiet", action="store_true")
    v.set_defaults(func=cmd_verify)

    i = sub.add_parser("iocs", help="load indicator files and look values up")
    ioc_opts(i)
    i.add_argument("--check", nargs="+", metavar="VALUE", help="domains, IP addresses, URLs, hashes, file or process names")
    i.add_argument("--list", action="store_true", help="print every indicator")
    i.set_defaults(func=cmd_iocs)

    sub.add_parser("version", help="print the version and a digest of the analyzer's code").set_defaults(
        func=lambda a: print("xgs_analyzer %s (code sha256 %s)" % (VERSION, analyzer_digest())) or 0)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    if hasattr(args, "no_case_iocs") is False:
        args.no_case_iocs = True
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
