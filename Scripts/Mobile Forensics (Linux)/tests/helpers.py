"""Shared test helpers: import paths, a temp folder per test class, and running the analyzer CLI."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

ANALYZER = os.path.join(ROOT, "forensic_analyzer.py")
RULES = os.path.join(ROOT, "rules", "mobile_threats.yar")


def run_cli(*args, timeout=600):
    """forensic_analyzer.py ARGS... -> (exit code, stdout, stderr)"""
    p = subprocess.run([sys.executable, "-I", ANALYZER] + [str(a) for a in args],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def load_result(out_dir):
    with open(os.path.join(out_dir, "findings.json"), encoding="utf-8") as fh:
        return json.load(fh)


def rules_of(result, min_severity="INFO"):
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    lim = order.index(min_severity)
    return {f["rule"] for f in result["findings"] if order.index(f["severity"]) <= lim}


class TempCase(unittest.TestCase):
    """A temp folder shared by the tests of one class (removed afterwards)."""

    tmp = ""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mfa_test_")

    @classmethod
    def tearDownClass(cls):
        # finalized cases are made read-only by some tests: restore write access before removing
        for d, dirs, files in os.walk(cls.tmp):
            for n in dirs + files:
                try:
                    os.chmod(os.path.join(d, n), 0o700)
                except OSError:
                    pass
        shutil.rmtree(cls.tmp, ignore_errors=True)
