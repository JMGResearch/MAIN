"""CLI behaviour: verify, compare, baseline, --fail-on, output placement, CSV and report safety."""
import csv
import os

import helpers
import fixtures as F
from mfa import util


class VerifyTests(helpers.TempCase):
    def test_ok_then_tampered(self):
        case = F.make_android_case(self.tmp, infected=False, name="case with space")
        F.finalize_case(case)
        rc, out, _ = helpers.run_cli("verify", case, "--quiet")
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT: OK", out)
        with open(os.path.join(case, "device", "getprop.txt"), "a") as fh:
            fh.write("[x]: [y]\n")
        rc, out, _ = helpers.run_cli("verify", case, "--quiet")
        self.assertEqual(rc, 1)
        self.assertIn("device/getprop.txt", out)

    def test_rewritten_manifest_is_caught_by_anchor(self):
        case = F.make_android_case(self.tmp, infected=False, name="anchor")
        F.finalize_case(case)
        with open(os.path.join(case, "device", "getprop.txt"), "a") as fh:
            fh.write("[x]: [y]\n")
        # re-hash everything (as someone covering their tracks would), but the anchor outside stays
        with open(case + ".manifest.sha256") as fh:
            anchor = fh.read()
        F.finalize_case(case)
        with open(case + ".manifest.sha256", "w") as fh:
            fh.write(anchor)
        rc, out, _ = helpers.run_cli("verify", case, "--quiet")
        self.assertEqual(rc, 1)
        self.assertIn("anchor", out.lower())

    def test_added_file_is_reported(self):
        case = F.make_android_case(self.tmp, infected=False, name="added")
        F.finalize_case(case)
        with open(os.path.join(case, "late.txt"), "w") as fh:
            fh.write("x")
        rc, out, _ = helpers.run_cli("verify", case, "--quiet")
        self.assertIn("late.txt", out)


class AnalyzeCliTests(helpers.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.inf = F.make_android_case(cls.tmp, infected=True)
        cls.clean = F.make_android_case(cls.tmp, infected=False)

    def test_refuses_to_write_into_finalized_case(self):
        case = F.make_android_case(self.tmp, infected=False, name="final")
        F.finalize_case(case)
        rc, _, err = helpers.run_cli("analyze", case, "--out", os.path.join(case, "analysis"), "--no-bundled-iocs", "--quiet")
        self.assertEqual(rc, 2)
        self.assertIn("finalized", err)

    def test_default_output_next_to_case(self):
        rc, out, _ = helpers.run_cli("analyze", self.clean, "--no-bundled-iocs", "--quiet")
        self.assertEqual(rc, 0)
        outdir = out.strip().rsplit("output: ", 1)[1]
        self.assertEqual(os.path.dirname(outdir), os.path.dirname(self.clean))
        self.assertTrue(os.path.basename(outdir).startswith("android_clean_analysis_"))

    def test_fail_on(self):
        out = os.path.join(self.tmp, "fail_on")
        rc, _, _ = helpers.run_cli("analyze", self.inf, "--out", out, "--no-bundled-iocs", "--quiet", "--fail-on", "HIGH")
        self.assertEqual(rc, 3)
        out2 = os.path.join(self.tmp, "fail_on_clean")
        rc, _, _ = helpers.run_cli("analyze", self.clean, "--out", out2, "--no-bundled-iocs", "--quiet", "--fail-on", "LOW")
        self.assertEqual(rc, 0)

    def test_compare_and_baseline(self):
        o1, o2 = os.path.join(self.tmp, "base"), os.path.join(self.tmp, "new")
        helpers.run_cli("analyze", self.clean, "--out", o1, "--no-bundled-iocs", "--quiet")
        rc, out, err = helpers.run_cli("analyze", self.inf, "--out", o2, "--no-bundled-iocs", "--baseline", o1)
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.isfile(os.path.join(o2, "baseline_compare.txt")))
        rc, out, _ = helpers.run_cli("compare", o1, o2)
        self.assertEqual(rc, 0)
        self.assertIn(F.SPY_PKG, out)
        self.assertIn("Installed app matches a known-bad package name", out)
        self.assertIn("+ com.topjohnwu.magisk installer=", out)

    def test_platform_override_and_bad_case(self):
        rc, _, err = helpers.run_cli("analyze", os.path.join(self.tmp, "nope"))
        self.assertEqual(rc, 2)
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        rc, _, err = helpers.run_cli("analyze", empty, "--no-bundled-iocs")
        self.assertEqual(rc, 2)
        self.assertIn("--platform", err)


class CsvTests(helpers.TempCase):
    def test_formula_cells_are_neutralized(self):
        self.assertEqual(util.csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(util.csv_cell("+1"), "'+1")
        self.assertEqual(util.csv_cell("-x"), "'-x")
        self.assertEqual(util.csv_cell("@SUM"), "'@SUM")
        self.assertEqual(util.csv_cell("plain"), "plain")
        self.assertEqual(util.csv_cell(5), 5)

    def test_apps_csv_written_safely(self):
        case = F.make_android_case(self.tmp, infected=True, name="csvcase")
        out = case + "_out"
        helpers.run_cli("analyze", case, "--out", out, "--no-bundled-iocs", "--quiet")
        with open(os.path.join(out, "apps.csv"), encoding="utf-8") as fh:
            for row in csv.reader(fh):
                for cell in row:
                    self.assertFalse(cell[:1] in ("=", "+", "@"), row)


if __name__ == "__main__":
    import unittest
    unittest.main()
