"""Android analysis end to end on synthetic cases, plus parser edge cases."""
import csv
import os
import shutil

import helpers
import fixtures as F
from mfa import android as A

INFECTED_EXPECTED = {
    # known-bad indicators
    "AND-IOC-PACKAGE", "AND-IOC-PROCESS", "AND-IOC-APKHASH", "AND-IOC-CONN", "AND-IOC-PROXY", "AND-IOC-APK-NET",
    "SWEEP-IOC", "MVT-DETECTED", "APK-FAM-MSF", "SCAN-YARA",
    # backdoors, remote access, hooking, root
    "AND-ADB-TCP", "AND-LISTEN", "AND-PROC-NETCAT", "AND-PROC-FRIDA", "AND-PROC-WRITABLE", "AND-TMP-EXEC",
    "AND-WRAP-PROP", "AND-ROOT-SU", "AND-ROOT-MODULES", "AND-ROOT-SELINUX", "AND-PROC-ROOTD", "AND-ROOT-APP",
    "AND-BOOTLOADER",
    # spyware / stalkerware behaviour
    "AND-APP-RISK", "AND-MIC-ACTIVE", "AND-VPN-ALWAYS-ON", "AND-USER-CA", "AND-PROXY", "AND-WIFI-PROXY",
    "AND-STORAGE-APK", "AND-VERIFY-OFF", "AND-LOG-FRIDA",
}


class AndroidCaseTests(helpers.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.inf = F.make_android_case(cls.tmp, infected=True)
        cls.clean = F.make_android_case(cls.tmp, infected=False)
        cls.out_inf = os.path.join(cls.tmp, "out_inf")
        cls.out_clean = os.path.join(cls.tmp, "out_clean")
        cls.rc_inf = helpers.run_cli("analyze", cls.inf, "--out", cls.out_inf, "--no-bundled-iocs", "--quiet")
        # the clean case runs with the bundled IOC sets: they must not raise false alarms
        cls.rc_clean = helpers.run_cli("analyze", cls.clean, "--out", cls.out_clean, "--quiet")
        cls.r_inf = helpers.load_result(cls.out_inf)
        cls.r_clean = helpers.load_result(cls.out_clean)

    def test_exit_codes(self):
        self.assertEqual(self.rc_inf[0], 0, self.rc_inf[2])
        self.assertEqual(self.rc_clean[0], 0, self.rc_clean[2])

    def test_infected_rules(self):
        missing = INFECTED_EXPECTED - helpers.rules_of(self.r_inf)
        self.assertEqual(missing, set())
        self.assertTrue(self.r_inf["verdict"].startswith("KNOWN-BAD"))
        self.assertEqual(self.r_inf["errors"], [])

    def test_clean_has_no_alerts(self):
        self.assertEqual(helpers.rules_of(self.r_clean, "LOW"), set())
        self.assertEqual(self.r_clean["errors"], [])
        self.assertGreater(self.r_clean["meta"]["ioc_total"], 1000)

    def test_app_scores(self):
        apps = {a["package"]: a for a in self.r_inf["apps"]}
        self.assertEqual(apps[F.SPY_PKG]["severity"], "HIGH")
        self.assertEqual(apps[F.RAT_PKG]["severity"], "HIGH")
        self.assertIn(apps[F.GOOD_PKG]["severity"], (None, "", "LOW"))

    def test_timeline_in_utc(self):
        with open(os.path.join(self.out_inf, "timeline.csv"), encoding="utf-8") as fh:
            rows = list(csv.reader(fh))
        # dumpsys package firstInstallTime 2026-12-01 03:14:16 is device time (Europe/Berlin, UTC+1 in December)
        self.assertIn(["2026-12-01T02:14:16Z", "yes", "app installed", F.SPY_PKG],
                      [[r[0], r[1], r[3], r[4]] for r in rows[1:]])

    def test_outputs(self):
        for fn in ("findings.json", "findings.txt", "report.html", "apps.csv", "observables.csv", "timeline.csv", "SHA256SUMS"):
            self.assertTrue(os.path.isfile(os.path.join(self.out_inf, fn)), fn)

    def test_evidence_points_into_case(self):
        for f in self.r_inf["findings"]:
            for e in f["evidence"]:
                self.assertFalse(os.path.isabs(e["file"]) and not e["file"].startswith(self.inf), e)


class AndroidEdgeCaseTests(helpers.TempCase):
    def _case(self, name):
        case = F.make_android_case(self.tmp, infected=False, name=name)
        return case

    def _analyze(self, case):
        out = case + "_out"
        rc, _, err = helpers.run_cli("analyze", case, "--out", out, "--no-bundled-iocs", "--quiet")
        self.assertEqual(rc, 0, err)
        return helpers.load_result(out)

    def test_launcher_query_error_falls_back(self):
        # an old device without "cmd package query-activities" must not make every app look hidden
        case = self._case("launcher_error")
        with open(os.path.join(case, "packages", "launcher_activities.txt"), "w") as fh:
            fh.write("== android.intent.category.LAUNCHER\n/system/bin/sh: cmd: not found\n")
        r = self._analyze(case)
        apps = {a["package"]: a for a in r["apps"]}
        self.assertTrue(apps[F.GOOD_PKG]["launcher"])
        self.assertNotIn("no_launcher", [s["code"] for s in apps[F.GOOD_PKG]["signals"]])

    def test_user_ca_permission_denied_is_a_gap(self):
        case = self._case("ca_denied")
        with open(os.path.join(case, "device", "user_ca_certs.txt"), "w") as fh:
            fh.write("ls: /data/misc/user/0/cacerts-added: Permission denied\n")
        r = self._analyze(case)
        self.assertTrue(any(c["area"] == "user CA certificates" and c["status"] == "partial" for c in r["coverage"]))

    def test_hostile_text_is_sanitized(self):
        case = self._case("hostile")
        with open(os.path.join(case, "device", "settings_global.txt"), "a") as fh:
            fh.write("http_proxy=<script>alert(1)</script>\x1b[31m:8080\n")
        r = self._analyze(case)
        with open(os.path.join(case + "_out", "report.html"), encoding="utf-8") as fh:
            html = fh.read()
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("\x1b", html)
        self.assertIn("AND-PROXY", helpers.rules_of(r))

    def test_missing_folders_are_coverage_gaps(self):
        case = self._case("sparse")
        for d in ("dumpsys", "logcat", "files"):
            shutil.rmtree(os.path.join(case, d), ignore_errors=True)
        r = self._analyze(case)
        self.assertEqual(r["errors"], [])
        self.assertTrue(any(c["status"] == "missing" for c in r["coverage"]))


class ParserTests(helpers.TempCase):
    def test_ps_z(self):
        out = A.parse_ps_z("LABEL USER PID PPID VSZ RSS WCHAN ADDR S NAME\n"
                           "u:r:magisk:s0 root 999 1 1 1 0 0 S magiskd\nbogus line\n")
        self.assertEqual(out, [{"label": "u:r:magisk:s0", "user": "root", "pid": "999", "cmd": "magiskd"}])

    def test_ls_lR(self):
        ents = A.parse_ls_lR("/data/local/tmp:\ntotal 1\n-rwxr-xr-x 1 shell shell 10 2026-12-01 10:00 a b.sh\n"
                             "lrwxrwxrwx 1 shell shell 3 2026-12-01 10:00 l -> /x\n")
        names = sorted(e["name"] for e in ents)
        self.assertEqual(names, ["a b.sh", "l"])

    def test_component_names(self):
        self.assertEqual(A.expand_component("com.a/.B"), ("com.a", "com.a.B"))
        self.assertEqual(A.expand_component("com.a/com.x.B"), ("com.a", "com.x.B"))
        self.assertEqual(A.parse_component_list("com.a/.X:com.b/c.Y"), [("com.a", "com.a.X"), ("com.b", "c.Y")])


if __name__ == "__main__":
    import unittest
    unittest.main()
