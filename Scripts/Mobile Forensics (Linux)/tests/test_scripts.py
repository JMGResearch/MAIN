"""The acquisition scripts: syntax, shellcheck, and full runs against mock device tools.

The mocks (tests/mocks/mockdev.py) answer like adb / libimobiledevice / pymobiledevice3 / androidqf /
MVT from a synthetic case folder, so both scripts run end to end - collection, YARA, analysis,
manifest - without a phone, network or root.

RealMvtTests run the same scripts with the real mvt-android and mvt-ios in place of the MVT mock, so
MVT parses the bugreport, the adb backup, the androidqf acquisition and the iOS backup and its alerts
reach the analyzer. They need MVT: set MFA_REAL_MVT_BIN to the folder holding mvt-android and mvt-ios
(for example a virtualenv's bin), or have them on PATH. Without MVT they are skipped, unless
MFA_REQUIRE_REAL_MVT=1 (as in CI), which turns the skip into a failure. MVT runs with network access
off and its data and settings folders in the test's temporary folder.
"""
import glob
import json
import os
import shlex
import shutil
import subprocess
import sys
import unittest

import helpers
import fixtures as F

BASH = shutil.which("bash")
SCRIPTS = [os.path.join(helpers.ROOT, n) for n in ("android_forensic.sh", "ios_forensic.sh")]
MOCK = os.path.join(helpers.HERE, "mocks", "mockdev.py")
MOCK_TOOLS = ("adb", "mvt-android", "mvt-ios", "idevice_id", "ideviceinfo", "idevicepair", "idevicebackup2",
              "ideviceinstaller", "ideviceprovision", "idevicecrashreport", "idevicesyslog", "idevicediagnostics",
              "idevicedate", "pymobiledevice3")
UDID = "00008110-001234567890801E"
MVT_BANNER = "MVT - Mobile Verification Toolkit"


def real_mvt_bin() -> str:
    """Folder with the real mvt-android and mvt-ios, or ''."""
    d = os.environ.get("MFA_REAL_MVT_BIN", "")
    if not d:
        w = shutil.which("mvt-android")
        d = os.path.dirname(w) if w else ""
    if d and all(os.access(os.path.join(d, t), os.X_OK) for t in ("mvt-android", "mvt-ios")):
        return os.path.abspath(d)
    return ""


def mvt_alerts(case: str, check: str, fn: str):
    """Alerts in mvt/<check>/<fn> ([] if MVT wrote no such file)."""
    p = os.path.join(case, "mvt", check, fn)
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


@unittest.skipUnless(BASH, "bash is not installed")
class SyntaxTests(unittest.TestCase):
    def test_bash_syntax(self):
        for s in SCRIPTS:
            with self.subTest(script=os.path.basename(s)):
                p = subprocess.run([BASH, "-n", s], stderr=subprocess.PIPE, universal_newlines=True)
                self.assertEqual(p.returncode, 0, p.stderr)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck is not installed")
    def test_shellcheck(self):
        p = subprocess.run(["shellcheck", "-S", "warning"] + SCRIPTS, stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_help(self):
        for s in SCRIPTS:
            p = subprocess.run([BASH, s, "--help"], stdout=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(p.returncode, 0)
            self.assertIn("--skip-analysis", p.stdout)
            self.assertIn("--no-builtin-yara", p.stdout)

    def test_bad_options_rejected(self):
        p = subprocess.run([BASH, SCRIPTS[0], "--baseline", "/nonexistent/x"], stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(p.returncode, 2)
        p = subprocess.run([BASH, SCRIPTS[1], "--note", "a\nb"], stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(p.returncode, 2)


@unittest.skipUnless(BASH and shutil.which("timeout") and shutil.which("sha256sum"), "needs bash, timeout, sha256sum")
class ScriptRuns(helpers.TempCase):
    """Runs the scripts with every device tool mocked; MVT_BIN, when set, supplies the real MVT."""
    MVT_BIN = ""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bin = os.path.join(cls.tmp, "bin")
        os.makedirs(cls.bin)
        for t in MOCK_TOOLS:
            real = cls.MVT_BIN and t in ("mvt-android", "mvt-ios")
            os.symlink(os.path.join(cls.MVT_BIN, t) if real else MOCK, os.path.join(cls.bin, t))
        # the script resolves the androidqf path with readlink -f, so the stand-in is a wrapper, not a symlink
        cls.androidqf = os.path.join(cls.bin, "androidqf")
        with open(cls.androidqf, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\nMOCK_TOOL=androidqf exec %s %s "$@"\n' % (shlex.quote(sys.executable), shlex.quote(MOCK)))
        os.chmod(cls.androidqf, 0o755)
        # python3 on PATH must be the interpreter running the tests (the scripts call "python3")
        os.symlink(sys.executable, os.path.join(cls.bin, "python3"))
        os.chmod(MOCK, 0o755)
        cls.dev = os.path.join(cls.tmp, "dev")
        F.make_android_case(cls.dev, infected=True, name="android_inf")
        F.make_android_case(cls.dev, infected=False, name="android_clean")
        F.make_ios_case(cls.dev, infected=True, name="ios_inf")
        F.make_ios_case(cls.dev, infected=False, name="ios_clean")

    def run_script(self, script, case_id, device, mock_id, *args):
        out = os.path.join(self.tmp, "cases")
        unhandled = os.path.join(self.tmp, "unhandled_%s.log" % case_id)
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get("PATH", ""),
                   MOCK_DEVICE=os.path.join(self.dev, device), MOCK_ID=mock_id, MOCK_UNHANDLED=unhandled)
        for k in ("ANDROIDQF", "MVT_DATA_FOLDER", "MVT_CONFIG_FOLDER", "MVT_VT_API_KEY", "VT_API_KEY", "MOCK_TOOL"):
            env.pop(k, None)
        if self.MVT_BIN:
            env.update(MVT_NETWORK_ACCESS_ALLOWED="false", MVT_DATA_FOLDER=os.path.join(self.tmp, "mvt", "data"),
                       MVT_CONFIG_FOLDER=os.path.join(self.tmp, "mvt", "config"))
        p = subprocess.run([BASH, script, "-c", case_id, "-o", out, "--offline"] + list(args), env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=900)
        case = os.path.join(out, case_id)
        with open(unhandled, "a+") as fh:
            fh.seek(0)
            unknown = fh.read()
        return p.returncode, p.stdout, case, unknown

    def check_case(self, rc, log, case, unknown):
        self.assertEqual(rc, 0, log[-3000:])
        self.assertEqual(unknown, "", "the script made a call the mocks do not know: " + unknown)
        rc2, out, _ = helpers.run_cli("verify", case, "--quiet")
        self.assertEqual(rc2, 0, out)
        with open(os.path.join(case, "FINDINGS.txt"), encoding="utf-8") as fh:
            findings = fh.read()
        self.assertIn("VERDICT:", findings)
        with open(os.path.join(case, "case_info.txt"), encoding="utf-8") as fh:
            info = fh.read()
        self.assertIn("script_version: 2.0.0", info)
        self.assertIn("analyzer:       forensic_analyzer", info)
        return helpers.load_result(os.path.join(case, "analysis"))


class EndToEndTests(ScriptRuns):
    def test_android_infected(self):
        ioc = os.path.join(self.dev, "android_inf", "iocs", "test_indicators.stix2")
        rc, log, case, unknown = self.run_script(SCRIPTS[0], "a_inf", "android_inf", "TEST0001",
                                                 "--androidqf", self.androidqf, "--apks", "3p", "-i", ioc,
                                                 "--note", "test run")
        r = self.check_case(rc, log, case, unknown)
        rules = helpers.rules_of(r)
        for want in ("AND-IOC-PACKAGE", "AND-IOC-APKHASH", "AND-IOC-PROCESS", "APK-FAM-MSF", "AND-PROC-NETCAT", "AND-APP-RISK"):
            self.assertIn(want, rules)
        # androidqf ran, its output was found and handed to MVT, and the adb backup was taken
        for rel in ("androidqf/acquisition.json", "androidqf/packages.json", "backup/backup.ab",
                    "mvt/androidqf/command.log", "mvt/backup/command.log", "mvt/bugreport/command.log"):
            self.assertTrue(os.path.isfile(os.path.join(case, rel)), rel)
        with open(os.path.join(case, "case_info.txt"), encoding="utf-8") as fh:
            self.assertIn("v0.0.0-mock", fh.read())
        if shutil.which("yara"):
            self.assertIn("SCAN-YARA", rules)
            self.assertTrue(os.path.isfile(os.path.join(case, "scans", "yara_mobile_threats.yar.txt")))
        with open(os.path.join(case, "logs", "main.log"), encoding="utf-8") as fh:
            self.assertIn("skipped a dumpsys service name that is not a plain name", fh.read())
        self.assertFalse(any("bad" in n and "name" in n for n in os.listdir(os.path.join(case, "dumpsys"))))
        for rel in ("packages/launcher_activities.txt", "packages/query_accessibility.txt", "device/processes_selinux.txt",
                    "device/user_ca_certs.txt", "bugreport/bugreport.zip", "analysis/report.html"):
            self.assertTrue(os.path.isfile(os.path.join(case, rel)), rel)

    def test_android_clean(self):
        rc, log, case, unknown = self.run_script(SCRIPTS[0], "a_clean", "android_clean", "TEST0001",
                                                 "--skip-androidqf", "--skip-backup", "--skip-bugreport", "--no-builtin-yara")
        r = self.check_case(rc, log, case, unknown)
        self.assertEqual(helpers.rules_of(r, "LOW"), set())
        self.assertFalse(any(n.startswith("yara_") for n in os.listdir(os.path.join(case, "scans"))))

    def test_android_skip_analysis(self):
        rc, log, case, unknown = self.run_script(SCRIPTS[0], "a_skip", "android_clean", "TEST0001",
                                                 "--skip-androidqf", "--skip-backup", "--skip-bugreport", "--skip-analysis",
                                                 "--apks", "none", "--sdcard", "none")
        self.assertEqual(rc, 0, log[-2000:])
        self.assertFalse(os.path.exists(os.path.join(case, "analysis")))
        with open(os.path.join(case, "FINDINGS.txt"), encoding="utf-8") as fh:
            self.assertIn("--skip-analysis", fh.read())

    def test_ios_infected(self):
        ioc = os.path.join(self.dev, "ios_inf", "iocs", "test_indicators.stix2")
        rc, log, case, unknown = self.run_script(SCRIPTS[1], "i_inf", "ios_inf", UDID, "--syslog-seconds", "1",
                                                 "--sysdiagnose", "-i", ioc)
        r = self.check_case(rc, log, case, unknown)
        rules = helpers.rules_of(r)
        for want in ("IOS-IOC-APP", "IOS-IOC-PROCESS", "IOS-MDM-UNREMOVABLE", "IOS-DEVMODE", "IOS-JB-APP", "IOS-PROXY"):
            self.assertIn(want, rules)
        for rel in ("profiles/cloud_configuration.txt", "device/developer_mode.txt", "backup/%s/Manifest.db" % UDID):
            self.assertTrue(os.path.isfile(os.path.join(case, rel)), rel)

    def test_ios_clean_with_baseline(self):
        rc, log, case, unknown = self.run_script(SCRIPTS[1], "i_clean", "ios_clean", UDID, "--syslog-seconds", "0")
        r = self.check_case(rc, log, case, unknown)
        self.assertEqual(helpers.rules_of(r, "MEDIUM"), set())
        # second run of the same phone with the first as baseline
        rc, log, case2, unknown = self.run_script(SCRIPTS[1], "i_clean2", "ios_clean", UDID, "--syslog-seconds", "0",
                                                  "--baseline", case)
        self.check_case(rc, log, case2, unknown)
        with open(os.path.join(case2, "analysis", "findings.json"), encoding="utf-8") as fh:
            self.assertIn("baseline", json.load(fh))


class RealMvtTests(ScriptRuns):
    """Both scripts with the real MVT (see the module docstring)."""
    MVT_BIN = real_mvt_bin()

    @classmethod
    def setUpClass(cls):
        if not cls.MVT_BIN:
            if os.environ.get("MFA_REQUIRE_REAL_MVT") == "1":
                raise AssertionError("MFA_REQUIRE_REAL_MVT=1 but no mvt-android/mvt-ios found (set MFA_REAL_MVT_BIN)")
            raise unittest.SkipTest("real MVT not installed (set MFA_REAL_MVT_BIN to run these)")
        super().setUpClass()

    def assert_real_mvt_ran(self, case, checks):
        for check in checks:
            with self.subTest(check=check):
                self.assertTrue(os.path.isfile(os.path.join(case, "mvt", check, "command.log")), check)
                logs = glob.glob(os.path.join(case, "logs", "mvt_check_%s*.log" % check))
                self.assertTrue(logs, check)
                with open(logs[0], encoding="utf-8", errors="replace") as fh:
                    self.assertIn(MVT_BANNER, fh.read())

    def ioc_values(self, alerts, level=None):
        return {(a.get("matched_indicator") or {}).get("value") for a in alerts
                if a.get("matched_indicator") and (level is None or a.get("level") == level)}

    def mvt_findings(self, r):
        return [f for f in r["findings"] if f["rule"].startswith("MVT-")]

    def test_android_infected_real_mvt(self):
        ioc = os.path.join(self.dev, "android_inf", "iocs", "test_indicators.stix2")
        rc, log, case, unknown = self.run_script(SCRIPTS[0], "ra_inf", "android_inf", "TEST0001",
                                                 "--androidqf", self.androidqf, "--apks", "3p", "-i", ioc)
        r = self.check_case(rc, log, case, unknown)
        self.assert_real_mvt_ran(case, ("bugreport", "backup", "androidqf"))
        # MVT's own indicator matches in each data source
        self.assertIn(F.C2_DOMAIN, self.ioc_values(mvt_alerts(case, "backup", "sms_detected.json"), "CRITICAL"))
        self.assertIn(F.RAT_PKG, self.ioc_values(mvt_alerts(case, "bugreport", "dumpsys_packages_detected.json"), "CRITICAL"))
        qf = self.ioc_values(mvt_alerts(case, "androidqf", "aqf_packages_detected.json"), "CRITICAL")
        self.assertIn(F.RAT_PKG, qf)
        self.assertIn("frida-server", self.ioc_values(mvt_alerts(case, "androidqf", "aqf_processes_detected.json")))
        # the analyzer keeps MVT's indicator matches and heuristics apart
        found = self.mvt_findings(r)
        detected = [f for f in found if f["rule"] == "MVT-DETECTED"]
        self.assertTrue(detected)
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in detected))
        self.assertTrue(any("mvt/backup/sms_detected.json" in e["file"] for f in detected for e in f["evidence"]))
        heur = [f for f in found if f["rule"] == "MVT-ALERT"]
        self.assertTrue(any("com.topjohnwu.magisk" in f["title"] + f["detail"] and f["severity"] == "MEDIUM" for f in heur))
        self.assertFalse(any("com.topjohnwu.magisk" in f["detail"] for f in detected))
        cov = {c["area"]: c["status"] for c in r["coverage"]}
        for check in ("bugreport", "backup", "androidqf"):
            self.assertEqual(cov.get("MVT check-%s" % check), "ok", cov)

    def test_android_clean_real_mvt(self):
        rc, log, case, unknown = self.run_script(SCRIPTS[0], "ra_clean", "android_clean", "TEST0001",
                                                 "--androidqf", self.androidqf, "--skip-bugreport", "--no-builtin-yara")
        r = self.check_case(rc, log, case, unknown)
        self.assert_real_mvt_ran(case, ("backup", "androidqf"))
        for d, _dirs, files in os.walk(os.path.join(case, "mvt")):
            for fn in files:
                if fn.endswith("_detected.json"):
                    with open(os.path.join(d, fn), encoding="utf-8") as fh:
                        self.assertFalse([a for a in json.load(fh) if a.get("matched_indicator")], fn)
        self.assertFalse([f for f in self.mvt_findings(r) if f["rule"] == "MVT-DETECTED"])
        self.assertEqual(helpers.rules_of(r, "HIGH"), set())

    def test_ios_infected_real_mvt(self):
        ioc = os.path.join(self.dev, "ios_inf", "iocs", "test_indicators.stix2")
        rc, log, case, unknown = self.run_script(SCRIPTS[1], "ri_inf", "ios_inf", UDID, "--syslog-seconds", "1",
                                                 "--sysdiagnose", "-i", ioc)
        r = self.check_case(rc, log, case, unknown)
        self.assert_real_mvt_ran(case, ("backup", "sysdiagnose"))
        self.assertIn(F.C2_DOMAIN, self.ioc_values(mvt_alerts(case, "backup", "sms_detected.json"), "CRITICAL"))
        self.assertIn(F.PROFILE_UUID, self.ioc_values(mvt_alerts(case, "backup", "configuration_profiles_detected.json"), "CRITICAL"))
        self.assertIn(F.C2_DOMAIN, self.ioc_values(mvt_alerts(case, "backup", "manifest_detected.json"), "HIGH"))
        detected = {(f["subject"], f["severity"]) for f in self.mvt_findings(r) if f["rule"] == "MVT-DETECTED"}
        self.assertIn(("sms", "CRITICAL"), detected)
        self.assertIn(("configuration_profiles", "CRITICAL"), detected)
        self.assertIn(("manifest", "HIGH"), detected)
        # the analyzer's own check of the profile in the backup agrees with MVT
        self.assertIn(F.PROFILE_UUID.lower(), {f["subject"].lower() for f in r["findings"] if f["rule"] == "IOS-IOC-PROFILE"})
        cov = {c["area"]: c["status"] for c in r["coverage"]}
        self.assertEqual(cov.get("MVT check-backup"), "ok", cov)
        self.assertNotEqual(cov.get("MVT check-sysdiagnose"), "missing", cov)


if __name__ == "__main__":
    unittest.main()
