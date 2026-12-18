"""The acquisition scripts: syntax, shellcheck, and full runs against mock device tools.

The mocks (tests/mocks/mockdev.py) answer like adb / libimobiledevice / pymobiledevice3 / MVT from a
synthetic case folder, so both scripts run end to end - collection, YARA, analysis, manifest - without
a phone, network or root."""
import json
import os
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
class EndToEndTests(helpers.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bin = os.path.join(cls.tmp, "bin")
        os.makedirs(cls.bin)
        for t in MOCK_TOOLS:
            os.symlink(MOCK, os.path.join(cls.bin, t))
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
        for k in ("ANDROIDQF", "MVT_DATA_FOLDER", "MVT_VT_API_KEY", "VT_API_KEY"):
            env.pop(k, None)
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

    def test_android_infected(self):
        ioc = os.path.join(self.dev, "android_inf", "iocs", "test_indicators.stix2")
        rc, log, case, unknown = self.run_script(SCRIPTS[0], "a_inf", "android_inf", "TEST0001",
                                                 "--skip-androidqf", "--skip-backup", "--apks", "3p", "-i", ioc,
                                                 "--note", "test run")
        r = self.check_case(rc, log, case, unknown)
        rules = helpers.rules_of(r)
        for want in ("AND-IOC-PACKAGE", "AND-IOC-APKHASH", "AND-IOC-PROCESS", "APK-FAM-MSF", "AND-PROC-NETCAT", "AND-APP-RISK"):
            self.assertIn(want, rules)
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


if __name__ == "__main__":
    unittest.main()
