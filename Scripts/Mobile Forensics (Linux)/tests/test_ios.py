"""iOS analysis end to end on synthetic cases, plus parser edge cases."""
import os

import helpers
import fixtures as F

INFECTED_EXPECTED = {
    "IOS-IOC-APP", "IOS-IOC-APP-HISTORY", "IOS-IOC-PROCESS", "IOS-IOC-PROFILE", "IOS-IOC-PROXY", "SWEEP-IOC",
    "IOS-JB-APP", "IOS-JB-FILES", "IOS-JB-LOG", "IOS-JB-PROC", "IOS-ODD-PROCPATH", "IOS-SHUTDOWN-LOG",
    "IOS-MDM-UNREMOVABLE", "IOS-PROFILE-PAYLOAD", "IOS-PROXY", "IOS-SIDELOADED-APP", "IOS-ENTERPRISE-PROFILE",
    "IOS-SUPERVISED", "IOS-WIFI-SYNC", "IOS-DEVMODE", "IOS-NO-PASSCODE", "IOS-OLD-VERSION",
}


class IOSCaseTests(helpers.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # the default infected case name has spaces and parentheses (SQLite URI and path handling)
        cls.inf = F.make_ios_case(cls.tmp, infected=True)
        cls.clean = F.make_ios_case(cls.tmp, infected=False)
        cls.out_inf = os.path.join(cls.tmp, "out inf")
        cls.out_clean = os.path.join(cls.tmp, "out_clean")
        cls.rc_inf = helpers.run_cli("analyze", cls.inf, "--out", cls.out_inf, "--no-bundled-iocs", "--quiet")
        cls.rc_clean = helpers.run_cli("analyze", cls.clean, "--out", cls.out_clean, "--quiet")
        cls.r_inf = helpers.load_result(cls.out_inf)
        cls.r_clean = helpers.load_result(cls.out_clean)

    def test_exit_codes(self):
        self.assertEqual(self.rc_inf[0], 0, self.rc_inf[2])
        self.assertEqual(self.rc_clean[0], 0, self.rc_clean[2])

    def test_platform_detected(self):
        self.assertEqual(self.r_inf["meta"]["platform"], "ios")

    def test_infected_rules(self):
        self.assertEqual(INFECTED_EXPECTED - helpers.rules_of(self.r_inf), set())
        self.assertEqual(self.r_inf["errors"], [])

    def test_clean_has_no_alerts(self):
        self.assertEqual(helpers.rules_of(self.r_clean, "MEDIUM"), set())
        self.assertEqual(self.r_clean["errors"], [])

    def test_profile_matched_by_identifier_and_payload_uuid(self):
        # indicators name a profile by identifier or, as MVT's do, by payload UUID (any letter case);
        # the UUID comes from the profile stub inside the backup
        subjects = {f["subject"].lower() for f in self.r_inf["findings"] if f["rule"] == "IOS-IOC-PROFILE"}
        self.assertIn("com.mdm.unknown.profile", subjects)
        self.assertIn(F.PROFILE_UUID.lower(), subjects)

    def test_backup_was_read(self):
        # the proxy comes from preferences.plist inside the backup (found through Manifest.db)
        f = [x for x in self.r_inf["findings"] if x["rule"] == "IOS-PROXY"]
        self.assertTrue(f and "3128" in f[0]["title"], f)


class IOSEdgeCaseTests(helpers.TempCase):
    def _devmode(self, text):
        case = F.make_ios_case(self.tmp, infected=False, name="dev_%d" % abs(hash(text)))
        with open(os.path.join(case, "device", "developer_mode.txt"), "w") as fh:
            fh.write(text)
        out = case + "_out"
        rc, _, err = helpers.run_cli("analyze", case, "--out", out, "--no-bundled-iocs", "--quiet")
        self.assertEqual(rc, 0, err)
        return "IOS-DEVMODE" in helpers.rules_of(helpers.load_result(out))

    def test_developer_mode_formats(self):
        self.assertTrue(self._devmode("true\n"))
        self.assertTrue(self._devmode("DeveloperModeStatus: true\n"))
        self.assertFalse(self._devmode("false\n"))
        # an error message that merely contains the word must not count
        self.assertFalse(self._devmode("ERROR: lockdown raise_on_error=True failed\n"))


if __name__ == "__main__":
    import unittest
    unittest.main()
