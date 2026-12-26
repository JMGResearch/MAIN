"""Comparison with a clean firewall, the integrity check of a case, and the indicator tools."""
import copy
import hashlib
import json
import os
import re
import unittest

import fakefw
import helpers as H


class CompareTests(H.TempCase):
    BOOT = "disk\tarea\toffset\tbytes\tsha256\nsda\tboot code\t0\t440\t%s\n"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.old = H.write_case(os.path.join(cls.tmp, "old"), H.clean(), extra={"firmware/bios_region.bin": fakefw.firmware(), "disk/boot_areas.tsv": cls.BOOT % ("a" * 64)})
        H.analyze(cls.old)

    def changed(self):
        s = copy.deepcopy(H.clean())
        s["files/sha256"][0] = "%064x  /bin/busybox" % 12345
        s["files/sha256"].append("%064x  /usr/bin/extra" % 12346)
        s["kernel/modules"].append("extra 16384 1 - Live 0x0")
        s["access/accounts"].insert(3, "extra:x:1001:1001::/:/bin/sh")
        s["access/ssh_keys"].append(H.KEY.replace("B" * 43, "D" * 43) + " x")
        s["persist/cron"][-1:] = ["5 5 * * * /scripts/part07.sh", ""]
        s["files/suid"].append(H.f_line("/bin/extra", "4755"))
        s["proc/ssh_maps"].append("7f04-7f05 r-xp 00000000 08:02 13 /usr/lib/extra.so")
        return s

    def test_differences_from_a_clean_firewall(self):
        new = H.write_case(os.path.join(self.tmp, "new"), self.changed(),
                           extra={"firmware/bios_region.bin": fakefw.firmware(b"x"), "disk/boot_areas.tsv": self.BOOT % ("b" * 64)})
        res, _ = H.analyze(new, "--baseline", self.old + "_out")
        self.assertEqual({r for r in H.rules_of(res, "MEDIUM") if r.startswith("BASE-")},
                         {"BASE-NEWFILE", "BASE-FILE", "BASE-MODULE", "BASE-ACCOUNT", "BASE-KEY", "BASE-JOB", "BASE-SUID", "BASE-SSHLIB", "BASE-FIRMWARE", "BASE-BOOT"})
        self.assertEqual(H.titles(res, "BASE-NEWFILE"), ["1 file(s) in system folders do not exist on the comparison system"])
        with open(new + "_out/baseline_compare.txt", encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("+ /usr/bin/extra", text)
        self.assertIn("~ /bin/busybox", text)

    def test_other_version_weakens_the_findings(self):
        s = self.changed()
        s["sophos/showfw"][1] = "SFOS 23.0.2 MR-2-Build700"
        new = H.write_case(os.path.join(self.tmp, "newer"), s, session={"prompt": "", "status": "complete"})
        res, _ = H.analyze(new, "--baseline", self.old + "_out")
        sev = {f["rule"]: f["severity"] for f in res["findings"]}
        self.assertEqual((sev["BASE-FILE"], sev["BASE-ACCOUNT"]), ("LOW", "MEDIUM"))

    def test_same_system_has_no_differences(self):
        again = H.write_case(os.path.join(self.tmp, "again"), H.clean(), extra={"firmware/bios_region.bin": fakefw.firmware(), "disk/boot_areas.tsv": self.BOOT % ("a" * 64)})
        res, _ = H.analyze(again, "--baseline", self.old + "_out")
        self.assertEqual(H.rules_of(res), {"SSH-KEYS"})
        rc, out, _ = H.run_cli("compare", self.old + "_out", again + "_out", "--out", os.path.join(self.tmp, "cmp"))
        self.assertEqual(rc, 0)
        self.assertIn("New findings: 0", out)
        self.assertNotRegex(out, r"[1-9]\d* (added|removed|changed)")
        with open(os.path.join(self.tmp, "cmp", "baseline_compare.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["areas"], {})

    def test_missing_baseline_is_a_note_not_a_crash(self):
        new = H.write_case(os.path.join(self.tmp, "nobase"), H.clean())
        res, _ = H.analyze(new, "--baseline", "/nonexistent")
        self.assertIn("comparison", [c["area"] for c in res["coverage"] if c["status"] == "missing"])


class VerifyTests(H.TempCase):
    def case(self, name):
        folder = H.write_case(os.path.join(self.tmp, name), H.clean())
        lines = []
        for d, _, files in os.walk(folder):
            for fn in files:
                p = os.path.join(d, fn)
                with open(p, "rb") as fh:
                    lines.append("%s  ./%s\n" % (hashlib.sha256(fh.read()).hexdigest(), os.path.relpath(p, folder)))
        with open(os.path.join(folder, "SHA256SUMS"), "w") as fh:
            fh.writelines(sorted(lines))
        with open(folder + ".manifest.sha256", "w") as fh:
            fh.write("%s  %s/SHA256SUMS\n" % (hashlib.sha256("".join(sorted(lines)).encode()).hexdigest(), name))
        return folder

    def test_untouched(self):
        rc, out, _ = H.run_cli("verify", self.case("v_ok"))
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT: OK", out)

    def test_changed_missing_and_forged(self):
        a = self.case("v_changed")
        with open(os.path.join(a, "collected/net/resolver.txt"), "a") as fh:
            fh.write("x")
        os.remove(os.path.join(a, "collected/boot/usb.txt"))
        rc, out, _ = H.run_cli("verify", a)
        self.assertEqual(rc, 1)
        self.assertIn("mismatched: collected/net/resolver.txt", out)
        self.assertIn("missing: collected/boot/usb.txt", out)
        b = self.case("v_forged")       # the list inside the case was rewritten to fit the change
        with open(os.path.join(b, "SHA256SUMS"), "a") as fh:
            fh.write("%s  ./x\n" % ("0" * 64))
        rc, out, _ = H.run_cli("verify", b)
        self.assertEqual(rc, 1)
        self.assertIn("MISMATCH", out)

    def test_analysis_never_writes_into_a_finalized_case(self):
        folder = self.case("v_final")
        rc, _, err = H.run_cli("analyze", folder, "--out", os.path.join(folder, "analysis"))
        self.assertEqual(rc, 2)
        self.assertIn("finalized", err)
        self.assertFalse(os.path.exists(os.path.join(folder, "analysis")))
        self.assertEqual(H.run_cli("verify", folder)[0], 0)


class IndicatorTests(H.TempCase):
    def test_lookup(self):
        rc, out, _ = H.run_cli("iocs", "--check", "www.ragnarokfromasgard.com", "/lib/libsophos.so", "C71CD27EFCDB8C44AB8C29D51F033A22", "43.229.55.44", "http://sophoswarehouse.com/x")
        self.assertEqual((rc, out.count("MATCH   ")), (3, 5), out)
        rc, out, _ = H.run_cli("iocs", "--check", "sophos.com", "example.com", "192.168.1.1", "/bin/sh", "0" * 64)
        self.assertEqual((rc, out.count("no match")), (0, 5), out)

    def test_own_lists(self):
        plain = os.path.join(self.tmp, "mine.txt")
        with open(plain, "w") as fh:
            fh.write("# my list\nbad[.]example  # defanged\n198.51.100.77\n%s\n203.0.113.0/24\ngithub.com\n" % ("1" * 64))
        rc, out, err = H.run_cli("iocs", "--no-bundled-iocs", "--ioc", plain, "--check", "x.bad.example", "198.51.100.77", "http://198.51.100.77:81/a", "1" * 64)
        self.assertEqual((rc, out.count("MATCH   ")), (3, 4), out)
        self.assertIn("2 line(s) of the indicator lists are not used", err)
        self.assertIn("203.0.113.0/24", err)
        s = H.clean()
        s["logs/syslog.log"].append("Dec 24 10:00:01 fw dns: x.bad.example 198.51.100.77")
        res, _ = H.analyze(H.write_case(os.path.join(self.tmp, "own"), s), "--ioc", plain)
        self.assertEqual({f["subject"] for f in res["findings"] if f["rule"] == "SWEEP-IOC"}, {"bad.example", "198.51.100.77"})
        self.assertTrue([c for c in res["coverage"] if "203.0.113.0/24" in c["detail"]])

    def test_bundled_list_is_valid_and_sourced(self):
        with open(H.IOCS, encoding="utf-8") as fh:
            bundle = json.load(fh)
        ids = [o["id"] for o in bundle["objects"]]
        self.assertEqual(len(ids), len(set(ids)))
        with open(os.path.join(H.ROOT, "iocs", "SOURCES.md"), encoding="utf-8") as fh:
            doc = fh.read()
        values = 0
        for o in bundle["objects"]:
            if o["type"] == "indicator":
                for v in re.findall(r"= '((?:[^'\\]|\\.)*)'", o["pattern"]):
                    values += 1
                    self.assertIn(v.replace("\\\\", "\\"), doc, "not listed in SOURCES.md")
        self.assertGreaterEqual(values, 30)


if __name__ == "__main__":
    unittest.main()
