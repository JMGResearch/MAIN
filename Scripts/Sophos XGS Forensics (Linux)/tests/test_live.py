"""xgs_forensic.sh on a running (fake) firewall, from the login to the sealed case. The runs start
side by side when the class starts; each test looks at one of them. Needs root."""
import concurrent.futures
import hashlib
import os
import re
import stat
import subprocess
import unittest

import fakefw
import helpers as H

QUIET = ["--no-clamav"]


@unittest.skipUnless(fakefw.able(), "needs root, namespaces and busybox")
class LiveTests(H.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.enter, cls.tree = {}, {}
        for name in ("clean", "bad", "raw"):
            cls.tree[name] = fakefw.build(os.path.join(cls.tmp, "fw_" + name), name != "clean")
            cls.enter[name] = fakefw.enter_script(cls.tree[name].root, os.path.join(cls.tmp, "enter_" + name))
        cls.disk = os.path.join(cls.tmp, "disk.img")
        fakefw.disk(cls.tree["raw"].root, cls.disk, os.path.join(cls.tmp, "w"))
        cls.loop = fakefw.loop(cls, cls.disk, "--read-only")
        cls.tree["raw"].block("sda", cls.loop, os.path.getsize(cls.disk) // 512)
        with open(fakefw.busybox(), "rb") as fh:
            cls.busybox = hashlib.sha256(fh.read()).hexdigest()
        cls.ioc = os.path.join(cls.tmp, "own_list.txt")
        with open(cls.ioc, "w") as fh:
            fh.write("# made up: the hash of this machine's own BusyBox\n%s\n" % cls.busybox)
        prompt = {"MOCK_PROMPT": "XGS2100_RL01_%s# " % fakefw.CLEAN_VERSION}
        cls.runs = {}
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = {
                "clean": pool.submit(cls.forensic, "clean", ["--full", "--archive", "--note", "test of the script", "-e", "Tester"] + QUIET, prompt),
                "bad": pool.submit(cls.forensic, "bad", ["--full", "--pull-mb", "64", "--ioc", cls.ioc] + QUIET),
                "raw": pool.submit(cls.forensic, "raw", ["--quick", "--no-pull", "--raw-disk", "sda"] + QUIET, prompt),
                "wrong": pool.submit(cls.forensic, "wrong", QUIET, {}, [("password:", b"wrong\r")]),
            }
            for n, j in jobs.items():
                cls.runs[n] = j.result()

    @classmethod
    def forensic(cls, name, args, env=None, steps=(H.PASSWORD,)):
        cmd = ["bash", H.FORENSIC, "--console", H.MOCK, "-c", name, "-o", os.path.join(cls.tmp, "cases")] + args
        return H.Driven(cmd, steps=steps, env=dict({"MOCK_SHELL": cls.enter.get(name, "false")}, **(env or {})))

    def case(self, name):
        return os.path.join(self.tmp, "cases", name)

    def read(self, name, rel):
        with open(os.path.join(self.case(name), rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def test_clean_firewall(self):
        run = self.runs["clean"]
        self.assertEqual(run.rc, 0, run.text[-3000:])
        res = H.load_result(os.path.join(self.case("clean"), "analysis"))
        self.assertEqual([f["title"] for f in res["findings"] if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")], [])
        self.assertEqual(res["errors"], [])
        self.assertEqual([c for c in res["coverage"] if c["status"] in ("missing", "partial")], [])
        self.assertEqual((res["device"]["model"], res["device"]["serial"]), ("XGS2100", "X21000TESTTEST1"))
        self.assertIn(fakefw.CLEAN_VERSION, res["device"]["firmware"])

    def test_case_is_sealed_and_archived(self):
        case = self.case("clean")
        self.assertEqual(H.run_cli("verify", case)[0], 0)
        self.assertIn("note:           test of the script", self.read("clean", "case_info.txt"))
        self.assertIn("examiner:       Tester", self.read("clean", "case_info.txt"))
        self.assertFalse(os.stat(os.path.join(case, "SHA256SUMS")).st_mode & stat.S_IWUSR)
        fakefw.sh("sha256sum", "-c", "clean.tar.gz.sha256", cwd=os.path.dirname(case))
        names = fakefw.sh("tar", "-tzf", case + ".tar.gz").decode().split("\n")
        for want in ("REPORT.txt", "FINDINGS.txt", "SHA256SUMS", "case_info.txt", "analysis/report.html", "raw/session_output.log", "logs/session_typed.txt"):
            self.assertIn("clean/" + want, names)

    def test_infected_firewall(self):
        run = self.runs["bad"]
        self.assertEqual(run.rc, 0, run.text[-3000:])
        res = H.load_result(os.path.join(self.case("bad"), "analysis"))
        self.assertEqual(res["errors"], [])
        self.assertEqual({"PROC-DELETED", "PROC-TEMP", "NET-LISTEN", "LIB-PRELOAD", "SSH-KEYPLACE", "HOSTS-SOPHOS", "DB-INJECT", "CMD-PIPE", "FILE-IOC", "FILE-NAME-IOC",
                          "FILE-TWIN", "FILE-TEMP-HIDDEN", "SUID-ODD", "LOG-COMMAND", "LOG-SSH-PUBLIC", "YARA", "VULN"} - H.rules_of(res), set())
        # a program that was deleted while it ran is copied out of memory and compared with the list
        self.assertTrue([t for t in H.titles(res, "FILE-IOC") if t.endswith("/exe")], H.titles(res, "FILE-IOC"))
        # searched past the named pipe, on the mounted file system, and without BusyBox's own programs
        self.assertRegex(self.read("bad", "collected/persist/preload.txt"), r"(?m)^/static/more/run\.sh:1:LD_PRELOAD=")
        self.assertNotRegex(self.read("bad", "collected/persist/preload.txt"), r"(?m)^/bin/")
        self.assertIn("/static/more/run.sh", {f["subject"] for f in res["findings"] if f["rule"] == "LIB-SCRIPT"})
        yara = [f for f in res["findings"] if f["rule"] == "YARA"]
        self.assertTrue(all(f["subject"].startswith(("pulled/", "/")) and self.tmp not in f["subject"] for f in yara), yara)

    def test_copied_files_match_the_firewall(self):
        rows = [r.split("\t") for r in self.read("bad", "pulled/index.tsv").splitlines()[1:]]
        whole = [r for r in rows if r[9] == "complete"]
        self.assertGreater(len(whole), 5)
        for r in whole:
            with open(os.path.join(self.case("bad"), "pulled", r[0]), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), r[7], r[1])
        for r in rows:      # over a console long files are cut, and the whole file's hash is still known
            if r[9].startswith("first "):
                self.assertEqual((r[7], os.path.getsize(os.path.join(self.case("bad"), "pulled", r[0]))), (self.busybox, 512 * 1024))
        self.assertTrue([r for r in rows if r[9].startswith("first ")])

    def test_raw_disk_of_a_running_firewall(self):
        run = self.runs["raw"]
        self.assertEqual(run.rc, 0, run.text[-3000:])
        self.assertEqual(fakefw.digest(os.path.join(self.case("raw"), "disk", "sda.img")), fakefw.digest(self.disk))
        ev = self.read("raw", "disk/evidence.txt")
        self.assertRegex(ev, r"(?m)^method: live")
        self.assertRegex(ev, r"(?m)^disk: name=sda .* sha256=%s verified=yes bad_sectors=0" % fakefw.digest(self.disk))
        pieces = [r.split("\t") for r in self.read("raw", "disk/raw_map.tsv").splitlines()[1:]]
        self.assertEqual(sum(int(p[2]) for p in pieces), os.path.getsize(self.disk))
        self.assertLess(os.path.getsize(os.path.join(self.case("raw"), "raw", "session_output.log")), 2 << 20)
        # the command it recommends at the end works on the copy
        m = re.search(r"sudo bash '([^']+)' --usb '([^']+)'", run.text)
        p = subprocess.run(["bash", m.group(1), "--usb", m.group(2), "-c", "raw_disk", "-o", os.path.join(self.tmp, "cases"), "--no-lock"] + QUIET,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(p.returncode, 0, p.stdout[-3000:])
        res = H.load_result(os.path.join(self.case("raw_disk"), "analysis"))
        self.assertLessEqual({"CMD-PIPE", "HOSTS-SOPHOS", "FILE-TWIN"}, H.rules_of(res))
        self.assertIn("copy_method: live", self.read("raw_disk", "case_info.txt"))

    def test_recorded_session_gives_the_same_result(self):
        p = subprocess.run(["bash", H.FORENSIC, "--import", os.path.join(self.case("bad"), "raw", "session_output.log"), "-c", "again", "-o", os.path.join(self.tmp, "cases")] + QUIET,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(p.returncode, 0, p.stdout[-3000:])
        live, again = (H.rules_of(H.load_result(os.path.join(self.case(n), "analysis"))) for n in ("bad", "again"))
        self.assertEqual(live - again, {"YARA", "FILE-IOC"})        # these need the copied files
        self.assertEqual(again - live, set())

    def test_failed_login_leaves_a_sealed_record(self):
        self.assertEqual(self.runs["wrong"].rc, 1)
        self.assertEqual(H.run_cli("verify", self.case("wrong"))[0], 0)
        self.assertIn("nothing was collected", self.read("wrong", "logs/main.log"))


if __name__ == "__main__":
    unittest.main()
