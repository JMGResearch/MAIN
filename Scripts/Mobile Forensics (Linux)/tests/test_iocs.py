"""Indicator loading and matching: STIX2, text lists, refanging, shared hosts, the sweep, the iocs CLI."""
import json
import os
import tempfile
import unittest

import helpers
import fixtures as F
from mfa import iocs as I


class IocTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mfa_ioc_")
        cls.stix = os.path.join(cls.tmp, "t.stix2")
        bundle = F.stix2_bundle("Test Family", [
            ("domain-name:value", "evil-c2.top"), ("ipv4-addr:value", "198.51.100.23"), ("app:id", "com.Bad.App"),
            ("url:value", "https://api.telegram.org/bot123:ABC/sendMessage"), ("domain-name:value", "api.telegram.org"),
            ("file:hashes.sha256", "a" * 64), ("file:hashes.md5", "b" * 32), ("process:name", "bh"),
            ("email-addr:value", "Ops@Evil-C2.top"), ("configuration-profile:id", "8E0A4F4C-6C2B-4C49-9C1E-3F5A2B7D9E10")])
        with open(cls.stix, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh)
        cls.s = I.IOCSet()
        cls.s.load_stix2(cls.stix)

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_kinds(self):
        c = self.s.counts()
        for k in ("domain", "ip", "app_id", "url", "sha256", "md5", "process", "email"):
            self.assertIn(k, c)

    def test_host_matching_respects_label_boundaries(self):
        self.assertEqual(self.s.match_host("evil-c2.top")[0], "evil-c2.top")
        self.assertEqual(self.s.match_host("cdn.EVIL-C2.top.")[0], "evil-c2.top")
        self.assertIsNone(self.s.match_host("notevil-c2.top"))
        self.assertIsNone(self.s.match_host("evil-c2.top.example.org"))

    def test_shared_host_domain_ignored_but_url_kept(self):
        self.assertIsNone(self.s.match_host("api.telegram.org"))
        self.assertIn("api.telegram.org", self.s.ignored_shared)
        self.assertIsNotNone(self.s.match_url("https://api.telegram.org/bot123:ABC/sendMessage?chat_id=1"))
        self.assertIsNone(self.s.match_url("https://api.telegram.org/bot999:XYZ/sendMessage"))

    def test_ip_hash_exact(self):
        self.assertIsNotNone(self.s.match_ip("198.51.100.23"))
        self.assertIsNone(self.s.match_ip("198.51.100.230"))
        self.assertEqual(self.s.match_hash("A" * 64)[0], "sha256")
        self.assertEqual(self.s.match_hash("b" * 32)[0], "md5")
        self.assertIsNotNone(self.s.match_exact("app_id", "com.bad.app"))
        self.assertIsNotNone(self.s.match_exact("process", "bh"))
        self.assertIsNone(self.s.match_exact("process", "bhx"))
        # profile UUIDs are written in either letter case
        self.assertIsNotNone(self.s.match_exact("profile_id", "8e0a4f4c-6c2b-4c49-9c1e-3f5a2b7d9e10"))
        self.assertIsNotNone(self.s.match_exact("profile_id", "8E0A4F4C-6C2B-4C49-9C1E-3F5A2B7D9E10"))

    def test_refang_and_text_lists(self):
        p = os.path.join(self.tmp, "list.txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("# comment\nhxxps://bad[.]example/x#frag  # trailing comment\nevil2[.]top\n1.2.3.4\n"
                     "app_id:com.stalker.app\n" + "c" * 40 + "\nnot a value\n")
        s = I.IOCSet()
        s.load_text(p)
        self.assertIsNotNone(s.match_host("x.evil2.top"))
        self.assertIsNotNone(s.match_url("https://bad.example/x#frag"))
        self.assertIsNotNone(s.match_ip("1.2.3.4"))
        self.assertIsNotNone(s.match_exact("app_id", "com.stalker.app"))
        self.assertEqual(s.match_hash("c" * 40)[0], "sha1")

    def test_sweep_line(self):
        sw = I.Sweeper(self.s)
        sw.scan_line("connect to cdn.evil-c2.top:443 from 10.0.0.2 via 198.51.100.23 pkg com.bad.app "
                     "mail ops@evil-c2.top sha " + "a" * 64, "logcat/x.txt", 7)
        kinds = {(h.kind, h.value) for h in sw.results()}
        self.assertIn(("domain", "evil-c2.top"), kinds)
        self.assertIn(("ip", "198.51.100.23"), kinds)
        self.assertIn(("app_id", "com.bad.app"), kinds)
        self.assertIn(("email", "ops@evil-c2.top"), kinds)
        self.assertIn(("sha256", "a" * 64), kinds)
        sw2 = I.Sweeper(self.s)
        sw2.scan_line("nothing here: notevil-c2.top 198.51.100.230 api.telegram.org", "x", 1)
        self.assertEqual(sw2.results(), [])

    def test_cli_check(self):
        rc, out, _ = helpers.run_cli("iocs", "--no-bundled-iocs", "--ioc", self.stix, "--check", "com.bad.app", "x.evil-c2.top")
        self.assertEqual(rc, 3)
        self.assertIn("MATCH", out)
        rc, out, _ = helpers.run_cli("iocs", "--no-bundled-iocs", "--ioc", self.stix, "--check", "example.org")
        self.assertEqual(rc, 0)
        self.assertIn("no match", out)


class BundledSetTests(unittest.TestCase):
    def test_bundled_sets_load_and_skip_shared_hosts(self):
        d = os.path.join(helpers.ROOT, "extra_iocs")
        errors = []
        s = I.load_ioc_paths(sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".stix2")), errors)
        self.assertEqual(errors, [])
        self.assertGreater(s.total(), 1000)
        for h in ("api.telegram.org", "github.com", "duckdns.org", "ipinfo.io"):
            self.assertNotIn(h, s.values["domain"], h)

    def test_builder_and_matcher_agree_on_shared_hosts(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("build_extra_iocs", os.path.join(helpers.ROOT, "extra_iocs", "build_extra_iocs.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        missing = {h for h in mod.SHARED_HOSTS if not I.is_shared_host(h)}
        self.assertEqual(missing, set(), "hosts the builder drops but the matcher would still match")


if __name__ == "__main__":
    unittest.main()
