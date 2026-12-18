"""APK internals: zip reader, binary XML, resources.arsc, DEX strings, signing blocks, DER, zip tricks."""
import hashlib
import os
import unittest

import helpers  # noqa: F401  (import paths)
import fixtures as F
from mfa import apk, der, util


def signal_codes(rep):
    return {c for _, c, _, _ in rep.signals}


class ManifestTests(unittest.TestCase):
    def _man(self, **kw):
        return F.manifest("com.example.test", 42, "4.2", 23, 34, ["INTERNET", "RECORD_AUDIO"], "Test",
                          [F.launcher_activity(".Main"),
                           F.component("service", ".A11y", ["android.accessibilityservice.AccessibilityService"],
                                       permission=F.P + "BIND_ACCESSIBILITY_SERVICE", exported=True),
                           F.component("receiver", ".Sms", ["android.provider.Telephony.SMS_RECEIVED"], priority=999)])

    def check(self, m):
        self.assertEqual(m.package, "com.example.test")
        self.assertEqual(m.version_code, 42)
        self.assertEqual(m.version_name, "4.2")
        self.assertEqual((m.min_sdk, m.target_sdk), (23, 34))
        self.assertIn("android.permission.RECORD_AUDIO", m.permissions)
        self.assertEqual([c.name for c in m.launcher_components()], ["com.example.test.Main"])
        caps = m.capabilities()
        self.assertIn("com.example.test.A11y", caps.get("accessibility", []))
        self.assertGreaterEqual(m.sms_priority(), 999)

    def test_utf16_pool(self):
        self.check(apk.manifest_from_tree(apk.parse_axml(F.axml(self._man()))))

    def test_utf8_pool(self):
        self.check(apk.manifest_from_tree(apk.parse_axml(F.axml(self._man(), utf8=True))))

    def test_obfuscated_attribute_names(self):
        # attribute names stripped from the string pool: the resource-ID map must still find them
        self.check(apk.manifest_from_tree(apk.parse_axml(F.axml(self._man(), obfuscate_names=True))))

    def test_wide_attributes(self):
        self.check(apk.manifest_from_tree(apk.parse_axml(F.axml(self._man(), attr_size=24))))

    def test_garbage_does_not_crash(self):
        notes = []
        try:
            root = apk.parse_axml(b"\x03\x00\x08\x00" + b"\xff" * 64, notes)
        except apk.ApkError:
            return
        m = apk.manifest_from_tree(root)
        self.assertEqual(m.package, "")
        self.assertTrue(m.anomalies or notes)


class ArscTests(unittest.TestCase):
    def test_label_modes(self):
        for mode in ("plain", "sparse", "offset16", "compact"):
            for via_ref in (False, True):
                with self.subTest(mode=mode, via_ref=via_ref):
                    b, rid = F.arsc({"": "Weather Pro", "de": "Wetter Pro"}, mode=mode, via_ref=via_ref)
                    self.assertEqual(apk.arsc_resolve_string(b, rid), "Weather Pro")

    def test_missing_id(self):
        b, rid = F.arsc({"": "X"})
        self.assertIsNone(apk.arsc_resolve_string(b, rid + 5))


class DexTests(unittest.TestCase):
    def test_strings(self):
        s = apk.dex_strings(F.dex(["Lcom/example/A;", "https://example.org/x", "caf\u00e9"]))
        self.assertIn("Lcom/example/A;", s)
        self.assertIn("https://example.org/x", s)

    def test_truncated(self):
        with self.assertRaises(apk.ApkError):
            apk.dex_strings(F.dex(["abc"])[:40])


class DerTests(unittest.TestCase):
    def test_certificate(self):
        c = F.x509_certificate([("C", "US"), ("O", "Acme, Inc."), ("CN", "Acme+Signer")], seed="t", serial=0x80FF)
        info = der.parse_certificate(c)
        self.assertIn("O=Acme\\, Inc.", info["subject"])
        self.assertIn("CN=Acme\\+Signer", info["subject"])
        self.assertEqual(info["serial"], "80ff")
        self.assertEqual(len(info["sha256"]), 64)
        # fingerprints in the forms indicator lists publish (MD5/SHA-1 also work on FIPS-mode Python 3.9+)
        self.assertEqual((info["sha1"], info["md5"]), (hashlib.sha1(c).hexdigest(), hashlib.md5(c).hexdigest()))
        self.assertEqual(util.sha1_ident(b"abc").hexdigest(), "a9993e364706816aba3e25717850c26c9cd0d89d")
        self.assertEqual(util.md5_ident(b"abc").hexdigest(), "900150983cd24fb0d6963f7d28e17f72")

    def test_pkcs7(self):
        c1 = F.x509_certificate(F.DEBUG_SUBJECT, seed="a")
        c2 = F.x509_certificate(F.RELEASE_SUBJECT, seed="b")
        self.assertEqual(der.pkcs7_certificates(F.pkcs7_signed_data([c1, c2])), [c1, c2])

    def test_hostile_length(self):
        with self.assertRaises(der.DerError):
            der.read_tlv(b"\x30\x84\xff\xff\xff\xff", 0)


class ApkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.tmp = tempfile.mkdtemp(prefix="mfa_apk_")
        cls.built = F.make_apks(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_spy_app(self):
        rep = apk.analyze_apk(self.built[F.SPY_PKG]["path"])
        self.assertEqual(rep.label, "System Update")
        codes = signal_codes(rep)
        for c in ("no_launcher", "accessibility", "device_admin", "sms_receiver", "self_a11y", "telegram_bot",
                  "ip_url", "ddns", "debug_cert", "old_target", "spy_combo", "write_secure_settings"):
            self.assertIn(c, codes)
        self.assertGreaterEqual(rep.score(), 80)
        # one signer, found in both v1 and v2 blocks
        self.assertEqual(len(rep.signers), 1)
        self.assertEqual(sorted(rep.signers[0]["schemes"]), ["v1", "v2"])

    def test_rat_family(self):
        rep = apk.analyze_apk(self.built[F.RAT_PKG]["path"])
        self.assertIn("APK-FAM-MSF", [r for r, _, _ in rep.families])
        self.assertIn("aosp_test_cert", signal_codes(rep))

    def test_benign_app(self):
        rep = apk.analyze_apk(self.built[F.GOOD_PKG]["path"])
        self.assertEqual(rep.families, [])
        self.assertLess(rep.score(), 25)
        self.assertEqual(rep.label, "Messenger")
        self.assertEqual(sorted(rep.signers[0]["schemes"]), ["v2", "v3"])

    def test_dropper(self):
        path = os.path.join(self.tmp, "drop.apk")
        F.dropper_apk(path)
        rep = apk.analyze_apk(path)
        self.assertIn("embedded_payload", signal_codes(rep))
        self.assertTrue(any("update.bin" in p for p in rep.embedded_payloads))

    def test_zip_tricks(self):
        base = F.build_apk("", F.manifest("com.example.t", 1, "1", 21, 30, ["INTERNET"], "T", [F.launcher_activity()]), ["x"])
        tricks = {
            "encrypted": F.trick_encrypted_flag(base, "classes.dex"),
            "method": F.trick_method(base, "classes.dex"),
            "eocd": F.trick_fake_eocd_comment(base),
            "lfh": F.trick_lfh_name(base, "classes.dex", "classes.dey"),
            "dup": F.trick_duplicate(base, "classes.dex", F.dex(["other"])),
        }
        for name, data in tricks.items():
            with self.subTest(trick=name):
                p = os.path.join(self.tmp, "trick_%s.apk" % name)
                with open(p, "wb") as fh:
                    fh.write(data)
                rep = apk.analyze_apk(p)
                self.assertTrue(rep.anomalies, "no anomaly reported for %s" % name)
                self.assertIn("zip_anomaly", signal_codes(rep))
                if name != "encrypted":   # the manifest is still readable through the central directory
                    self.assertIsNotNone(rep.manifest)

    def test_not_a_zip(self):
        p = os.path.join(self.tmp, "junk.apk")
        with open(p, "wb") as fh:
            fh.write(b"MZ" + b"\0" * 300)
        rep = apk.analyze_apk(p)
        self.assertIn("zip_unreadable", signal_codes(rep))

    def test_cli_json(self):
        import json
        rc, out, _ = helpers.run_cli("apk", self.built[F.GOOD_PKG]["path"], "--json")
        self.assertEqual(rc, 0)
        d = json.loads(out)[0]
        self.assertEqual(d["manifest"]["package"], F.GOOD_PKG)


if __name__ == "__main__":
    unittest.main()
