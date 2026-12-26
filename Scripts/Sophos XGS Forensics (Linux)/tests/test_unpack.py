"""xgs_unpack.py: sections are found in any stream, and damage on the way is noticed."""
import base64
import hashlib
import os
import subprocess
import sys
import unittest

import helpers as H
from xgs_unpack import Parser, unpack


def section(nonce, name, data, enc="raw", rc=0, algo="sha256"):
    body = (base64.encodebytes(data) if enc == "b64" else data) + b"\n@@rc=%d" % rc
    digest = {"sha256": hashlib.sha256, "md5": hashlib.md5}[algo](body).hexdigest() if algo else "none"
    return b"\n@@%s BEGIN %s %s\n" % (nonce, name.encode(), enc.encode()) + body + b"\n@@%s END %s %s\n" % (nonce, name.encode(), digest.encode())


N = b"abcdefgh"
START, DONE = b"\n@@%s START 1.1.0\n" % N, b"\n@@%s DONE\n" % N


def recording(*sections, end=DONE):
    return b"login: x\nmenu\n" + START + b"".join(sections) + end + b"prompt# "


def parse(data, step=None, nonce=None):
    p, out = Parser(nonce), []
    for i in range(0, len(data), step or len(data)):
        out += p.feed(data[i:i + (step or len(data))])
    return p, out


class UnpackTests(H.TempCase):
    tricky = b"line\n@@other END a/b x\n@@rc=5\n\n@@abcdefgh BEGINx raw\r\n\xff\x00end without newline"

    def test_any_piece_size_and_line_ends(self):
        data = recording(section(N, "a/one", self.tricky.replace(b"\r", b"")), section(N, "a/two", b""), section(N, "b/bin", bytes(range(256)), "b64"))
        for step in (1, 2, 3, 7, 64, None):
            for text in (data, data.replace(b"\n", b"\r\n")):
                _, events = parse(text, step)
                secs = [v for k, v in events if k == "section"]
                self.assertEqual([(s.name, s.state, s.rc) for s in secs], [("a/one", "ok", "0"), ("a/two", "ok", "0"), ("b/bin", "ok", "0")], step)
                self.assertEqual(secs[0].data, self.tricky.replace(b"\r", b""))
                self.assertEqual(secs[2].data, bytes(range(256)))
                self.assertEqual([k for k, _ in events if k in ("start", "done")], ["start", "done"])

    def test_damage_is_noticed(self):
        good = section(N, "a/one", b"0123456789" * 20)
        _, events = parse(recording(good.replace(b"0123456789", b"012345678", 1), section(N, "a/md5", b"x", algo="md5"), section(N, "a/none", b"y", algo=None)))
        self.assertEqual([v.state for k, v in events if k == "section"], ["DAMAGED", "ok", "not hashed"])

    def test_messages_printed_into_the_stream(self):
        """A message at any place damages one section or two, never the rest, and is always noticed."""
        secs = [section(N, "a/one", b"first\nline"), section(N, "a/bin", bytes(range(200)), "b64"), section(N, "a/two", b"second")]
        whole = START + b"".join(secs) + DONE
        for text in (b"[    1.5] message\n", b"\nno end"):
            for at in range(len(START), len(whole) - len(DONE)):
                p, events = parse(whole[:at] + text + whole[at:])
                got = {v.name: v for k, v in events if k == "section"}
                self.assertEqual(sorted(got), ["a/bin", "a/one", "a/two"], at)
                bad = [n for n, s in got.items() if s.state != "ok"]
                self.assertLessEqual(len(bad), 1 if text.endswith(b"\n") else 2, at)
                for n, want in (("a/one", b"first\nline"), ("a/bin", bytes(range(200))), ("a/two", b"second")):
                    self.assertTrue(n in bad or got[n].data == want, at)
                self.assertTrue(p.done)

    def test_a_file_cannot_pretend_to_be_a_section(self):
        fake = section(b"local", "a/fake", b"made up")
        data = b"\n@@local START 1.1.0\n" + section(b"local", "a/one", b"x" + fake) + b"\n@@local DONE\n"
        _, events = parse(data)
        self.assertEqual([(v.name, v.state) for k, v in events if k == "section"][0][0], "a/one")

    def test_section_that_was_sent_again(self):
        first = section(N, "a/one", b"first").replace(b"first", b"fi[ 1.5] message\nrst")
        path = os.path.join(self.tmp, "again.txt")
        with open(path, "wb") as fh:
            fh.write(recording(first, section(N, "a/two", b"two")) + b"\n@@%s READY\n" % N + section(N, "a/one", b"first") + b"\n@@%s READY\n" % N)
        store, finished = unpack([path], os.path.join(self.tmp, "again"))
        self.assertTrue(finished)
        self.assertEqual([(r[1], r[4]) for r in store.rows], [("a/one.txt", "ok"), ("a/two.txt", "ok")])
        with open(os.path.join(self.tmp, "again/a/one.txt"), "rb") as fh:
            self.assertEqual(fh.read(), b"first")

    def test_cut_off_recording(self):
        data = recording(section(N, "a/one", b"first"), section(N, "a/two", b"second" * 100))
        path = os.path.join(self.tmp, "cut.txt")
        with open(path, "wb") as fh:
            fh.write(data[:-400])
        store, finished = unpack([path], os.path.join(self.tmp, "cut"))
        self.assertFalse(finished)
        self.assertEqual([(r[1], r[4]) for r in store.rows], [("a/one.txt", "ok"), ("a/two.txt", "incomplete")])

    def test_another_session_cannot_speak_for_this_one(self):
        fake = section(b"zzzzzzzz", "a/fake", b"x")
        _, events = parse(fake + recording(section(N, "a/one", b"x")), nonce=N.decode())
        self.assertEqual([v.name for k, v in events if k == "section"], ["a/one"])

    def test_names_cannot_leave_the_folder(self):
        path = os.path.join(self.tmp, "names.txt")
        with open(path, "wb") as fh:
            fh.write(recording(section(N, "../../evil", b"x"), section(N, "/etc/evil", b"x"), section(N, "a/..", b"x"), section(N, "ok", b"x")))
        store, _ = unpack([path], os.path.join(self.tmp, "names"))
        self.assertEqual([r[1] for r in store.rows], ["ok.txt"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "evil")))

    def test_command_line(self):
        path, out = os.path.join(self.tmp, "cli.txt"), os.path.join(self.tmp, "cli")
        with open(path, "wb") as fh:
            fh.write(recording(section(N, "a/one", b"x")))
        cmd = [sys.executable, "-I", os.path.join(H.ROOT, "xgs_unpack.py"), path, out]
        self.assertIn(b"1 sections saved", subprocess.run(cmd, stdout=subprocess.PIPE, check=True).stdout)
        self.assertNotEqual(subprocess.run(cmd, stderr=subprocess.DEVNULL).returncode, 0)      # never into an existing folder
        cmd[-2:] = [os.path.join(H.ROOT, "README.md"), out + "2"]
        self.assertNotEqual(subprocess.run(cmd, stderr=subprocess.DEVNULL).returncode, 0)


if __name__ == "__main__":
    unittest.main()
