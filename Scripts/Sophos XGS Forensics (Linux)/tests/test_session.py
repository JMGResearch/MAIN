"""xgs_session.py against the fake firewall: ways to connect, shells, bad lines, interruptions.
All sessions run side by side when the class starts; each test looks at one of them.
Needs root, because the fake firewall lives in namespaces of its own."""
import concurrent.futures
import json
import os
import signal
import stat
import subprocess
import sys
import time
import unittest

import fakefw
import helpers as H
from xgs_session import ANSI, DisplayFilter
from xgs_unpack import unpack

SESSION = os.path.join(H.ROOT, "xgs_session.py")


@unittest.skipUnless(fakefw.able(), "needs root, namespaces and busybox")
class SessionTests(H.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        tree = fakefw.build(os.path.join(cls.tmp, "fw"))
        for sh in ("/bin/bash", "/bin/dash"):
            if os.path.exists(sh):
                tree.program(sh)
        cls.enter = fakefw.enter_script(tree.root, os.path.join(cls.tmp, "enter"))
        os.makedirs(os.path.join(cls.tmp, "bin"))
        with open(os.path.join(cls.tmp, "bin", "ssh"), "w") as fh:
            fh.write("#!/bin/sh\nprintf '%%s\\n' \"$@\" >'%s/ssh_args'\nexec %s\n" % (cls.tmp, H.MOCK))
        os.chmod(os.path.join(cls.tmp, "bin", "ssh"), 0o755)
        relay = lambda how, n: "%s %s %d %s" % (H.RELAY, how, n, H.MOCK)  # noqa: E731
        quick = ["--no-pull"]
        plans = {
            "console": dict(source=H.MOCK, args=["--get", "/etc/version", "--get", "/nope"]),
            "ssh": dict(host="fw.example", args=["--mode", "quick", "--port", "2222", "--no-pull"], env={"PATH": os.path.join(cls.tmp, "bin") + ":" + os.environ["PATH"]}),
            "bash": dict(source=H.MOCK, args=quick, env={"FAKE_SHELL": "/bin/bash --norc --noprofile"}),
            "dash": dict(source=H.MOCK, args=quick, env={"FAKE_SHELL": "/bin/dash"}),
            "loss": dict(source=relay("loss", 9000), args=quick),
            "cut": dict(source=relay("cut", 60000), args=quick),
            "stop": dict(source=H.MOCK, args=quick, steps=[H.PASSWORD, ("Shell reached", b"")], stop=b"\x03"),
            "term": dict(source=H.MOCK, args=quick, stop=signal.SIGTERM),
            "terminal": dict(source=H.MOCK, args=quick, terminal=True, steps=[H.PASSWORD, ("then press Ctrl-]", b""), ("Select Menu Number", b"0\r"), ("bye", b"\x1d")]),
            "odd_prompt": dict(source=H.MOCK, args=quick, env={"MOCK_PROMPT": "firewall> "}, steps=[H.PASSWORD, ("firewall> ", b"\x14")]),
            "by_hand": dict(source=H.MOCK, args=quick + ["--manual-menu"], steps=[H.PASSWORD, ("Select Menu Number", b"5\r"), ("Select Menu Number", b"3\r")]),
            "noise": dict(source=relay("noise", 40000), args=["--get", "/etc/version"], env={"MOCK_NOISE": "1"}),
            "password": dict(source=H.MOCK, args=quick, steps=[("password:", b"wrong\r")]),
            "other_menu": dict(source=H.MOCK, args=quick + ["--login-timeout", "4"], env={"MOCK_MENU": "other"}),
            "no_program": dict(source="/nonexistent/program", args=quick),
        }
        cls.runs = {}
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            jobs = {n: pool.submit(cls.session, n, **p) for n, p in plans.items()}
            jobs["serial"] = pool.submit(cls.serial, "serial", ["--no-pull", "--speed", "460800"])
            jobs["stop_early"] = pool.submit(cls.serial, "stop_early", ["--no-pull", "--speed", "115200"], [H.PASSWORD, ("Shell reached", b"\x03")])
            for n, j in jobs.items():
                cls.runs[n] = j.result()

    @classmethod
    def case(cls, name):
        return os.path.join(cls.tmp, "case_" + name)

    @classmethod
    def session(cls, name, source=None, host=None, args=(), env=None, stop=None, **kw):
        argv = [sys.executable, "-I", SESSION, "--case", cls.case(name)] + (["--host", host] if host else ["--console", source]) + list(args)
        sections = os.path.join(cls.case(name), "collected")

        def interrupt(run):     # as soon as a few sections are here
            if stop is not None and not getattr(run, "stopped", False) and os.path.isdir(os.path.join(sections, "proc")):
                run.stopped = True
                if isinstance(stop, bytes):
                    os.write(run.near, stop)
                else:
                    os.kill(run.p.pid, stop)
        env = dict({"MOCK_SHELL": cls.enter, "MOCK_LOG": os.path.join(cls.tmp, name + ".menu"), "MOCK_PROMPT": "XGS2100_RL01_%s# " % fakefw.CLEAN_VERSION}, **(env or {}))
        return H.Driven(argv, env=env, on_tick=interrupt, **kw)

    @classmethod
    def serial(cls, name, args, steps=(H.PASSWORD,)):
        """The same through a serial port, opened by the driver itself."""
        port = os.path.join(cls.tmp, "port_" + name)
        env = dict(os.environ, MOCK_SHELL=cls.enter, MOCK_PROMPT="XGS2100_RL01_%s# " % fakefw.CLEAN_VERSION)
        p = subprocess.Popen("exec %s serial '%s' %s" % (H.RELAY, port, H.MOCK), shell=True, env=env, stdin=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if os.path.exists(port):
                    break
                time.sleep(0.1)
            with open(port) as fh:
                device = fh.read()
            return cls.session(name, source=device, args=args, steps=steps)
        finally:
            p.kill()
            p.wait()

    def info(self, name):
        with open(os.path.join(self.case(name), "session.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def read(self, name, rel):
        with open(os.path.join(self.case(name), rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def assertComplete(self, name):
        run, info = self.runs[name], self.info(name)
        self.assertEqual((run.rc, info["status"], info["damaged"]), (0, "complete", []), run.text[-3000:])
        self.assertGreater(info["sections"], 45)
        self.assertNotIn("DAMAGED", self.read(name, "collected/sections.tsv"))

    def test_console(self):
        self.assertComplete("console")
        with open(os.path.join(self.tmp, "console.menu")) as fh:
            self.assertEqual(fh.read().split("\n")[:2], ["main 5", "device 3"])
        rows = [r.split("\t") for r in self.read("console", "pulled/index.tsv").splitlines()]
        got = {r[1]: r for r in rows[1:]}
        self.assertEqual((got["/etc/version"][9], got["/etc/version"][7]), ("complete", got["/etc/version"][8]))
        self.assertEqual(self.read("console", "pulled/" + got["/etc/version"][0]), fakefw.CLEAN_VERSION + "\n")
        self.assertEqual(got["/nope"][9], "not found or not a file")

    def test_password_is_not_recorded(self):
        for d, _, files in os.walk(self.case("console")):
            for fn in files:
                with open(os.path.join(d, fn), "rb") as fh:
                    for line in fh.read().split(b"\n"):
                        self.assertNotRegex(line, rb"^test\r?$", fn)
        self.assertEqual(stat.S_IMODE(os.stat(self.case("console")).st_mode), 0o700)

    def test_ssh(self):
        self.assertComplete("ssh")
        with open(os.path.join(self.tmp, "ssh_args")) as fh:
            args = fh.read().split("\n")
        self.assertEqual(args[0], "-tt")
        self.assertEqual(args[-6:-1], ["2222", "-l", "admin", "--", "fw.example"])
        for o in ("ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes"):
            self.assertIn(o, args)

    def test_other_shells(self):
        for sh in ("bash", "dash"):
            if os.path.exists("/bin/" + sh):
                self.assertComplete(sh)

    def test_serial_port(self):
        self.assertComplete("serial")

    def test_lost_character_is_noticed_and_sent_again(self):
        self.assertIn("did not arrive unchanged, trying again more slowly", self.runs["loss"].text)
        self.assertComplete("loss")

    def test_hand_over_on_a_terminal(self):
        run = self.runs["terminal"]
        self.assertComplete("terminal")
        self.assertEqual(run.unsent, [])
        self.assertEqual(run.before, run.after, "the terminal was not restored")
        self.assertNotIn(b"evil title", run.out)        # nothing from the firewall may drive the user's terminal
        self.assertIn(b"Main Menu", run.out)
        with open(os.path.join(self.tmp, "terminal.menu")) as fh:
            self.assertEqual(fh.read().split("\n"), ["main 5", "device 3", "main 0", ""])

    def test_prompt_and_menu_by_hand(self):
        self.assertComplete("odd_prompt")
        self.assertComplete("by_hand")
        self.assertNotRegex(self.read("by_hand", "logs/session_typed.txt"), r"(?m)Z [0-9]+$")

    def test_messages_on_top_of_the_menu_and_the_prompt(self):
        self.assertComplete("noise")
        self.assertIn("made-up kernel message", self.runs["noise"].text)
        self.assertIn("(Enter)", self.read("noise", "logs/session_typed.txt"))
        self.assertNotIn("(Enter)", self.read("console", "logs/session_typed.txt"))
        # what the messages damaged was collected again, and the recording unpacks to the same files
        self.assertTrue(self.info("noise")["collected_again"])
        for d, _, files in os.walk(os.path.join(self.case("noise"), "collected")):
            for n in files:
                with open(os.path.join(d, n), "rb") as fh:
                    self.assertNotIn(b"made-up system message", fh.read(), n)
        self.assertNotIn("collected_again", self.info("console"))
        folder = os.path.join(self.tmp, "noise_again")
        store, finished = unpack([os.path.join(self.case("noise"), "raw/session_output.log")], folder)
        self.assertTrue(finished)
        with open(os.path.join(folder, "SHA256SUMS")) as fh:
            self.assertEqual([x for x in fh.read().split("\n") if "  get/" not in x], self.read("noise", "collected/SHA256SUMS").split("\n"))

    def test_interruptions_keep_what_arrived(self):
        for name, status in (("cut", "connection lost"), ("stop", "stopped by the user"), ("term", "ended by a signal")):
            run, info = self.runs[name], self.info(name)
            self.assertEqual(run.rc, 3, (name, run.text[-2000:]))
            self.assertIn(status, info["status"])
            self.assertGreater(info["sections"], 3)
            self.assertIn("proc/", self.read(name, "collected/sections.tsv"))
            res, _ = H.analyze(self.case(name))
            self.assertIn("collection", [c["area"] for c in res["coverage"] if c["status"] in ("partial", "missing")], name)

    def test_stopping_during_the_transfer_types_no_leftovers(self):
        run = self.runs["stop_early"]
        self.assertEqual((run.rc, self.info("stop_early")["status"]), (1, "stopped by the user"), run.text[-2000:])
        shown = self.read("stop_early", "raw/session_output.log")
        self.assertIn(self.info("stop_early")["prompt"], shown)
        self.assertNotIn("not found", shown)
        self.assertNotIn("xc_", shown)
        self.assertLess(run.seconds, 20)

    def test_failures_type_nothing(self):
        for name in ("password", "other_menu", "no_program"):
            self.assertEqual(self.runs[name].rc, 1, name)
            self.assertIn("Nothing was collected", self.runs[name].text)
            self.assertEqual(len(self.read(name, "logs/session_typed.txt").splitlines()), 1, name)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "other_menu.menu")))
        self.assertIn("cannot run /nonexistent/program", self.runs["no_program"].text)

    def test_nothing_is_left_on_the_firewall(self):
        """The folder that plays the firewall is the same as a freshly built one, apart from access times."""
        fresh = fakefw.build(os.path.join(self.tmp, "fresh")).root

        def listing(root):
            out = {}
            for d, dirs, files in os.walk(root):
                for n in dirs + files:
                    p = os.path.join(d, n)
                    st = os.lstat(p)
                    out[os.path.relpath(p, root)] = (st.st_mode, st.st_size if stat.S_ISREG(st.st_mode) else 0, int(st.st_mtime) if stat.S_ISREG(st.st_mode) else 0)
            return out
        a, b = listing(os.path.join(self.tmp, "fw")), listing(fresh)
        new = {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
        self.assertEqual({k for k in new if not k.startswith(("lib", "usr/lib")) and k not in ("bin/bash", "bin/dash")}, set())


class UnitTests(unittest.TestCase):
    def test_nothing_from_the_firewall_drives_the_terminal(self):
        f = DisplayFilter()
        self.assertEqual(f(b"a\x1b]0;title\x07b\x1b[31mred\x1b[0m\x1b[6n\x1b]52;c;QUJD\x07c\x1bP+q544e\x1b\\d\x9b6n\r\n"), b"ab\x1b[31mred\x1b[0mcd\xef\xbf\xbd6n\r\n")
        f = DisplayFilter()
        self.assertEqual(b"".join(f(bytes([c])) for c in b"x\x1b]0;evil\x07y\x1b[1mz\xc3\xa4"), "xy\x1b[1mz\u00e4".encode())

    def test_escape_sequences_are_removed_from_text(self):
        self.assertEqual(ANSI.sub("", "\x1b[2J\x1b[H\x1b]0;t\x07\x1b(B5. Device\x1b[0m"), "5. Device")

    def test_ssh_cannot_be_given_options_through_the_address(self):
        for args in (["--host", "-oProxyCommand=x"], ["--host", "fw", "--user", "-x"], ["--host", "a b"], ["--host", "fw", "--console", "x"], [],
                     ["--console", "screen /dev/ttyUSB0"], ["--host", "fw", "--raw-disk", "../x"]):
            p = subprocess.run([sys.executable, "-I", SESSION, "--case", "/nonexistent/x"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(p.returncode, 2, args)
        self.assertFalse(os.path.exists("/nonexistent"))


if __name__ == "__main__":
    unittest.main()
