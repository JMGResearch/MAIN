"""Command lines, safety checks and portability of the shell scripts."""
import os
import re
import shutil
import subprocess
import unittest

import fakefw
import helpers as H
from xgs_unpack import Parser

BUILDER = os.path.join(H.ROOT, "xgs_make_usb.sh")
COLLECT = os.path.join(H.ROOT, "xgs_collect.sh")
SHELL_SCRIPTS = [H.FORENSIC, BUILDER, COLLECT, os.path.join(H.ROOT, "usb", "imager.sh")]


def text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def bash(*args, **kw):
    p = subprocess.run(["bash"] + [str(a) for a in args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, **kw)
    return p.returncode, p.stdout


class ScriptTests(H.TempCase):
    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck is not installed")
    def test_shellcheck(self):
        p = subprocess.run(["shellcheck", "-S", "warning"] + SHELL_SCRIPTS, stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(p.stdout, "")

    def test_wrong_usage_changes_nothing(self):
        there = os.path.join(self.tmp, "there")
        os.makedirs(there)
        for args in ([], ["--host", "a", "--console", "b"], ["--host", "a", "--usb"], ["--usb", "--image", H.FORENSIC], ["--image", "/nope"], ["--root", "/nope"], ["--root", "/"],
                     ["--import", "/nope"], ["--root", there, "--quick"], ["--host", "a", "--ioc", "/nope"], ["--host", "a", "--yara", "/nope"], ["--host", "a", "--baseline", "/nope"],
                     ["--host", "a", "--ioc-dir", there], ["--host", "a", "--note", "x\ny"], ["--host", "a", "--unknown"]):
            rc, out = bash(H.FORENSIC, *args, "-o", os.path.join(self.tmp, "out"))
            self.assertEqual(rc, 2, (args, out[-300:]))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "out")))

    def test_help_lists_every_option(self):
        for script in (H.FORENSIC, BUILDER):
            rc, out = bash(script, "--help")
            self.assertEqual(rc, 0)
            body = text(script)
            options = set(re.findall(r"(--[a-z][a-z-]+)", "\n".join(re.findall(r"(?m)^    (-[-a-z|]+)\)", body))))
            self.assertGreater(len(options), 8)
            self.assertEqual({o for o in options if o not in out} - {"--in-namespace"}, set(), script)

    def test_readme_mentions_every_option(self):
        readme = text(os.path.join(H.ROOT, "README.md"))
        for script in (H.FORENSIC, BUILDER):
            for o in re.findall(r"(?m)^ .{0,8}(--[a-z][a-z-]+)", bash(script, "--help")[1]):
                self.assertTrue(o == "--help" or o in readme, o)

    def test_stick_gets_the_whole_toolkit(self):
        copied = set(re.search(r"(?m)^for f in (README\.md .*); do$", text(BUILDER)).group(1).split())
        there = {n for n in os.listdir(H.ROOT) if not n.startswith((".", "__")) and n not in ("tests", "cases")}
        self.assertEqual(copied, there)

    def test_builder_refuses_wrong_targets(self):
        plain = os.path.join(self.tmp, "plain")
        with open(plain, "wb") as fh:
            fh.write(b"keep me" * 1000)
        before = fakefw.digest(plain)
        cases = [([], 2), (["--unknown"], 2), (["/dev/a", "/dev/b"], 2), (["--serial-speed", "x", plain], 2), (["--wait", "-1", plain], 2), ([plain], 1), (["/dev/null"], 1),
                 (["--image", plain, "--size", "8G"], 1), (["--image", plain + "2"], 1), (["--image", plain + "2", plain], 1)]
        if fakefw.able():
            loop = fakefw.sh("losetup", "--find", "--show", plain).decode().strip()
            cases += [(["--yes", loop], 1), (["--yes", "--any-disk", loop], 1)]      # not a USB disk; too small
        try:
            for args, want in cases:
                rc, out = bash(BUILDER, *args)
                self.assertEqual(rc, want, (args, out[-300:]))
        finally:
            if fakefw.able():
                fakefw.sh("losetup", "--detach", loop)
        self.assertEqual(fakefw.digest(plain), before)
        self.assertFalse(os.path.exists(plain + "2"))

    def test_what_a_kali_mirror_does_not_deliver_comes_from_kali(self):
        names = {n: os.path.join(self.tmp, n) for n in ("release", "helper", "asked", "known", "debs")}
        body = re.search(r"(?ms)^from_kali\(\).*?^}$", text(BUILDER)).group(0)
        body = body.replace("/etc/os-release", names["release"]).replace("/usr/lib/apt/apt-helper", names["helper"])
        with open(names["helper"], "w") as fh:
            fh.write('#!/bin/sh\necho "$@" >>"%s"\n' % names["asked"])
        os.chmod(names["helper"], 0o755)
        with open(names["known"], "w") as fh:           # what apt-get download --print-uris prints
            fh.write("'http://http.kali.org/kali/pool/main/a/a_1%2b1_amd64.deb' a_1+1_amd64.deb 4 SHA256:aa\n"
                     "'http://m.example/x/kali/pool/main/b/b_2_amd64.deb' b_2_amd64.deb 5 SHA256:bb\n"
                     "'http://m.example/x/kali/pool/main/c/c_3_amd64.deb' c_3_amd64.deb 5 SHA512:cc\n"
                     "'http://m.example/x/kali/pool/main/d/d_4_amd64.deb' d_4_amd64.deb 5 MD5Sum:dd\n")
        os.mkdir(names["debs"])
        for name, data in (("b_2_amd64.deb", "12345"), ("c_3_amd64.deb", "123")):       # complete, and cut off
            with open(os.path.join(names["debs"], name), "w") as fh:
                fh.write(data)
        run = 'info() { :; }; apt-get() { cat "%s"; }\n%s\nfrom_kali "%s" a b c d\n' % (names["known"], body, names["debs"])
        for system, want in (("debian", ""), ("kali", "-q=2 download-file https://kali.download/kali/pool/main/a/a_1%2b1_amd64.deb {0}/a_1+1_amd64.deb SHA256:aa\n"
                                                      "-q=2 download-file https://kali.download/kali/pool/main/c/c_3_amd64.deb {0}/c_3_amd64.deb SHA512:cc\n".format(names["debs"]))):
            with open(names["release"], "w") as fh:
                fh.write("NAME=x\nID=%s\n" % system)
            open(names["asked"], "w").close()
            rc, out = bash("-euo", "pipefail", "-c", run)
            self.assertEqual((rc, out, text(names["asked"])), (0, "", want), system)

    @unittest.skipUnless(shutil.which("busybox"), "busybox is not installed")
    def test_collector_gives_the_same_result_everywhere(self):
        """In every shell, and with the tools of a workstation or BusyBox's own, as on a firewall. Only the spacing may differ."""
        tree = fakefw.build(os.path.join(self.tmp, "fw"), True)
        os.mkfifo(tree.p("etc/a_pipe"))             # stops every program that opens it
        tree.link("etc/way_out", COLLECT)           # leads out of the firewall, to a file that mentions LD_PRELOAD
        tree.file("root/start.sh", "LD_PRELOAD=/usr/lib/a.so /bin/true\n")
        tree.file("root/zero.sh", b"#!/bin/sh\n\0\nLD_PRELOAD=/usr/lib/b.so /bin/true\n")        # a zero byte makes Linux tools call a file binary
        tree.file("home/authorized_keys", b"\0\n" + fakefw.ssh_key("zero", "zero@test").encode())
        applets = os.path.join(self.tmp, "applets")
        os.mkdir(applets)
        for a in fakefw.sh(fakefw.busybox(), "--list").decode().split():
            os.symlink(fakefw.busybox(), os.path.join(applets, a))
        runs = [(sh, os.environ["PATH"]) for sh in (["dash"], ["bash", "--posix"], ["ksh"]) if shutil.which(sh[0])]
        self.assertTrue(runs)
        runs.append(([fakefw.busybox(), "ash"], applets))
        first = None
        for sh, path in runs:
            env = dict(os.environ, PATH=path, XC_ROOT=tree.root, XC_MODE="full", XC_LOGS="all", XC_NONCE="abcdefgh")
            data = subprocess.run([shutil.which(sh[0])] + sh[1:] + [COLLECT], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=50).stdout
            secs = [v for k, v in Parser("abcdefgh").feed(data) if k == "section"]
            self.assertEqual({s.state for s in secs}, {"ok"}, sh)
            out = {s.name: [line.split() for line in s.data.splitlines()] for s in secs if not s.name.startswith("device/time") and s.name != "device/collector"}
            first = first or out
            self.assertGreater(len(out), 20)
            self.assertEqual({k for k in first.keys() | out.keys() if first.get(k) != out.get(k)}, set(), sh)
            found = [line[0].split(b":")[0] for line in out["persist/preload"] if line and b"LD_PRELOAD=" in line[0]]
            self.assertLessEqual({b"/root/start.sh", b"/root/zero.sh"}, set(found), sh)
            self.assertIn([b"zero@test"], [line[2:] for line in out["access/ssh_keys"]], sh)
            self.assertFalse([f for f in found if f.startswith((b"/bin/", b"/etc/way_out"))], sh)

    def test_collector_writes_nothing_and_names_no_mount_point(self):
        tree = fakefw.build(os.path.join(self.tmp, "fw2"), True).root if shutil.which("busybox") else self.tmp

        def listing():
            return sorted((os.path.join(d, n), os.lstat(os.path.join(d, n)).st_mtime_ns) for d, ds, fs in os.walk(tree) for n in ds + fs)
        before = listing()
        data = subprocess.run(["sh", COLLECT], env=dict(os.environ, XC_ROOT=tree + "/", XC_NONCE="abcdefgh"), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True).stdout
        self.assertEqual(listing(), before)
        self.assertNotIn(tree.encode(), data)

    def test_collector_has_no_command_that_changes_the_firewall(self):
        body = "\n".join(line for line in text(COLLECT).split("\n") if not line.lstrip().startswith("#"))
        for word in ("rm", "mv", "cp", "mkdir", "touch", "chmod", "chown", "kill", "reboot", "mount", "insmod", "rmmod", "modprobe", "wget", "curl", "tar"):
            self.assertNotRegex(body, r"(?m)(^|[;|&(]|\bdo|\bthen|\belse)\s*%s\s" % word, word)
        self.assertEqual(sorted(set(re.findall(r">>?\s*([^&\s;)|\\]+)", re.sub(r"'[^']*'", "''", body))) - {"/dev/null"}), [])


if __name__ == "__main__":
    unittest.main()
