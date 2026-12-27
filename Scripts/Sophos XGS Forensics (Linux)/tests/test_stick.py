"""The boot stick for real: xgs_make_usb.sh builds it as an image, virtual machines start from it with
made-up disks inside, and xgs_forensic.sh analyzes what it brings back.

Takes one to three minutes and downloads about 180 MB of distribution packages, so it runs only when
XGS_TEST_STICK names a folder for those packages (they are used again next time):
  sudo XGS_TEST_STICK=/var/tmp/xgs_packages python3 -m unittest discover -s tests -t tests -p test_stick.py
Needs qemu-system-x86 and ovmf in addition to what the other tests need."""
import concurrent.futures
import fcntl
import os
import random
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

import fakefw
import helpers as H

PACKAGES = os.environ.get("XGS_TEST_STICK", "")
OVMF = "/usr/share/OVMF/OVMF_%s_4M%s.fd"
BOOT = 2048 * 512           # where the stick's boot partition begins
DATA = 526336 * 512         # where its data partition begins
ASKS = "Enter = now"        # the stick's countdown
# typed into the stick's shell: tries to write to the internal disk, whatever its name is
TRY = b"for d in /sys/block/sd*; do case $(readlink -f $d) in */usb*) ;; *) d=/dev/${d##*/}; echo try >$d; blockdev --getro $d ;; esac; done; echo $((41+1)); exit\n"


def desktop(dev, done):
    """Opens the new boot partition as soon as udev would let a desktop do it, and marks it as in use."""
    while not done.wait(0.05):
        with open(dev, "r+b", buffering=0) as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            fh.seek(BOOT)
            sector = bytearray(fh.read(512))
            if sector[71:78] == b"XGSBOOT":
                sector[65] |= 1
                fh.seek(BOOT)
                fh.write(sector)
                return


def noise(path, mib, seed, every=3):
    """A disk of which one MiB in EVERY is random and the rest empty."""
    r = random.Random(seed)
    with open(path, "wb") as fh:
        for i in range(mib):
            fh.write(r.getrandbits(8 << 20).to_bytes(1 << 20, "little") if i % every == 0 else bytes(1 << 20))
    return path


class Machine:
    """One start of a made-up firewall from a copy of the stick. disks: (kind, image) pairs."""

    def __init__(self, folder, stick, disks, boot="bios", memory=1024, name=("Sophos", "XGS 2100"), steps=()):
        os.makedirs(folder)
        self.folder, self.disks = folder, disks
        self.stick = os.path.join(folder, "stick.img")
        fakefw.sh("cp", "--sparse=always", stick, self.stick)
        before = [fakefw.digest(p) for _, p in disks]
        cmd = ["qemu-system-x86_64", "-accel", "kvm", "-accel", "tcg", "-m", memory, "-smp", "2", "-display", "none", "-no-reboot", "-net", "none", "-monitor", "none", "-serial", "stdio",
               "-smbios", "type=0,vendor=TestBIOS,version=1.23,date=01/02/2025", "-smbios", "type=1,manufacturer=%s,product=%s,serial=X21000TESTTEST1" % name,
               "-device", "ich9-ahci,id=ahci", "-device", "sdhci-pci", "-device", "qemu-xhci,id=xhci",
               "-drive", "if=none,id=stick,format=raw,file=" + self.stick, "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1,removable=on"]
        if boot == "bios":
            cmd += ["-machine", "q35"]
        else:
            secure = boot == "secure"
            shutil.copy(OVMF % ("VARS", ".ms" if secure else ""), folder + "/vars.fd")
            cmd += ["-machine", "q35,smm=on" if secure else "q35"] + (["-global", "driver=cfi.pflash01,property=secure,value=on"] if secure else [])
            cmd += ["-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + OVMF % ("CODE", ".secboot" if secure else ""),
                    "-drive", "if=pflash,format=raw,unit=1,file=" + folder + "/vars.fd"]
        front = {"ahci": "ide-hd,bus=ahci.0,serial=SSD0001", "nvme": "nvme,serial=NVME0001", "sd": "sd-card", "usb": "usb-storage,bus=xhci.0"}
        for i, (kind, path) in enumerate(disks):
            cmd += ["-drive", "if=none,id=d%d,format=raw,file=%s" % (i, path), "-device", "%s,drive=d%d" % (front[kind], i)]
        self.run = H.Driven(cmd, steps, timeout=400)
        self.text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", self.run.text).replace("\r", "\n")
        self.unchanged = before == [fakefw.digest(p) for _, p in disks]
        out = os.path.join(folder, "evidence")          # debugfs makes this folder
        subprocess.run(["debugfs", "-R", 'rdump /evidence "%s"' % folder, "%s?offset=%d" % (self.stick, DATA)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.copies = [os.path.join(out, n) for n in sorted(os.listdir(out))]

    def read(self, name):
        with open(os.path.join(self.copies[0], name), encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def field(self, name):
        return re.findall(r"(?m)^%s: (.*)$" % name, self.read("evidence.txt"))


@unittest.skipUnless(PACKAGES and fakefw.able() and shutil.which("qemu-system-x86_64") and os.path.exists(OVMF % ("CODE", "")),
                     "needs XGS_TEST_STICK=FOLDER, root, qemu-system-x86 and ovmf")
class StickTests(H.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        t = cls.tmp
        p = lambda n: os.path.join(t, n)  # noqa: E731
        builder = os.path.join(H.ROOT, "xgs_make_usb.sh")

        def build(*target):
            made = subprocess.run(["bash", builder, "--packages", PACKAGES, "--yes", "--wait", "3"] + list(target),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            if made.returncode:
                raise AssertionError(made.stdout)
            return made.stdout
        cls.vm, cls.loops, cls.cases = {}, {}, {}
        cls.others = subprocess.run(["blkid", "-c", os.devnull, "-t", "LABEL=XGSDATA", "-o", "device"], stdout=subprocess.PIPE).stdout.split()
        # one stick is written to a device, as in real life, the other one to a file
        with open(p("big.img"), "wb") as fh:
            fh.write(b"\x55\xaa" * 40000)
            fh.truncate(4 << 30)
        dev = fakefw.sh("losetup", "--find", "--show", p("big.img")).decode().strip()
        # an old stick that the desktop has opened, in a folder with spaces in its name
        old = tempfile.mkdtemp(prefix="Kali Linux ", dir="/mnt")
        done = threading.Event()
        try:
            fakefw.sh("mke2fs", "-q", "-t", "ext4", dev, "64M")
            fakefw.sh("mount", dev, old)
            threading.Thread(target=desktop, args=(dev, done), daemon=True).start()
            cls.built = build("--any-disk", dev)        # downloads the packages that the second one uses
        finally:
            done.set()
            subprocess.run(["umount", dev], stderr=subprocess.DEVNULL)
            os.rmdir(old)
            fakefw.sh("losetup", "--detach", dev)
        trees = {n: fakefw.build(p("fw_" + n), n == "bad") for n in ("clean", "bad")}
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(build, "--image", p("small.img"), "--size", "800M")]
            jobs += [pool.submit(fakefw.disk, trees[n].root, p(n + ".img"), p("w_" + n), "plain", {"gone.sh": b"#!/bin/sh\n# made up\nurl=http://%s/x\n" % fakefw.BAD_DOMAIN.encode()} if n == "bad" else None)
                     for n in trees]
            for j in jobs:
                j.result()
        plans = {
            "bios": dict(disks=[("ahci", p("bad.img")), ("nvme", noise(p("nvme.img"), 32, 1)), ("sd", noise(p("sd.img"), 8, 2)), ("usb", noise(p("usb.img"), 8, 3))], memory=5120),
            "uefi": dict(disks=[("nvme", p("clean.img"))], boot="uefi", memory=5120, name=("Acme", "Box"), steps=[(ASKS, b"\n")]),
            "secure": dict(disks=[("ahci", noise(p("sec.img"), 16, 4))], boot="secure"),
            "small": dict(stick="small.img", disks=[("nvme", noise(p("three.img"), 300, 5, 10))]),
            "full": dict(stick="small.img", disks=[("ahci", noise(p("first.img"), 16, 6)), ("nvme", noise(p("huge.img"), 560, 7, 1))]),
            "shell": dict(disks=[("ahci", noise(p("shell.img"), 16, 8))],
                          steps=[(ASKS, b"xs"), ("Type 'exit' to power off", TRY)]),
            "off": dict(disks=[("ahci", noise(p("off.img"), 16, 9))], steps=[(ASKS, b"p")]),
        }
        cls.signed = "Secure Boot files: yes" in cls.built
        if not cls.signed:
            del plans["secure"]         # Kali has no signed boot loader
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = {n: pool.submit(Machine, p("vm_" + n), p(a.pop("stick", "big.img")), **a) for n, a in plans.items()}
            for n, j in jobs.items():
                cls.vm[n] = j.result()

        def analyze(name, *source):
            cls.cases[name] = subprocess.run(["bash", H.FORENSIC, "-c", name, "-o", p("cases"), "--no-clamav", "--no-lock", "--usb"] + list(source),
                                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        size = os.path.getsize(p("big.img")) - DATA
        for n in ("bios", "uefi"):
            cls.loops[n] = fakefw.loop(cls, cls.vm[n].stick, "--offset", DATA, "--sizelimit", size)
            if n == "bios":             # the only stick that is plugged in is found by its name
                analyze(n, *([cls.loops[n]] if cls.others else []))
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for j in [pool.submit(analyze, "uefi", cls.loops["uefi"]), pool.submit(analyze, "small", cls.vm["small"].copies[0]), pool.submit(analyze, "full", cls.vm["full"].copies[0]),
                      pool.submit(analyze, "two")]:
                j.result()

    def test_firewall_disks_are_never_changed(self):
        for name, vm in self.vm.items():
            self.assertTrue(vm.unchanged, name)
            self.assertEqual(vm.run.rc, 0, (name, vm.text[-2000:]))         # switched itself off

    def test_builder_says_when_secure_boot_is_not_possible(self):
        self.assertEqual("only where Secure Boot is switched off" in self.built, not self.signed)
        with open("/etc/os-release") as fh:
            if re.search(r"(?m)^ID=(debian|ubuntu)$", fh.read()):
                self.assertTrue(self.signed)

    def test_copies_are_exact(self):
        for name, count in (("bios", 3), ("uefi", 1)) + (("secure", 1),) * self.signed:
            vm = self.vm[name]
            self.assertIn("DONE. All copies are complete and verified.", vm.text, name)
            self.assertEqual(vm.field("status"), ["complete"])
            disks = [dict(x.split("=", 1) for x in d.split()) for d in vm.field("disk")]
            self.assertEqual(len(disks), count)
            want = sorted(fakefw.digest(p) for kind, p in vm.disks if kind != "usb")
            self.assertEqual(sorted(d["sha256"] for d in disks), want)
            self.assertEqual(sorted(fakefw.digest(os.path.join(vm.copies[0], d["file"])) for d in disks), want)
        self.assertEqual(len(self.vm["bios"].field("skipped")), 1)          # the other USB disk

    def test_machine_details_and_firmware(self):
        for name, boot, firmware in (("bios", "legacy", True), ("uefi", "uefi", True)) + (("secure", "uefi", False),) * self.signed:
            vm = self.vm[name]
            self.assertEqual((vm.field("boot"), vm.field("serial")), ([boot], ["X21000TESTTEST1"]), name)
            self.assertEqual("file=firmware/bios_region.bin" in vm.field("firmware")[0], firmware, name)
            self.assertTrue(os.listdir(os.path.join(vm.copies[0], "firmware/acpi")))
            self.assertEqual(os.path.isdir(os.path.join(vm.copies[0], "firmware/efivars")), boot == "uefi")
        self.assertIn("does not identify itself as a Sophos appliance", self.vm["uefi"].text)

    def test_choices_at_the_console(self):
        self.assertRegex(self.vm["shell"].text, r"(?m)^1\s*$")              # still read-only in the shell
        self.assertRegex(self.vm["shell"].text, r"(?m)^42\s*$")
        self.assertIn("Nothing was copied.", self.vm["off"].text)
        self.assertEqual((self.vm["shell"].copies, self.vm["off"].copies), ([], []))

    def test_small_and_full_sticks(self):
        vm = self.vm["small"]
        self.assertIn("the copies will be compressed", vm.text)
        self.assertIn("format=zstd", vm.field("disk")[0])
        self.assertEqual((vm.field("status"), self.cases["small"].returncode), (["complete"], 0), self.cases["small"].stdout[-2000:])
        vm = self.vm["full"]
        self.assertIn("NOT COMPLETE", vm.text)
        self.assertEqual(vm.field("status"), ["incomplete"])
        self.assertEqual([re.findall(r"name=(sd|nvme)\w+ .* verified=(\w+)", d)[0] for d in vm.field("disk")], [("sd", "yes"), ("nvme", "no")])     # the small one first
        self.assertIn("NOT COMPLETE", vm.read("imager.log"))                # there is room left for the logs
        self.assertTrue(os.listdir(os.path.join(vm.copies[0], "firmware/acpi")))
        self.assertEqual(self.cases["full"].returncode, 3, self.cases["full"].stdout[-2000:])

    def test_analysis_of_the_stick(self):
        for name in ("bios", "uefi"):
            self.assertEqual(self.cases[name].returncode, 0, self.cases[name].stdout[-3000:])
        res = {n: H.load_result(os.path.join(self.tmp, "cases", n, "analysis")) for n in ("bios", "uefi")}
        self.assertLessEqual({"CMD-PIPE", "HOSTS-SOPHOS", "FILE-TWIN", "RAW-IOC", "YARA"}, H.rules_of(res["bios"]))
        self.assertEqual(H.rules_of(res["uefi"], "MEDIUM"), set(), H.titles(res["uefi"], None))
        for r in res.values():
            self.assertEqual(r["errors"], [])
            self.assertIn("UEFI firmware volumes", r["inventory"])
        self.assertIn("more than one stick found", self.cases["two"].stdout)

    def test_nothing_is_written_to_the_stick_by_the_workstation(self):
        at = os.path.join(self.tmp, "mounted")
        os.makedirs(at)
        fakefw.sh("mount", "-o", "ro,noload", self.loops["uefi"], at)
        try:
            for args in (["-o", at + "/cases"], ["-o", at + "/a/b"]):
                p = subprocess.run(["bash", at + "/toolkit/xgs_forensic.sh", "--usb", at] + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
                self.assertEqual(p.returncode, 1)
                self.assertIn("is on the boot stick", p.stdout)
            # with sudo the case would go to the home folder of the person who runs the tests
            env = dict({k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}, HOME=self.tmp)
            p = subprocess.run(["bash", at + "/toolkit/xgs_forensic.sh", "--usb", at, "-c", "home", "--no-clamav", "--skip-analysis", "--no-carve", "--skip-verify"], cwd=at, env=env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(p.returncode, 0, p.stdout[-2000:])
            self.assertTrue(os.path.isfile(self.tmp + "/cases/home/SHA256SUMS"))
        finally:
            fakefw.sh("umount", at)


if __name__ == "__main__":
    unittest.main()
