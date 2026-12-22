#!/usr/bin/env python3
"""Stand-in for the device tools the acquisition scripts call (adb, libimobiledevice, pymobiledevice3,
androidqf, mvt-android, mvt-ios), for end-to-end tests without a phone.

The tool is chosen by the name this file is run under (a symlink named adb, ideviceinfo, ...), or by
MOCK_TOOL for a wrapper script (the Android script resolves the androidqf path with readlink -f, so a
symlink would lose its name). Answers come from a synthetic case folder built by tests/fixtures.py
(MOCK_DEVICE): the mock serves its files as if the phone produced them. The androidqf stand-in copies
the fixture's androidqf/ folder; it does not reproduce androidqf's own device queries. Nothing here
touches a connected phone or the network.

Environment: MOCK_DEVICE (fixture case folder, required), MOCK_ID (adb serial or iOS UDID),
MOCK_TOOL (tool name, optional), MOCK_LOG (file that records every call, optional), MOCK_UNHANDLED
(file listing calls the mock did not recognize, optional).
"""
import glob
import io
import json
import os
import shutil
import sys
import time
import zipfile

DEV = os.environ.get("MOCK_DEVICE", "")
MID = os.environ.get("MOCK_ID", "TEST0001")


def rd(rel: str) -> bytes:
    p = os.path.join(DEV, rel)
    if os.path.isfile(p):
        with open(p, "rb") as fh:
            return fh.read()
    return b""


def out(data) -> None:
    if isinstance(data, str):
        data = data.encode()
    sys.stdout.buffer.write(data)
    sys.stdout.flush()


def log_call(tool: str, args) -> None:
    p = os.environ.get("MOCK_LOG")
    if p:
        with open(p, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (tool, json.dumps(args)))


def unhandled(tool: str, args) -> int:
    p = os.environ.get("MOCK_UNHANDLED")
    if p:
        with open(p, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (tool, json.dumps(args)))
    sys.stderr.write("mock %s: unhandled %r\n" % (tool, args))
    return 0


def copy_into(src: str, dest_dir: str) -> bool:
    """adb pull / crash pull semantics: copy src (file or folder) into dest_dir."""
    if not os.path.exists(src):
        return False
    os.makedirs(dest_dir, exist_ok=True)
    target = os.path.join(dest_dir, os.path.basename(src.rstrip("/")))
    if os.path.isdir(src):
        shutil.copytree(src, target, dirs_exist_ok=True)
    else:
        shutil.copy2(src, target)
    return True


# ============================================================================ Android
def packages():
    """(name, path, installer, uid) from the fixture's packages_full.txt"""
    res = []
    for line in rd("packages/packages_full.txt").decode().splitlines():
        if not line.startswith("package:"):
            continue
        spec, _, rest = line[8:].partition("  ")
        path, _, name = spec.rpartition("=")
        res.append((name, path, rest))
    return res


QUERY_FILES = (("android.intent.category.LAUNCHER", "launcher_activities.txt"),
               ("AccessibilityService", "query_accessibility.txt"),
               ("NotificationListenerService", "query_notification_listeners.txt"),
               ("android.net.VpnService", "query_vpn_services.txt"),
               ("android.view.InputMethod", "query_input_methods.txt"),
               ("AutofillService", "query_autofill.txt"),
               ("DEVICE_ADMIN_ENABLED", "query_device_admin.txt"),
               ("BOOT_COMPLETED", "query_boot_receivers.txt"),
               ("SMS_RECEIVED", "query_sms_receivers.txt"))

FILE_CMDS = (("getprop persist.sys.timezone", "device/device_date_tz.txt"),
             ("uname -a", "device/uname_proc_version.txt"),
             ("cat /proc/modules", "device/kernel_modules.txt"),
             ("cat /proc/mounts", "device/mounts.txt"),
             ("getenforce", "device/selinux.txt"),
             ("which su", "device/root_artifacts.txt"),
             ("env; echo", "device/environment.txt"),
             ("ps -A -Z", "device/processes_selinux.txt"),
             ("ps -A -f", "device/processes.txt"),
             ("/proc/net/", "device/net_sockets.txt"),
             ("settings list system", "device/settings_system.txt"),
             ("settings list secure", "device/settings_secure.txt"),
             ("settings list global", "device/settings_global.txt"),
             ("for k in adb_enabled", "device/security_relevant_settings.txt"),
             ("pm list users", "device/users.txt"),
             ("cacerts-added", "device/user_ca_certs.txt"),
             ("pm list packages -f -i -U -u", "packages/packages_full.txt"),
             ("pm list packages -f -3", "packages/packages_3p.txt"),
             ("pm list packages -f -s", "packages/packages_system.txt"),
             ("pm list packages -d", "packages/packages_disabled.txt"),
             ("ls -laR /data/local/tmp", "files/ls_data_local_tmp.txt"),
             ("-name '*.apk'", "files/find_exec_like_sdcard.txt"))


def adb_shell(cmd: str) -> int:
    c = cmd.strip()
    if c == "getprop":
        out(rd("device/getprop.txt"))
        return 0
    if c == "date +%s":
        out("%d\n" % int(time.time()))
        return 0
    if "query-" in c:
        done = set()
        for key, fn in QUERY_FILES:
            if key in c and fn not in done:
                done.add(fn)
                out("== %s\n" % key)
                out(rd("packages/" + fn))
        return 0
    if c == "dumpsys -l":
        names = sorted(os.path.basename(p)[:-4] for p in glob.glob(os.path.join(DEV, "dumpsys", "*.txt")))
        # one hostile name: the script must skip it, not pass it to the device shell
        out("Currently running services:\n" + "".join("  %s\n" % n for n in names) + "  bad;name$(id)\n")
        return 0
    if c.startswith("dumpsys "):
        out(rd("dumpsys/%s.txt" % c.split(None, 1)[1].strip()))
        return 0
    for key, rel in FILE_CMDS:
        if key in c:
            out(rd(rel))
            return 0
    if c == "pm list packages -f":
        out("".join("package:%s=%s\n" % (p, n) for n, p, _ in packages()))
        return 0
    if c == "pm list packages -e":
        out("".join("package:%s\n" % n for n, _, _ in packages()))
        return 0
    if c.startswith("pm path "):
        want = c.split()[-1]
        for n, p, _ in packages():
            if n == want:
                out("package:%s\n" % p)
                return 0
        return 1
    if c.startswith(("id;", "cat /proc/cpuinfo", "top ", "ip addr", "service list", "pm list features",
                     "pm list libraries", "pm list instrumentation", "ls -laR /sdcard", "ls -la /sdcard", "find /sdcard -name '.*'")):
        out("mock output for: %s\n" % c[:60])
        return 0
    return unhandled("adb shell", [c])


def adb_pull(remote: str, dest: str) -> int:
    for n, p, _ in packages():
        if remote == p:
            src = os.path.join(DEV, "apks", n, "base.apk")
            if not os.path.isfile(src):
                sys.stderr.write("adb: error: remote object '%s' does not exist\n" % remote)
                return 1
            os.makedirs(dest, exist_ok=True)
            shutil.copy2(src, os.path.join(dest, "base.apk"))
            out("%s: 1 file pulled\n" % remote)
            return 0
    if copy_into(os.path.join(DEV, "files", "pulled", remote.lstrip("/")), dest):
        out("%s: pulled\n" % remote)
        return 0
    sys.stderr.write("adb: error: failed to stat remote object '%s': No such file or directory\n" % remote)
    return 1


def adb_bugreport(path: str) -> int:
    """A bugreport zip whose main text holds the system properties and the dumpsys sections (as dumpstate writes them)."""
    parts = ["== dumpstate: 2026-12-10 13:00:00\n",
             "------ SYSTEM PROPERTIES (getprop) ------\n%s\n" % rd("device/getprop.txt").decode("utf-8", "replace")]
    for p in sorted(glob.glob(os.path.join(DEV, "dumpsys", "*.txt"))):
        name = os.path.basename(p)[:-4]
        with open(p, encoding="utf-8", errors="replace") as fh:
            parts.append("-" * 77 + "\nDUMP OF SERVICE %s:\n%s\n" % (name, fh.read()))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bugreport-mock-2026-12-10-13-00-00.txt", "".join(parts))
        zf.writestr("main_entry.txt", "bugreport-mock-2026-12-10-13-00-00.txt")
    with open(path, "wb") as fh:
        fh.write(buf.getvalue())
    out("Bug report copied to %s\n" % path)
    return 0


def adb_backup(args) -> int:
    """adb backup -f FILE: the fixture's backup/backup.ab (an unencrypted backup the owner confirmed)."""
    if "-f" not in args or args.index("-f") + 1 >= len(args):
        sys.stderr.write("adb: backup needs -f FILE in this mock\n")
        return 1
    data = rd("backup/backup.ab") or b"ANDROID BACKUP\n5\n0\nnone\n"
    with open(args[args.index("-f") + 1], "wb") as fh:
        fh.write(data)
    return 0


def androidqf(args) -> int:
    """androidqf -s SERIAL -o DIR [-v] [-fast]: copies the fixture's androidqf/ acquisition into DIR."""
    if "-version" in args:
        out("androidqf version v0.0.0-mock (stand-in for tests)\n")
        return 0
    if "-s" in args and args[args.index("-s") + 1] != MID:
        sys.stderr.write("androidqf: device not found\n")
        return 1
    if "-o" not in args or args.index("-o") + 1 >= len(args):
        return unhandled("androidqf", list(args))
    src = os.path.join(DEV, "androidqf")
    if not os.path.isdir(src):
        sys.stderr.write("androidqf: the fixture has no androidqf/ folder\n")
        return 1
    dest = args[args.index("-o") + 1]
    os.makedirs(dest, exist_ok=True)
    shutil.copytree(src, dest, dirs_exist_ok=True)
    out("Started new acquisition in %s (mock)\nAcquisition completed.\n" % dest)
    return 0


def adb(args) -> int:
    a = list(args)
    if a[:1] == ["-s"]:
        if a[1] != MID:
            sys.stderr.write("adb: device '%s' not found\n" % a[1])
            return 1
        a = a[2:]
    if not a:
        return 1
    cmd = a[0]
    if cmd == "version":
        out("Android Debug Bridge version 1.0.41\nVersion 35.0.2-mock\n")
        return 0
    if cmd in ("kill-server", "start-server"):
        return 0
    if cmd == "devices":
        out("List of devices attached\n%s\tdevice%s\n\n" % (MID, " product:panther model:Pixel_7 device:panther transport_id:1" if "-l" in a else ""))
        return 0
    if cmd == "shell":
        return adb_shell(" ".join(a[1:]))
    if cmd == "exec-out" and a[1:3] == ["screencap", "-p"]:
        out(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        return 0
    if cmd == "logcat":
        out(rd("logcat/logcat_all.txt") if "all" in a else b"")
        return 0
    if cmd == "pull":
        rest = [x for x in a[1:] if x != "-a"]
        return adb_pull(rest[0], rest[1])
    if cmd == "bugreport":
        return adb_bugreport(a[1])
    if cmd == "backup":
        return adb_backup(a[1:])
    return unhandled("adb", a)


# ============================================================================ MVT
def mvt(tool: str, args) -> int:
    a = list(args)
    if not a:
        return 1
    if a[0] == "version":
        out("Version: 2026.11.30 (mock)\n")
        return 0
    if a[0] == "download-iocs":
        out("INFO downloaded 0 indicator files (mock)\n")
        return 0
    if "--list-modules" in a:
        out("INFO modules: (mock)\n")
        return 0
    if a[0].startswith("check-") or a[0] == "decrypt-backup":
        o = None
        for flag in ("-o", "--output", "-d", "--destination"):
            if flag in a:
                o = a[a.index(flag) + 1]
        if o:
            os.makedirs(o, exist_ok=True)
            with open(os.path.join(o, "command.log"), "w", encoding="utf-8") as fh:
                fh.write("%s %s (mock)\n" % (tool, " ".join(a)))
        out("INFO [mvt] %s finished (mock): 0 detections\n" % a[0])
        return 0
    return unhandled(tool, a)


# ============================================================================ iOS
def ios_udid_ok(args) -> bool:
    if "-u" in args:
        return args[args.index("-u") + 1] == MID
    return True


def ideviceinfo(args) -> int:
    if "--version" in args:
        out("ideviceinfo 1.3.0-mock\n")
        return 0
    if not ios_udid_ok(args):
        return 1
    if "-q" in args:
        dom = args[args.index("-q") + 1]
        key = args[args.index("-k") + 1] if "-k" in args else ""
        if dom == "com.apple.mobile.backup" and key == "WillEncrypt":
            out("false\n")
        elif dom == "com.apple.security.mac.amfi" and key == "DeveloperModeStatus":
            out(rd("device/developer_mode.txt"))
        else:
            out(rd("device/domain_%s.txt" % dom))
        return 0
    if "-x" in args:
        import plistlib
        kv = dict(l.split(": ", 1) for l in rd("device/ideviceinfo.txt").decode().splitlines() if ": " in l)
        out(plistlib.dumps(kv))
        return 0
    out(rd("device/ideviceinfo.txt"))
    return 0


def idevicebackup2(args) -> int:
    if "--version" in args:
        out("idevicebackup2 1.3.0-mock\n")
        return 0
    if "info" in args:
        out("Backup info (mock)\n")
        return 0
    if "backup" in args:
        dest = args[-1]
        src = os.path.join(DEV, "backup", MID)
        out("Backup directory is \"%s\"\nStarted \"com.apple.mobilebackup2\" service\n" % dest)
        if not copy_into(src, dest):
            return 1
        out("Received 3 files from device.\nBackup Successful.\n")
        return 0
    return unhandled("idevicebackup2", list(args))


def ideviceinstaller(args) -> int:
    if "xml" in args or "--xml" in args:
        out(rd("apps/apps_all.xml"))
        return 0
    if "--list-archives" in args or "list-archives" in args:
        out("No archives (mock)\n")
        return 0
    out("CFBundleIdentifier, CFBundleShortVersionString, CFBundleDisplayName\ncom.example.notes, \"3.1\", \"Notes Plus\"\n")
    return 0


def ideviceprovision(args) -> int:
    if "list" in args:
        files = sorted(glob.glob(os.path.join(DEV, "profiles", "mobileprovision", "*")))
        out("Device has %d provisioning profiles installed:\n" % len(files) + "".join("%s\n" % os.path.basename(f) for f in files))
        return 0
    if "copy" in args:
        dest = args[-1]
        os.makedirs(dest, exist_ok=True)
        for f in glob.glob(os.path.join(DEV, "profiles", "mobileprovision", "*")):
            shutil.copy2(f, dest)
        return 0
    return unhandled("ideviceprovision", list(args))


def crash_copy(dest: str) -> int:
    os.makedirs(dest, exist_ok=True)
    for f in glob.glob(os.path.join(DEV, "crash", "*.ips")):
        shutil.copy2(f, dest)
    out("copied crash reports (mock)\n")
    return 0


def idevicesyslog(args) -> int:
    out(rd("syslog/syslog_live.txt"))
    try:
        time.sleep(3600)   # killed by the script's timeout, like the real tool
    except KeyboardInterrupt:
        pass
    return 0


def pymobiledevice3(args) -> int:
    a = list(args)
    if a[:2] == ["apps", "list"]:
        import plistlib
        apps = plistlib.loads(rd("apps/apps_all.xml")) if rd("apps/apps_all.xml") else []
        out(json.dumps({x.get("CFBundleIdentifier"): x for x in apps}, default=str, indent=1) + "\n")
        return 0
    if a[:2] == ["profile", "list"]:
        out(rd("profiles/config_profiles.txt"))
        return 0
    if a[:2] == ["profile", "cloud-configuration"]:
        out(rd("profiles/cloud_configuration.txt"))
        return 0
    if a[:2] == ["amfi", "developer-mode-status"]:
        out(rd("device/developer_mode.txt"))
        return 0
    if a[:2] == ["crash", "pull"]:
        return crash_copy(a[2])
    if a[:2] == ["crash", "sysdiagnose"]:
        src = glob.glob(os.path.join(DEV, "sysdiagnose", "*.tar.gz"))
        if src:
            os.makedirs(os.path.dirname(a[2]), exist_ok=True)
            shutil.copy2(src[0], a[2])
            return 0
        return 1
    return unhandled("pymobiledevice3", a)


def main() -> int:
    tool = os.environ.get("MOCK_TOOL") or os.path.basename(sys.argv[0])
    args = sys.argv[1:]
    log_call(tool, args)
    if not DEV or not os.path.isdir(DEV):
        sys.stderr.write("mock %s: MOCK_DEVICE is not set to a fixture case folder\n" % tool)
        return 1
    if tool == "adb":
        return adb(args)
    if tool == "androidqf":
        return androidqf(args)
    if tool in ("mvt-android", "mvt-ios"):
        return mvt(tool, args)
    if tool == "idevice_id":
        out("%s\n" % MID)
        return 0
    if tool == "ideviceinfo":
        return ideviceinfo(args)
    if tool == "idevicepair":
        out("SUCCESS: Validated pairing with device %s\n" % MID)
        return 0
    if tool == "idevicebackup2":
        return idevicebackup2(args)
    if tool == "ideviceinstaller":
        return ideviceinstaller(args)
    if tool == "ideviceprovision":
        return ideviceprovision(args)
    if tool == "idevicecrashreport":
        return crash_copy(args[-1])
    if tool == "idevicesyslog":
        return idevicesyslog(args)
    if tool == "idevicediagnostics":
        out("Diagnostics (mock) %s\n" % " ".join(args))
        return 0
    if tool == "idevicedate":
        out(time.strftime("%a %b %d %H:%M:%S %Z %Y\n", time.gmtime()))
        return 0
    if tool == "pymobiledevice3":
        return pymobiledevice3(args)
    return unhandled(tool, args)


if __name__ == "__main__":
    sys.exit(main())
