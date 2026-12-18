"""Android analysis of an android_forensic.sh case folder.

Everything here reads files the acquisition script already wrote; nothing talks to a device.
Each check copes with missing or partial data (older cases, devices that refuse a command) and
says so in the coverage notes instead of guessing."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from . import apk as apkmod
from .context import Context
from .findings import (C_BACKDOOR, C_CONFIG, C_COVERAGE, C_EVASION, C_INTEGRITY, C_IOC, C_MITM, C_ROOT, C_SCANNER,
                       C_SIDELOAD, C_SPY, RANK, Evidence, severity_for_score)
from .util import (DeviceClock, MiB, iter_lines, parse_getprop, parse_local_ts, parse_settings, sanitize, uniq)

PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")
COMP_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)/([A-Za-z0-9_.$]+)")

STORE_INSTALLERS = {
    "com.android.vending", "com.google.android.feedback", "com.sec.android.app.samsungapps", "com.amazon.venezia",
    "com.huawei.appmarket", "com.xiaomi.mipicks", "com.xiaomi.market", "com.heytap.market", "com.oppo.market",
    "com.bbk.appstore", "com.oneplus.market", "com.hihonor.appmarket",
}
INSTALLER_UIS = {"com.google.android.packageinstaller", "com.android.packageinstaller",
                 "com.miui.packageinstaller", "com.samsung.android.packageinstaller"}
ADB_INSTALLER = "com.android.shell"
SYSTEM_PATHS = ("/system/", "/product/", "/vendor/", "/system_ext/", "/apex/", "/odm/", "/oem/", "/preload/",
                "/my_product/", "/my_region/", "/my_stock/", "/my_heytap/", "/my_carrier/", "/my_bigball/")

ROOT_PACKAGES = {
    "com.topjohnwu.magisk": "Magisk", "io.github.vvb2060.magisk": "Magisk (alpha)",
    "io.github.huskydg.magisk": "Kitsune Mask (Magisk fork)", "me.weishu.kernelsu": "KernelSU manager",
    "com.rifsxd.ksunext": "KernelSU Next manager", "me.bmax.apatch": "APatch manager",
    "eu.chainfire.supersu": "SuperSU", "com.koushikdutta.superuser": "Superuser (Koush)",
    "com.noshufou.android.su": "Superuser", "com.noshufou.android.su.elite": "Superuser Elite",
    "com.thirdparty.superuser": "Superuser", "com.yellowes.su": "su app", "com.kingroot.kinguser": "KingRoot",
    "com.kingo.root": "KingoRoot", "com.zhiqupk.root.global": "One Click Root", "com.smedialink.oneclickroot": "One Click Root",
    "com.alephzain.framaroot": "Framaroot", "com.devadvance.rootcloak": "RootCloak", "com.devadvance.rootcloakplus": "RootCloak Plus",
    "com.amphoras.hidemyroot": "Hide My Root", "com.formyhm.hideroot": "Hide Root", "com.saurik.substrate": "Cydia Substrate",
}
HOOK_PACKAGES = {
    "de.robv.android.xposed.installer": "Xposed Installer", "org.meowcat.edxposed.manager": "EdXposed Manager",
    "org.lsposed.manager": "LSPosed Manager", "io.github.lsposed.manager": "LSPosed Manager",
    "com.solohsu.android.edxp.manager": "EdXposed Manager", "top.canyie.dreamland.manager": "Dreamland",
    "org.lsposed.lspatch": "LSPatch manager", "com.android.vendor.lspatch": "LSPatch",
}
ADB_PRIV_PACKAGES = {"moe.shizuku.privileged.api": "Shizuku (gives apps ADB-level privileges)"}

# Development/privileged permissions a normal app can only hold if someone granted them over ADB
# (pm grant) or the app is signed with the platform key.
ADB_GRANT_PERMS = {
    "android.permission.WRITE_SECURE_SETTINGS": (25, "can change secure settings, e.g. switch on its own accessibility service"),
    "android.permission.READ_LOGS": (15, "can read the system log of all apps"),
    "android.permission.DUMP": (10, "can read dumpsys state of all services"),
    "android.permission.INSTALL_PACKAGES": (20, "can install apps silently"),
    "android.permission.DELETE_PACKAGES": (15, "can uninstall apps silently"),
    "android.permission.CHANGE_COMPONENT_ENABLED_STATE": (10, "can enable/disable app components of other apps"),
    "android.permission.INTERACT_ACROSS_USERS": (10, "can act across users/profiles"),
    "android.permission.INTERACT_ACROSS_USERS_FULL": (10, "can act across users/profiles"),
    "android.permission.MANAGE_USERS": (10, "can manage users"),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": (10, "can read privileged phone identifiers"),
    "android.permission.CAPTURE_AUDIO_OUTPUT": (15, "can capture audio output (call audio)"),
    "android.permission.GRANT_RUNTIME_PERMISSIONS": (20, "can grant itself and others runtime permissions"),
    "android.permission.MANAGE_DEVICE_ADMINS": (15, "can add or remove device admins"),
    "android.permission.SET_ACTIVITY_WATCHER": (10, "can watch all activity starts"),
}

SURVEILLANCE_GROUPS = [
    ("SMS", {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"}),
    ("call log", {"android.permission.READ_CALL_LOG"}),
    ("contacts", {"android.permission.READ_CONTACTS"}),
    ("microphone", {"android.permission.RECORD_AUDIO"}),
    ("camera", {"android.permission.CAMERA"}),
    ("precise location", {"android.permission.ACCESS_FINE_LOCATION"}),
    ("files/photos", {"android.permission.READ_EXTERNAL_STORAGE", "android.permission.READ_MEDIA_IMAGES",
                      "android.permission.READ_MEDIA_VIDEO", "android.permission.MANAGE_EXTERNAL_STORAGE"}),
    ("phone state/accounts", {"android.permission.READ_PHONE_STATE", "android.permission.GET_ACCOUNTS",
                              "android.permission.READ_PHONE_NUMBERS"}),
]

SENSITIVE_OPS = {
    "CAMERA": "camera", "RECORD_AUDIO": "microphone", "PHONE_CALL_MICROPHONE": "microphone during calls",
    "PHONE_CALL_CAMERA": "camera during calls", "FINE_LOCATION": "precise location", "COARSE_LOCATION": "location",
    "MONITOR_LOCATION": "location monitoring", "MONITOR_HIGH_POWER_LOCATION": "high-power location",
    "READ_SMS": "SMS", "RECEIVE_SMS": "incoming SMS", "SEND_SMS": "sending SMS", "READ_CALL_LOG": "call log",
    "READ_CONTACTS": "contacts", "PROJECT_MEDIA": "screen capture", "READ_CLIPBOARD": "clipboard",
    "READ_MEDIA_IMAGES": "photos", "READ_EXTERNAL_STORAGE": "files",
}

GENERIC_LABEL = re.compile(
    r"^(?:android |google |samsung )?(?:system|device|security|wi-?fi|sync|update|updates|google|play|services?|"
    r"settings|battery|core|framework|process|android)(?: (?:service|services|update|updates|manager|health|"
    r"security|sync|wi-?fi|core|framework|process|settings|system|play|helper|support))*$", re.I)
MASQUERADE_PREFIXES = ("com.android.", "android.", "com.google.android.", "com.samsung.android.", "com.sec.android.",
                       "com.qualcomm.", "com.mediatek.", "com.miui.", "com.xiaomi.", "com.huawei.", "com.oppo.",
                       "com.coloros.", "com.oneplus.", "com.motorola.", "com.lge.", "com.sonymobile.")

BACKDOOR_PORTS = {5555: "ADB over TCP", 5037: "ADB server", 27042: "Frida server", 27043: "Frida server",
                  22: "SSH", 2222: "SSH (alt)", 8022: "SSH (Termux)", 23: "Telnet", 2323: "Telnet (alt)",
                  4444: "classic reverse/bind shell port", 4445: "classic shell port", 1337: "classic shell port",
                  31337: "classic backdoor port", 6666: "classic backdoor port", 9001: "Tor/backdoor port", 1234: "classic shell port"}

PROC_RULES = [
    # (rule, severity, category, regex on the full command line, title, attack)
    ("AND-PROC-FRIDA", "HIGH", C_ROOT, re.compile(r"(?i)(^|/)(frida(-server|-helper|-inject|-gadget)?[\w.-]*|re\.frida\.server|linjector)(\s|$)"),
     "Frida instrumentation server running", ["T1633.001"]),
    ("AND-PROC-ROOTD", "HIGH", C_ROOT, re.compile(r"(?i)(^|/)(magiskd|magisk(32|64)?|magiskpolicy|daemonsu|ksud|apd|zygiskd\w*|lspd|riru\w*)(\s|$)|\bsu --daemon\b"),
     "Root daemon running (Magisk/KernelSU/APatch/SuperSU)", ["T1404"]),
    ("AND-PROC-SHELLD", "HIGH", C_BACKDOOR, re.compile(r"(?i)(^|/)(telnetd|sshd|dropbear|utelnetd)(\s|$)|busybox\s+telnetd"),
     "Remote login server (telnet/SSH) running on the phone", ["T1663"]),
    ("AND-PROC-NETCAT", "HIGH", C_BACKDOOR, re.compile(r"(?i)(^|/)(nc|ncat|netcat|socat)(\s.*)?\s-(l|e|c)\b|busybox\s+nc\s|/dev/tcp/|\b(sh|bash)\s+-i\b|meterpreter|\bmsfvenom\b"),
     "Network shell / netcat-style listener or reverse shell", ["T1623.001"]),
    ("AND-PROC-DEBUG", "MEDIUM", C_ROOT, re.compile(r"(?i)(^|/)(gdbserver\w*|lldb-server|strace|ltrace|tcpdump)(\s|$)"),
     "Debugging or packet-capture tool running", []),
]
WRITABLE_EXEC = re.compile(r"^(/data/local/tmp/|/sdcard/|/storage/|/mnt/sdcard/|/data/media/|/data/data/|/data/user/\d+/|/cache/)")

LOGCAT_RULES = [
    ("AND-LOG-FRIDA", "MEDIUM", C_ROOT, re.compile(r"(?i)\bfrida\b|gum-js-loop|frida-agent"), "Frida instrumentation traces in the log", ["T1633.001"]),
    ("AND-LOG-HOOK", "MEDIUM", C_ROOT, re.compile(r"\b(LSPosed|EdXposed|XposedBridge|Xposed|Zygisk|zygisk|Riru|SandHook|LSPlant)\b"),
     "Hooking framework (Xposed/LSPosed/Zygisk) traces in the log", []),
    ("AND-LOG-ROOT", "MEDIUM", C_ROOT, re.compile(r"\b(Magisk|magiskd|MagiskSU|KernelSU|ksud|APatch|SuperSU|daemonsu)\b"),
     "Root tool traces in the log", ["T1404"]),
    ("AND-LOG-DEXLOAD", "MEDIUM", C_EVASION, re.compile(r"(?i)(DexClassLoader|InMemoryDexClassLoader|dex2oat|DexFile).{0,200}(/data/local/tmp/|/sdcard/|/storage/emulated/)"),
     "Code loaded from shared storage or /data/local/tmp", ["T1407"]),
]


# ============================================================================ parsers
def parse_pm_list(text: str) -> Dict[str, Dict[str, str]]:
    """`pm list packages -f -i -U -u` -> {package: {path, installer, uid}}"""
    out: Dict[str, Dict[str, str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        parts = line[8:].split()
        if not parts:
            continue
        tok = parts[0]
        if tok.startswith("/") and "=" in tok:
            path, name = tok.rsplit("=", 1)
        else:
            path, name = "", tok
        d = {"path": path, "installer": "", "uid": ""}
        for p in parts[1:]:
            if p.startswith("installer="):
                d["installer"] = p[10:]
            elif p.startswith("uid:"):
                d["uid"] = p[4:]
        out[name] = d
    return out


def _kv(s: str) -> Dict[str, str]:
    return dict(re.findall(r"(\w+)=(\S+)", s))


SECTIONS = {"requested permissions", "install permissions", "runtime permissions", "declared permissions",
            "disabledComponents", "enabledComponents", "usesLibraries", "usesOptionalLibraries", "usesStaticLibraries",
            "usesLibraryFiles", "usesSdkLibraries", "overlay paths", "legacy overlay paths", "Queries"}


def new_pkginfo() -> Dict[str, object]:
    return {"uid": "", "code_path": "", "version_name": "", "version_code": "", "target_sdk": "", "flags": set(),
            "private_flags": set(), "timestamp": "", "first_install": "", "last_update": "", "installer": "",
            "initiating": "", "originating": "", "package_source": "", "signatures": "", "requested": set(),
            "granted": set(), "denied": set(), "users": {}, "disabled_components": set(), "apk_signing_version": ""}


def parse_dumpsys_package(lines: Iterable[str]) -> Dict[str, Dict[str, object]]:
    """The 'Packages:' section of `dumpsys package` -> {package: info}. Version-tolerant: works
    from the indentation of section headers, not fixed column counts."""
    pkgs: Dict[str, Dict[str, object]] = {}
    in_pk = False
    cur: Optional[Dict[str, object]] = None
    section: Optional[str] = None
    sec_indent = 0
    user: Optional[str] = None
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if indent == 0:
            in_pk = s == "Packages:"
            cur = None
            section = None
            continue
        if not in_pk:
            continue
        m = re.match(r"^Package \[([^\]]+)\] \([0-9a-fA-F]+\):$", s)
        if m and indent <= 4:
            cur = pkgs.setdefault(m.group(1), new_pkginfo())
            section, user = None, None
            continue
        if cur is None:
            continue
        if section is not None and indent > sec_indent:
            item = s
            if section == "requested permissions":
                cur["requested"].add(item.split(":", 1)[0].strip())
            elif section in ("install permissions", "runtime permissions"):
                mm = re.match(r"^([\w.]+): granted=(true|false)", item)
                if mm:
                    (cur["granted"] if mm.group(2) == "true" else cur["denied"]).add(mm.group(1))
            elif section == "disabledComponents" and (user in (None, "0")):
                cur["disabled_components"].add(item)
            continue
        section = None
        if s.endswith(":") and s[:-1] in SECTIONS:
            section, sec_indent = s[:-1], indent
            continue
        mu = re.match(r"^User (\d+):(.*)$", s)
        if mu:
            user = mu.group(1)
            cur["users"][user] = _kv(mu.group(2))
            continue
        if "=" not in s:
            continue
        key, _, val = s.partition("=")
        if key in ("userId", "appId"):
            cur["uid"] = val.strip()
        elif key == "codePath":
            cur["code_path"] = val
        elif key == "versionCode":
            kv = _kv(s)
            cur["version_code"] = kv.get("versionCode", "")
            cur["target_sdk"] = kv.get("targetSdk", "")
        elif key == "versionName":
            cur["version_name"] = val
        elif key in ("flags", "pkgFlags"):
            cur["flags"].update(re.findall(r"[A-Z_]+", val))
        elif key == "privateFlags":
            cur["private_flags"].update(re.findall(r"[A-Z_]+", val))
        elif key == "timeStamp":
            cur["timestamp"] = val
        elif key == "firstInstallTime" and (user in (None, "0") or not cur["first_install"]):
            cur["first_install"] = val
        elif key == "lastUpdateTime":
            cur["last_update"] = val
        elif key == "installerPackageName":
            cur["installer"] = val
        elif key == "initiatingPackageName":
            cur["initiating"] = val
        elif key == "originatingPackageName":
            cur["originating"] = val
        elif key == "packageSource":
            cur["package_source"] = val.split()[0] if val else ""
        elif key == "signatures":
            cur["signatures"] = val
        elif key == "apkSigningVersion":
            cur["apk_signing_version"] = val
    return pkgs


def parse_resolver_tables(lines: Iterable[str]) -> Dict[str, Dict[str, Dict[str, Set[str]]]]:
    """'Activity/Receiver/Service Resolver Table' sections of `dumpsys package`:
    {table: {action: {component: categories}}} for the Non-Data Actions part."""
    tables: Dict[str, Dict[str, Dict[str, Set[str]]]] = {}
    table = None
    in_nda = False
    sub_indent = 0
    action = None
    comp = None
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if indent == 0:
            m = re.match(r"^(Activity|Receiver|Service|Provider) Resolver Table:$", s)
            table = m.group(1).lower() if m else None
            in_nda, action, comp = False, None, None
            if table:
                tables.setdefault(table, {})
            continue
        if table is None:
            continue
        if s.endswith(":") and indent <= 2:
            in_nda = s == "Non-Data Actions:"
            sub_indent = indent
            action, comp = None, None
            continue
        if not in_nda or indent <= sub_indent:
            continue
        m = re.match(r"^[0-9a-fA-F]+ ([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)(?: filter [0-9a-fA-F]+)?$", s)
        if m and action:
            comp = m.group(1)
            tables[table].setdefault(action, {}).setdefault(comp, set())
            continue
        if s.endswith(":") and " " not in s and not s.startswith(("Action", "Category")):
            action, comp = s[:-1], None
            continue
        mc = re.match(r'^Category: "([^"]+)"', s)
        if mc and action and comp:
            tables[table][action][comp].add(mc.group(1))
    return tables


def expand_component(comp: str) -> Tuple[str, str]:
    """'pkg/.Cls' -> (pkg, 'pkg.Cls')"""
    pkg, _, cls = comp.partition("/")
    if cls.startswith("."):
        cls = pkg + cls
    return pkg, cls


def parse_component_list(val: str) -> List[Tuple[str, str]]:
    """'a/.X:b/c.Y' (settings value) -> [(pkg, full class)]"""
    out = []
    for part in re.split(r"[:]", val or ""):
        part = part.split(";", 1)[0].strip()
        m = COMP_RE.fullmatch(part)
        if m:
            out.append(expand_component(part))
    return out


def parse_device_policy(text: str) -> Dict[str, object]:
    res: Dict[str, object] = {"admins": [], "device_owner": None, "profile_owners": []}
    mode = None
    cur_admin = None
    in_pol = False
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("Device Owner"):
            mode = "do"
            continue
        m = re.match(r"^Profile Owner \(User (\d+)\)", s)
        if m:
            mode = "po:" + m.group(1)
            continue
        m = re.match(r"^Enabled Device Admins \(User (\d+)", s)
        if m:
            mode = "admins:" + m.group(1)
            continue
        ma = re.search(r"admin=ComponentInfo\{([^}]+)\}", s)
        if ma and mode == "do":
            res["device_owner"] = ma.group(1)
            continue
        if ma and mode and mode.startswith("po:"):
            res["profile_owners"].append((mode[3:], ma.group(1)))
            continue
        if mode and mode.startswith("admins:"):
            mc = re.match(r"^([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+):$", s)
            if mc:
                cur_admin = {"user": mode[7:], "component": mc.group(1), "policies": []}
                res["admins"].append(cur_admin)
                in_pol = False
                continue
            if s == "policies:":
                in_pol = True
                continue
            if in_pol and cur_admin is not None and re.match(r"^[a-z][a-z0-9-]+$", s):
                cur_admin["policies"].append(s)
                continue
            if not line.startswith("      ") and not re.match(r"^\w+=", s):
                in_pol = False
    return res


def parse_roles(text: str) -> Dict[str, List[str]]:
    roles: Dict[str, List[str]] = {}
    name = None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^name=(android\.app\.role\.\w+)", s)
        if m:
            name = m.group(1)
            continue
        m = re.match(r"^holders=(.*)$", s)
        if m and name:
            roles[name] = [h.strip() for h in m.group(1).split(",") if h.strip()]
            name = None
    return roles


_DUR = re.compile(r"\+?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?")


def _rel_duration(s: str) -> Optional[dt.timedelta]:
    m = _DUR.fullmatch(s.strip())
    if not m or not any(m.groups()):
        return None
    d, h, mi, se, ms = (int(x) if x else 0 for x in m.groups())
    return dt.timedelta(days=d, hours=h, minutes=mi, seconds=se, milliseconds=ms)


def parse_appops(text: str, dump_time: Optional[dt.datetime] = None) -> Dict[str, Dict[str, Dict[str, object]]]:
    """`dumpsys appops` -> {package: {op: {"mode", "last" (naive local datetime), "rel" (bool)}}}.
    Handles the Android 10+ 'Access: [..] YYYY-MM-DD hh:mm:ss' form and the older
    'OP: mode=allow; time=+1h2m ago' form (relative to dump_time, a naive local datetime)."""
    res: Dict[str, Dict[str, Dict[str, object]]] = {}
    pkg = None
    op = None
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        m = re.match(r"^Uid (\S+):$", s)
        if m:
            pkg, op = None, None
            continue
        m = re.match(r"^Package ([A-Za-z0-9_.]+):$", s)
        if m:
            pkg, op = m.group(1), None
            res.setdefault(pkg, {})
            continue
        if pkg is None:
            continue
        m = re.match(r"^([A-Z][A-Z0-9_]+)(?: \(([^)]*)\))?:(.*)$", s)
        if m and not s.startswith(("Access:", "Reject:")):
            op = m.group(1)
            rec = res[pkg].setdefault(op, {"mode": "", "last": None, "rel": False})
            mode = (m.group(2) or "").split("/", 1)[0].strip()
            rest = m.group(3)
            mm = re.search(r"mode=(\w+)", rest)
            if mm:
                mode = mm.group(1)
            if mode:
                rec["mode"] = mode
            mt = re.search(r"time=(\+[\dhmsd]+) ago", rest)
            if mt and dump_time is not None:
                d = _rel_duration(mt.group(1))
                if d is not None:
                    t = dump_time - d
                    if rec["last"] is None or t > rec["last"]:
                        rec["last"], rec["rel"] = t, True
            continue
        if op and s.startswith("Access:"):
            ts = parse_local_ts(s)
            rec = res[pkg][op]
            if ts and (rec["last"] is None or ts > rec["last"]):
                rec["last"], rec["rel"] = ts, False
    return res


def _hex_ip(h: str) -> str:
    try:
        if len(h) == 8:
            return ".".join(str(b) for b in bytes.fromhex(h)[::-1])
        if len(h) == 32:
            words = [bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8)]
            raw = b"".join(words)
            if raw[:12] == b"\x00" * 10 + b"\xff\xff":
                return ".".join(str(b) for b in raw[12:])
            import ipaddress
            return str(ipaddress.IPv6Address(raw))
    except ValueError:
        pass
    return h


TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
              "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def parse_proc_net(text: str) -> Tuple[List[Dict[str, object]], Set[str]]:
    """/proc/net/{tcp,tcp6,udp,udp6} sections of device/net_sockets.txt -> (sockets, sections read)."""
    socks: List[Dict[str, object]] = []
    seen: Set[str] = set()
    proto = None
    for line in text.splitlines():
        m = re.match(r"^== /proc/net/(\w+)", line)
        if m:
            proto = m.group(1) if m.group(1) in ("tcp", "tcp6", "udp", "udp6") else None
            continue
        if proto is None:
            continue
        parts = line.split()
        if len(parts) < 10 or not re.match(r"^\d+:$", parts[0]):
            continue
        seen.add(proto)
        try:
            lip, lport = parts[1].split(":")
            rip, rport = parts[2].split(":")
            st = parts[3].upper()
            socks.append({"proto": proto, "local_ip": _hex_ip(lip), "local_port": int(lport, 16),
                          "remote_ip": _hex_ip(rip), "remote_port": int(rport, 16),
                          "state": TCP_STATES.get(st, st) if proto.startswith("tcp") else ("LISTEN" if st == "07" else st),
                          "uid": int(parts[7]), "inode": parts[9]})
        except (ValueError, IndexError):
            continue
    return socks, seen


def parse_ps(text: str) -> List[Dict[str, str]]:
    """`ps -A -f` (UID PID PPID C STIME TTY TIME CMD) or toybox `ps -A` (USER PID PPID VSZ RSS WCHAN ADDR S NAME)."""
    out = []
    header = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if header is None:
            if re.match(r"^\s*(UID|USER)\s+PID\s+PPID", line):
                header = line.split()
            continue
        if re.match(r"^\s*(UID|USER)\s+PID\s+PPID", line):
            continue
        n = len(header)
        parts = line.split(None, n - 1)
        if len(parts) < n:
            continue
        cmd_key = "CMD" if "CMD" in header else ("NAME" if "NAME" in header else header[-1])
        rec = dict(zip(header, parts))
        out.append({"user": rec.get("UID", rec.get("USER", "")), "pid": rec.get("PID", ""),
                    "ppid": rec.get("PPID", ""), "cmd": rec.get(cmd_key, "")})
    return out


def parse_ps_z(text: str) -> List[Dict[str, str]]:
    """`ps -A -Z`: LABEL USER PID PPID VSZ RSS WCHAN ADDR S NAME"""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 10 and parts[0].startswith("u:r:"):
            out.append({"label": parts[0], "user": parts[1], "pid": parts[2], "cmd": " ".join(parts[9:])})
    return out


_LS_LINE = re.compile(r"^([-dlcbps][rwxsStT-]{9})[.+@]?\s+\d+\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d)\s+(.+)$")


def parse_ls_lR(text: str) -> List[Dict[str, object]]:
    """toybox `ls -laR` output -> entries with dir, name, mode, size, mtime (naive local)."""
    out = []
    d = ""
    for line in text.splitlines():
        if line.endswith(":") and line.startswith("/"):
            d = line[:-1]
            continue
        m = _LS_LINE.match(line)
        if not m:
            continue
        name = m.group(6)
        if name in (".", ".."):
            continue
        if m.group(1)[0] == "l" and " -> " in name:
            name = name.split(" -> ", 1)[0]
        try:
            mtime = dt.datetime.strptime(m.group(5), "%Y-%m-%d %H:%M")
        except ValueError:
            mtime = None
        out.append({"dir": d, "name": name, "mode": m.group(1), "owner": m.group(2), "size": int(m.group(4)),
                    "mtime": mtime, "exec": m.group(1)[0] == "-" and "x" in m.group(1)})
    return out


def parse_deviceidle_user_whitelist(text: str) -> Set[str]:
    out: Set[str] = set()
    on = False
    for line in text.splitlines():
        s = line.strip()
        if re.match(r"^Whitelist user apps:|^Allowlist user apps:", s):
            on = True
            continue
        if on:
            if PKG_RE.match(s) and line.startswith("    "):
                out.add(s)
            else:
                on = False
    return out


def parse_section_bugreport(path: str, wanted: Set[str], max_bytes: int = 768 * MiB,
                            per_section: int = 128 * MiB) -> Dict[str, List[str]]:
    """Pull 'DUMP OF SERVICE <name>:' sections out of the main text file of a bugreport zip."""
    import zipfile
    out: Dict[str, List[str]] = {}
    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile, ValueError):
        return out
    with zf:
        names = zf.namelist()
        main = None
        if "main_entry.txt" in names:
            try:
                main = zf.read("main_entry.txt").decode("utf-8", "replace").strip()
            except (OSError, KeyError, zipfile.BadZipFile, RuntimeError):
                main = None
        if main not in names:
            cands = [n for n in names if re.match(r"^bugreport-.*\.txt$", n)]
            main = cands[0] if cands else None
        if not main:
            return out
        cur = None
        size = 0
        read = 0
        try:
            with zf.open(main) as fh:
                for raw in fh:
                    read += len(raw)
                    if read > max_bytes:
                        break
                    line = raw.decode("utf-8", "replace")
                    if line.startswith("DUMP OF SERVICE "):
                        name = line[16:].strip().rstrip(":")
                        name = name.split(" ", 1)[-1] if name.startswith(("CRITICAL ", "HIGH ", "NORMAL ")) else name
                        cur = name if name in wanted else None
                        size = 0
                        if cur is not None:
                            out[cur] = []
                        continue
                    if line.startswith("--------- ") and "was the duration of dumpsys" in line:
                        cur = None
                        continue
                    if cur is not None:
                        size += len(raw)
                        if size <= per_section:
                            out[cur].append(line)
        except (OSError, zipfile.BadZipFile, RuntimeError, EOFError):
            pass
    return out


# ============================================================================ analysis
class App:
    def __init__(self, name: str):
        self.name = name
        self.path = ""
        self.installer = ""
        self.uid = ""
        self.system = False
        self.info: Dict[str, object] = new_pkginfo()
        self.apk: Optional[apkmod.ApkReport] = None
        self.label = ""
        self.launcher: Optional[bool] = None
        self.launcher_src = ""
        self.launcher_components: Set[str] = set()
        self.declared: Dict[str, Set[str]] = {}
        self.enabled_caps: Dict[str, str] = {}
        self.ops: Dict[str, Dict[str, object]] = {}
        self.signals: List[Tuple[int, str, str, List[str], List[Evidence]]] = []
        self.disabled = False

    def add(self, points: int, code: str, text: str, attack: Optional[List[str]] = None,
            evidence: Optional[List[Evidence]] = None) -> None:
        if any(c == code for _, c, _, _, _ in self.signals):
            return
        self.signals.append((points, code, text, list(attack or []), list(evidence or [])))

    def has(self, code: str) -> bool:
        return any(c == code for _, c, _, _, _ in self.signals)


class AndroidAnalyzer:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.f = ctx.f
        self.props: Dict[str, str] = {}
        self.settings: Dict[str, Dict[str, str]] = {"system": {}, "secure": {}, "global": {}}
        self.apps: Dict[str, App] = {}
        self.uid_map: Dict[int, List[str]] = {}
        self.dumpsys_cache: Dict[str, str] = {}
        self.bugreport_sections: Optional[Dict[str, List[str]]] = None
        stores = os.environ.get("KNOWN_INSTALLERS_RE", "")
        self.stores = set(STORE_INSTALLERS)
        if stores:
            for part in stores.split("|"):
                p = part.replace("\\.", ".").strip()
                if PKG_RE.match(p):
                    self.stores.add(p)
        self.dump_local: Optional[dt.datetime] = None
        self._dsrc: Dict[str, str] = {}

    # ------------------------------------------------------------------ helpers
    def dumpsys(self, service: str) -> Tuple[str, str]:
        """(text, relative source path) for a dumpsys service: the per-service file, else the
        section in bugreport.zip, else ('', '')."""
        if service in self.dumpsys_cache:
            return self.dumpsys_cache[service], self._dsrc.get(service, "")
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", service)
        rel = "dumpsys/%s.txt" % safe
        txt = self.ctx.text(rel, 512 * MiB) if self.ctx.has(rel) else ""
        src = rel if txt.strip() else ""
        if not txt.strip() and self.ctx.has("bugreport/bugreport.zip"):
            if self.bugreport_sections is None:
                self.bugreport_sections = parse_section_bugreport(
                    self.ctx.p("bugreport/bugreport.zip"),
                    {"package", "appops", "device_policy", "role", "deviceidle", "media.camera", "audio",
                     "media_projection", "wifi", "connectivity", "accessibility", "notification", "user"})
            lines = self.bugreport_sections.get(service)
            if lines:
                txt = "".join(lines)
                src = "bugreport/bugreport.zip (DUMP OF SERVICE %s)" % service
        self.dumpsys_cache[service] = txt
        self._dsrc[service] = src
        return txt, src

    def setting(self, ns: str, key: str) -> Optional[str]:
        v = self.settings.get(ns, {}).get(key)
        return None if v in (None, "null") else v

    def app(self, name: str) -> App:
        a = self.apps.get(name)
        if a is None:
            a = self.apps[name] = App(name)
        return a

    def pkg_of_uid(self, uid: int) -> List[str]:
        return self.uid_map.get(uid % 100000 if uid >= 10000 else uid, [])

    def run_check(self, name: str, fn) -> None:
        try:
            fn()
        except Exception as e:  # one broken check must not stop the others
            self.f.error("android:" + name, e)

    # ------------------------------------------------------------------ main
    def run(self) -> None:
        for name, fn in (("properties", self.load_props), ("settings", self.load_settings),
                         ("packages", self.load_packages), ("integrity", self.check_integrity),
                         ("root", self.check_root), ("adb", self.check_adb), ("config", self.check_config),
                         ("network-config", self.check_network_config), ("device-admin", self.check_device_admin),
                         ("capabilities", self.check_capabilities), ("appops", self.check_appops),
                         ("apk-static", self.check_apks), ("processes", self.check_processes),
                         ("sockets", self.check_sockets), ("files", self.check_files),
                         ("logcat", self.check_logcat), ("active-sensors", self.check_active_sensors),
                         ("app-risk", self.score_apps), ("scanners", self.check_scanner_outputs),
                         ("mvt", self.check_mvt), ("timeline", self.timeline_events)):
            self.run_check(name, fn)

    # ------------------------------------------------------------------ loading
    def load_props(self) -> None:
        rel = "device/getprop.txt"
        if not self.ctx.has(rel):
            self.f.note("system properties", "missing", "device/getprop.txt not found")
            return
        self.props = parse_getprop(self.ctx.text(rel))
        p = self.props
        dev = self.ctx.device
        for k, label in (("ro.product.manufacturer", "manufacturer"), ("ro.product.model", "model"),
                         ("ro.build.version.release", "android_version"), ("ro.build.version.sdk", "sdk"),
                         ("ro.build.version.security_patch", "security_patch"), ("ro.build.fingerprint", "fingerprint"),
                         ("ro.build.type", "build_type"), ("ro.build.tags", "build_tags"),
                         ("ro.boot.verifiedbootstate", "verified_boot_state"), ("persist.sys.timezone", "timezone"),
                         ("ro.serialno", "serial")):
            if p.get(k):
                dev[label] = sanitize(p[k], 200)
        tz = p.get("persist.sys.timezone", "")
        offset = ""
        dt_txt = self.ctx.text("device/device_date_tz.txt", MiB)
        m = re.search(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)([+-]\d{4})", dt_txt)
        if m:
            offset = m.group(2)
            try:
                self.dump_local = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                pass
        self.ctx.clock = DeviceClock(tz, offset)
        if self.dump_local is None and self.ctx.acq_time is not None and self.ctx.clock.tz is not None:
            self.dump_local = self.ctx.acq_time.astimezone(self.ctx.clock.tz).replace(tzinfo=None)
        self.f.note("system properties", "ok", "%d properties; device clock: %s" % (len(p), self.ctx.clock.how))

    def load_settings(self) -> None:
        got = []
        for ns in ("system", "secure", "global"):
            rel = "device/settings_%s.txt" % ns
            if self.ctx.has(rel):
                self.settings[ns] = parse_settings(self.ctx.text(rel, 64 * MiB))
                got.append(ns)
        rel = "device/security_relevant_settings.txt"
        for line in self.ctx.text(rel, MiB).splitlines():
            m = re.match(r"^(global|secure|system) (\S+) = (.*)$", line.strip())
            if m and m.group(3) != "null":
                self.settings[m.group(1)].setdefault(m.group(2), m.group(3))
        self.f.note("settings", "ok" if len(got) == 3 else ("partial" if got else "missing"),
                    "settings namespaces read: %s" % (", ".join(got) or "none"))

    def load_packages(self) -> None:
        ctx = self.ctx
        pm = parse_pm_list(ctx.text("packages/packages_full.txt", 64 * MiB)) if ctx.has("packages/packages_full.txt") else {}
        for name, d in pm.items():
            if not PKG_RE.match(name):
                continue
            a = self.app(name)
            a.path, a.installer, a.uid = d["path"], d["installer"], d["uid"]
        disabled = set()
        for line in ctx.text("packages/packages_disabled.txt", 16 * MiB).splitlines():
            if line.startswith("package:"):
                disabled.add(line[8:].strip())
        sys_list = set()
        for line in ctx.text("packages/packages_system.txt", 16 * MiB).splitlines():
            if line.startswith("package:"):
                tok = line[8:].strip().split()[0] if line[8:].strip() else ""
                sys_list.add(tok.rsplit("=", 1)[-1])
        text, src = self.dumpsys("package")
        info: Dict[str, Dict[str, object]] = {}
        tables: Dict[str, Dict[str, Dict[str, Set[str]]]] = {}
        if text:
            lines = text.splitlines()
            info = parse_dumpsys_package(lines)
            tables = parse_resolver_tables(lines)
            self.f.note("dumpsys package", "ok", "%d packages parsed from %s" % (len(info), src))
        else:
            self.f.note("dumpsys package", "missing", "no dumpsys package output; install sources, permissions and hidden-app checks are limited")
        for name, d in info.items():
            if not PKG_RE.match(name):
                continue
            a = self.app(name)
            a.info = d
            if not a.path and d["code_path"]:
                a.path = str(d["code_path"])
            if not a.installer and d["installer"]:
                a.installer = str(d["installer"])
            if not a.uid and d["uid"]:
                a.uid = str(d["uid"])
            u0 = d["users"].get("0", {}) if isinstance(d["users"], dict) else {}
            if u0.get("enabled") in ("2", "3"):
                a.disabled = True
        for name, a in self.apps.items():
            a.disabled = a.disabled or name in disabled
            flags = a.info.get("flags", set())
            a.system = ("SYSTEM" in flags) or name in sys_list or a.path.startswith(SYSTEM_PATHS) or name == "android"
            if a.installer == "null":
                a.installer = ""
            try:
                uid = int(a.uid)
                self.uid_map.setdefault(uid % 100000 if uid >= 10000 else uid, []).append(name)
            except ValueError:
                pass
        # launcher information: new query file, else the activity resolver table, else the APK manifest
        launch_rel = "packages/launcher_activities.txt"
        launchers: Set[str] = set()
        launcher_src = ""
        if ctx.has(launch_rel):
            # Only components of known packages count: an error message ("/system/bin/sh: cmd: not found")
            # must not turn into an empty launcher list that makes every app look hidden.
            for m in COMP_RE.finditer(ctx.text(launch_rel, 16 * MiB)):
                if m.group(1) in self.apps:
                    launchers.add(m.group(0))
            if launchers:
                launcher_src = launch_rel
        if not launcher_src and tables.get("activity", {}).get("android.intent.action.MAIN"):
            for comp, cats in tables["activity"]["android.intent.action.MAIN"].items():
                if cats & {"android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"}:
                    launchers.add(comp)
            launcher_src = src + " (Activity Resolver Table)"
        if launcher_src:
            by_pkg: Dict[str, Set[str]] = {}
            for comp in launchers:
                pkg, cls = expand_component(comp)
                by_pkg.setdefault(pkg, set()).add(cls)
            for name, a in self.apps.items():
                a.launcher_components = by_pkg.get(name, set())
                a.launcher = bool(a.launcher_components)
                a.launcher_src = launcher_src
        # declared capabilities from the resolver tables or the new query-* files
        decl_map = {
            ("service", "android.accessibilityservice.AccessibilityService"): "accessibility",
            ("service", "android.service.notification.NotificationListenerService"): "notification_listener",
            ("service", "android.net.VpnService"): "vpn",
            ("service", "android.view.InputMethod"): "input_method",
            ("service", "android.service.autofill.AutofillService"): "autofill",
            ("receiver", "android.app.action.DEVICE_ADMIN_ENABLED"): "device_admin",
            ("receiver", "android.intent.action.BOOT_COMPLETED"): "boot",
            ("receiver", "android.intent.action.LOCKED_BOOT_COMPLETED"): "boot",
            ("receiver", "android.provider.Telephony.SMS_RECEIVED"): "sms_receiver",
            ("receiver", "android.provider.Telephony.SMS_DELIVER"): "sms_receiver",
            ("receiver", "android.intent.action.NEW_OUTGOING_CALL"): "call_receiver",
            ("receiver", "android.intent.action.PHONE_STATE"): "call_receiver",
        }
        for (tbl, action), cap in decl_map.items():
            for comp in tables.get(tbl, {}).get(action, {}):
                pkg, cls = expand_component(comp)
                if pkg in self.apps:
                    self.apps[pkg].declared.setdefault(cap, set()).add(cls)
        for fname, cap in (("query_accessibility.txt", "accessibility"), ("query_notification_listeners.txt", "notification_listener"),
                           ("query_device_admin.txt", "device_admin"), ("query_boot_receivers.txt", "boot"),
                           ("query_sms_receivers.txt", "sms_receiver"), ("query_vpn_services.txt", "vpn"),
                           ("query_input_methods.txt", "input_method"), ("query_autofill.txt", "autofill")):
            rel = "packages/" + fname
            if ctx.has(rel):
                for m in COMP_RE.finditer(ctx.text(rel, 16 * MiB)):
                    pkg, cls = expand_component(m.group(0))
                    if pkg in self.apps:
                        self.apps[pkg].declared.setdefault(cap, set()).add(cls)
        n3 = sum(1 for a in self.apps.values() if not a.system)
        self.ctx.inventory["packages_total"] = len(self.apps)
        self.ctx.inventory["packages_third_party"] = n3
        if not self.apps:
            self.f.note("package inventory", "missing", "no package list (packages/packages_full.txt, dumpsys package)")
        else:
            self.f.note("package inventory", "ok", "%d packages (%d third-party); launcher data: %s" % (
                len(self.apps), n3, launcher_src or "none (hidden-app check uses pulled APKs only)"))
        rej = "packages/rejected_package_names.txt"
        if ctx.has(rej):
            n = len(ctx.text(rej, MiB).splitlines())
            self.f.add("AND-REJECTED-PKGNAMES", "MEDIUM", C_INTEGRITY,
                       "The device returned %d invalid package name(s)" % n,
                       "A real Android device does not return package names like these; the device (or something on it) "
                       "may be trying to attack the acquisition host.", evidence=[ctx.ev(rej)])
        # IOC: package names
        for name, a in self.apps.items():
            refs = self.ctx.iocs.match_exact("app_id", name)
            self.ctx.observe("app_id", name, "installed package")
            if refs:
                sev = self.ctx.ioc_severity(refs)
                self.f.add("AND-IOC-PACKAGE", sev, C_IOC, "Installed app matches a known-bad package name: %s" % name,
                           "Indicator source: %s. Package path: %s; installer: %s." % ("; ".join(refs), a.path or "?", a.installer or "unknown"),
                           subject=name, evidence=[ctx.ev("packages/packages_full.txt", 0, name)], attack=["T1474"] if a.system else [],
                           recommendation="Do not open the app. Preserve the case folder; uninstalling it destroys evidence. "
                                          "If the person may be in danger, plan the next step with a support service before removing it.")

    # ------------------------------------------------------------------ device checks
    def check_integrity(self) -> None:
        p = self.props
        if not p:
            return
        ev = [self.ctx.ev("device/getprop.txt")]
        vbs = p.get("ro.boot.verifiedbootstate", "")
        locked = p.get("ro.boot.flash.locked", "")
        vbm = p.get("ro.boot.vbmeta.device_state", "")
        facts = []
        if vbs:
            facts.append("ro.boot.verifiedbootstate=%s" % vbs)
        if locked:
            facts.append("ro.boot.flash.locked=%s" % locked)
        if vbm:
            facts.append("ro.boot.vbmeta.device_state=%s" % vbm)
        if vbs in ("orange", "red") or locked == "0" or vbm == "unlocked":
            self.f.add("AND-BOOTLOADER", "HIGH", C_INTEGRITY, "Bootloader unlocked / verified boot not enforcing",
                       "With an unlocked bootloader the system can be modified (root, implants) without Android noticing. %s."
                       % ", ".join(facts), evidence=ev,
                       recommendation="If the owner did not unlock it themselves, treat the device as tampered with.")
        elif vbs == "yellow":
            self.f.add("AND-BOOTLOADER", "MEDIUM", C_INTEGRITY, "Verified boot uses a custom key (yellow state)",
                       "The device boots a system signed with a user-installed key (custom ROM). %s." % ", ".join(facts), evidence=ev)
        btype = p.get("ro.build.type", "")
        if p.get("ro.debuggable") == "1" and btype == "user":
            self.f.add("AND-DEBUGGABLE", "HIGH", C_INTEGRITY, "Production build reports ro.debuggable=1",
                       "A 'user' build should never be debuggable; this property is typically changed by root tools.", evidence=ev)
        elif btype in ("userdebug", "eng"):
            self.f.add("AND-DEBUGGABLE", "MEDIUM", C_INTEGRITY, "Development build (%s)" % btype,
                       "userdebug/eng builds allow 'adb root' and weaker security.", evidence=ev)
        if p.get("ro.secure") == "0":
            self.f.add("AND-RO-SECURE", "HIGH", C_INTEGRITY, "ro.secure=0: adbd runs as root",
                       "Anyone with a USB connection gets a root shell.", evidence=ev)
        if p.get("ro.adb.secure") == "0":
            self.f.add("AND-ADB-NOAUTH", "HIGH", C_BACKDOOR, "ADB does not require authorization (ro.adb.secure=0)",
                       "Any computer can open an ADB shell without the on-screen RSA prompt.", evidence=ev, attack=["T1663"])
        tags = p.get("ro.build.tags", "")
        if "test-keys" in tags or "dev-keys" in tags:
            self.f.add("AND-TEST-KEYS", "MEDIUM", C_INTEGRITY, "System signed with %s" % tags,
                       "Official firmware is signed with release-keys; test/dev keys indicate a custom or modified ROM.", evidence=ev)
        for k, v in p.items():
            if k.startswith("wrap.") and v:
                self.f.add("AND-WRAP-PROP", "HIGH", C_EVASION, "App launch wrapper set: %s" % k,
                           "Property %s=%s makes Android start this app through a wrapper (commonly LD_PRELOAD injection)." % (k, sanitize(v, 200)),
                           subject=k[5:], evidence=[self.ctx.ev("device/getprop.txt", 0, "%s=%s" % (k, v))])
        bad_svc = [k for k in p if k.startswith(("init.svc.", "init.svc_debug_pid.")) and
                   re.search(r"(?i)magisk|zygisk|ksu|kernelsu|apatch|frida|riru|lsposed|daemonsu|supersu", k)]
        if bad_svc:
            self.f.add("AND-ROOT-INITSVC", "HIGH", C_ROOT, "Root/hooking services registered with init",
                       ", ".join(sorted(bad_svc)[:10]), evidence=ev, attack=["T1404"])
        patch = p.get("ro.build.version.security_patch", "")
        if patch and self.ctx.acq_time is not None:
            try:
                pd = dt.datetime.strptime(patch, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
                age = (self.ctx.acq_time - pd).days
                if age > 365:
                    self.f.add("AND-PATCH-AGE", "MEDIUM", C_CONFIG, "Security patch level is %d days old (%s)" % (age, patch),
                               "Old patch levels leave publicly known, exploited vulnerabilities open (used by commercial spyware).",
                               evidence=ev, attack=["T1404"])
                elif age > 180:
                    self.f.add("AND-PATCH-AGE", "LOW", C_CONFIG, "Security patch level is %d days old (%s)" % (age, patch),
                               evidence=ev)
            except ValueError:
                pass
        fp = p.get("ro.build.fingerprint", "")
        for k in ("ro.bootimage.build.fingerprint", "ro.vendor.build.fingerprint", "ro.system.build.fingerprint"):
            other = p.get(k, "")
            if fp and other and other != fp and other.split("/")[0:2] != fp.split("/")[0:2]:
                self.f.add("AND-FINGERPRINT-MISMATCH", "LOW", C_INTEGRITY, "Build fingerprints disagree",
                           "ro.build.fingerprint=%s but %s=%s (custom ROM or modified partition)." % (fp, k, other), evidence=ev)
                break
        sel = self.ctx.text("device/selinux.txt", MiB)
        if sel:
            low = sel.lower()
            if "permissive" in low or re.search(r"(?m)^0\s*$", sel):
                self.f.add("AND-SELINUX", "HIGH", C_INTEGRITY, "SELinux is permissive",
                           "SELinux enforcement is off: one of the main barriers between apps and the system is disabled.",
                           evidence=[self.ctx.ev("device/selinux.txt")], attack=["T1404"])
            elif "disabled" in low:
                self.f.add("AND-SELINUX", "HIGH", C_INTEGRITY, "SELinux is disabled", evidence=[self.ctx.ev("device/selinux.txt")])

    def check_root(self) -> None:
        ctx = self.ctx
        for pkgs, rule, title, cat in ((ROOT_PACKAGES, "AND-ROOT-APP", "Root manager / root tool app installed", C_ROOT),
                                       (HOOK_PACKAGES, "AND-HOOK-APP", "Hooking framework installed (Xposed family / LSPatch)", C_ROOT),
                                       (ADB_PRIV_PACKAGES, "AND-ADBPRIV-APP", "App that hands out ADB-level privileges installed", C_ROOT)):
            for name, desc in pkgs.items():
                if name in self.apps:
                    sev = "MEDIUM" if rule == "AND-ADBPRIV-APP" else "HIGH"
                    self.f.add(rule, sev, cat, "%s: %s" % (title, desc), "Package %s is installed." % name, subject=name,
                               evidence=[ctx.ev("packages/packages_full.txt", 0, name)], attack=["T1404"],
                               recommendation="If the owner did not install this, someone had deep access to the device.")
        rel = "device/root_artifacts.txt"
        txt = ctx.text(rel, 4 * MiB)
        if txt:
            hits = []
            for n, line in enumerate(txt.splitlines(), 1):
                s = line.strip()
                if re.match(r"^/[\w/]*\bsu$", s):
                    hits.append((n, s, "which su"))
                elif re.match(r"^[-l][rwxsStT-]{9}.*\s/\S*/su(\s|$)", s) or re.match(r"^[-l][rwxsStT-]{9}.*\sSuperuser\.apk", s):
                    hits.append((n, s, "su binary"))
            if hits:
                self.f.add("AND-ROOT-SU", "HIGH", C_ROOT, "su binary present on the device",
                           "Root access binaries exist; any app the owner (or an attacker) authorizes can act as root.",
                           evidence=[ctx.ev(rel, n, s) for n, s, _ in hits[:10]], attack=["T1404"])
            mod_lines = []
            in_mod = False
            for n, line in enumerate(txt.splitlines(), 1):
                if line.startswith("/data/adb/modules:"):
                    in_mod = True
                    continue
                if in_mod:
                    if not line.strip() or line.startswith("/"):
                        in_mod = False
                        continue
                    if re.match(r"^d[rwxsStT-]{9}", line) and not line.rstrip().endswith((" .", " ..")):
                        mod_lines.append((n, line.strip()))
            if mod_lines:
                names = [l.split()[-1] for _, l in mod_lines]
                self.f.add("AND-ROOT-MODULES", "HIGH", C_ROOT, "Magisk/KernelSU modules installed: %s" % ", ".join(names[:8]),
                           "Root modules change the system at boot; review each one.",
                           evidence=[ctx.ev(rel, n, l) for n, l in mod_lines[:10]], attack=["T1404"])
        rel = "device/mounts.txt"
        hits = []
        for n, line in iter_lines(ctx.p(rel), 32 * MiB):
            if re.search(r"(?i)magisk|/data/adb/|\bksu\b|kernelsu|apatch|zygisk|/debug_ramdisk|/sbin/\.core|worker\s.*\s/system", line):
                hits.append((n, line.strip()))
        if hits:
            self.f.add("AND-ROOT-MOUNTS", "HIGH", C_ROOT, "Root tool mounts found (%d)" % len(hits),
                       "Mount table entries created by Magisk/KernelSU/APatch-style root.",
                       evidence=[ctx.ev(rel, n, l) for n, l in hits[:10]], attack=["T1404"])
        rel = "device/uname_proc_version.txt"
        txt = ctx.text(rel, MiB)
        m = re.search(r"(?i)(kernelsu|-ksu\b|apatch)", txt)
        if m:
            self.f.add("AND-ROOT-KERNEL", "MEDIUM", C_ROOT, "Kernel version string mentions %s" % m.group(1),
                       evidence=[ctx.ev(rel, 0, m.group(0))], attack=["T1404"])
        rel = "device/kernel_modules.txt"
        txt = ctx.text(rel, 4 * MiB)
        m = re.search(r"(?im)^(kernelsu|ksu|apatch)\b", txt)
        if m:
            self.f.add("AND-ROOT-KMOD", "HIGH", C_ROOT, "Root kernel module loaded: %s" % m.group(1), evidence=[ctx.ev(rel, 0, m.group(0))],
                       attack=["T1404"])
        rel = "device/environment.txt"
        for n, line in iter_lines(ctx.p(rel), 4 * MiB):
            if line.startswith(("LD_PRELOAD=", "LD_LIBRARY_PATH=/data", "LD_AUDIT=")) and line.split("=", 1)[1].strip():
                self.f.add("AND-LD-PRELOAD", "HIGH", C_EVASION, "Library injection variable in the shell environment",
                           sanitize(line, 300), evidence=[ctx.ev(rel, n, line)])

    def check_adb(self) -> None:
        p = self.props
        ports = []
        for k in ("service.adb.tcp.port", "persist.adb.tcp.port"):
            v = p.get(k, "")
            if v.isdigit() and int(v) > 0:
                ports.append("%s=%s" % (k, v))
        if ports:
            self.f.add("AND-ADB-TCP", "HIGH", C_BACKDOOR, "ADB is listening on the network",
                       "%s. Anyone on the same network can connect to the debugging interface (after the key was authorized once)."
                       % ", ".join(ports), evidence=[self.ctx.ev("device/getprop.txt")], attack=["T1663"],
                       recommendation="Unless the examiner enabled it, find out who did; revoke USB debugging authorizations in Developer options.")
        if self.setting("global", "adb_wifi_enabled") == "1" or p.get("persist.adb.tls_server.enable") == "1":
            self.f.add("AND-ADB-WIFI", "MEDIUM", C_BACKDOOR, "Wireless debugging is switched on",
                       "Paired computers can open an ADB shell over Wi-Fi.", evidence=[self.ctx.ev("device/settings_global.txt")],
                       attack=["T1663"])
        if self.setting("global", "development_settings_enabled") == "1":
            self.f.add("AND-DEVOPTS", "INFO", C_CONFIG, "Developer options are enabled",
                       "Normal during an ADB acquisition; noted for completeness.", evidence=[self.ctx.ev("device/settings_global.txt")])

    def check_config(self) -> None:
        g = lambda k: self.setting("global", k)
        s = lambda k: self.setting("secure", k)
        ev = [self.ctx.ev("device/settings_global.txt")]
        if g("package_verifier_enable") == "0" or g("package_verifier_user_consent") == "-1":
            self.f.add("AND-VERIFY-OFF", "MEDIUM", C_CONFIG, "App scanning (Play Protect / package verifier) appears switched off",
                       "package_verifier_enable=%s, package_verifier_user_consent=%s. Stalkerware install guides tell the installer to switch it off."
                       % (g("package_verifier_enable"), g("package_verifier_user_consent")), evidence=ev, attack=["T1629.003"])
        if g("verifier_verify_adb_installs") == "0":
            self.f.add("AND-VERIFY-ADB-OFF", "LOW", C_CONFIG, "Apps installed over USB are not verified",
                       "verifier_verify_adb_installs=0.", evidence=ev, attack=["T1629.003"])
        if s("install_non_market_apps") == "1" or g("install_non_market_apps") == "1":
            self.f.add("AND-UNKNOWN-SOURCES", "LOW", C_SIDELOAD, "Installing apps from unknown sources is allowed (legacy switch)",
                       evidence=[self.ctx.ev("device/settings_secure.txt")])
        for name in ("com.google.android.gms", "com.android.vending"):
            a = self.apps.get(name)
            if a is not None and a.disabled:
                self.f.add("AND-GMS-DISABLED", "MEDIUM", C_CONFIG, "%s is disabled" % name,
                           "Disabling Google Play services/Store also disables Play Protect scanning.", subject=name,
                           evidence=[self.ctx.ev("packages/packages_disabled.txt", 0, name)], attack=["T1629.003"])
        users = self.ctx.text("device/users.txt", MiB)
        uids = sorted(set(re.findall(r"UserInfo\{(\d+):", users)))
        if len(uids) > 1:
            self.f.add("AND-USERS", "INFO", C_CONFIG, "Device has %d users/profiles (%s)" % (len(uids), ", ".join(uids)),
                       "Only user 0 was examined in detail; apps in other profiles have their own data and permissions.",
                       evidence=[self.ctx.ev("device/users.txt")])
            self.ctx.inventory["users"] = uids

    def check_network_config(self) -> None:
        ctx = self.ctx
        g = lambda k: self.setting("global", k)
        proxy = g("http_proxy")
        host = g("global_http_proxy_host")
        pac = g("global_proxy_pac_url")
        if (proxy and proxy not in (":0", "")) or host or pac:
            desc = proxy or ("%s:%s" % (host, g("global_http_proxy_port") or "?") if host else "") or ("PAC " + (pac or ""))
            self.f.add("AND-PROXY", "HIGH", C_MITM, "Device-wide HTTP proxy is set: %s" % sanitize(desc, 200),
                       "Web traffic is sent through this proxy; with a trusted CA certificate it can read HTTPS too.",
                       evidence=[ctx.ev("device/settings_global.txt")], attack=["T1638"])
            for v in (proxy, host, pac):
                if v:
                    self._ioc_any(v, "AND-IOC-PROXY", "Proxy setting points at a known-bad host", "device/settings_global.txt")
        mode = g("private_dns_mode")
        spec = g("private_dns_specifier")
        if mode == "hostname" and spec:
            known = ("dns.google", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com", "dns.quad9.net",
                     "dns.adguard.com", "dns.adguard-dns.com", "family.adguard-dns.com", "security.cloudflare-dns.com",
                     "family.cloudflare-dns.com", "dns.nextdns.io", "base.dns.mullvad.net", "dns.mullvad.net")
            sev = "INFO" if spec in known or spec.endswith(".dns.nextdns.io") else "LOW"
            self.f.add("AND-PRIVATE-DNS", sev, C_MITM, "Private DNS uses %s" % sanitize(spec, 200),
                       "All DNS lookups go to this resolver, which sees every domain the phone contacts.",
                       evidence=[ctx.ev("device/settings_global.txt")], attack=["T1638"] if sev != "INFO" else [])
            self._ioc_any(spec, "AND-IOC-DNS", "Private DNS resolver is a known-bad host", "device/settings_global.txt")
        rel = "device/user_ca_certs.txt"
        if ctx.has(rel):
            ca_txt = ctx.text(rel, MiB)
            certs = [l.strip() for l in ca_txt.splitlines() if re.search(r"\b[0-9a-f]{8}\.\d+\s*$", l)]
            if not certs and re.search(r"(?i)permission denied", ca_txt):
                self.f.note("user CA certificates", "partial", "the user CA folder was not readable over adb (%s); "
                            "check Settings > Security > Encryption & credentials > User credentials on the device" % rel)
            if certs:
                self.f.add("AND-USER-CA", "MEDIUM", C_MITM, "%d user-installed CA certificate(s)" % len(certs),
                           "A user CA lets whoever holds its key read apps' HTTPS traffic that trusts user CAs (and all traffic "
                           "for apps with a debug/permissive network config).", evidence=[ctx.ev(rel, 0, c) for c in certs[:10]],
                           attack=["T1638"])
        else:
            self.f.note("user CA certificates", "missing", "device/user_ca_certs.txt not collected (older case)")
        vpn_app = self.setting("secure", "always_on_vpn_app")
        if vpn_app:
            lock = self.setting("secure", "always_on_vpn_lockdown") == "1"
            a = self.apps.get(vpn_app)
            sev = "MEDIUM" if (a is None or not a.system) else "INFO"
            self.f.add("AND-VPN-ALWAYS-ON", sev, C_MITM, "Always-on VPN: %s%s" % (vpn_app, " (lockdown)" if lock else ""),
                       "All traffic goes through this app's VPN.", subject=vpn_app, evidence=[ctx.ev("device/settings_secure.txt")],
                       attack=["T1638"])
            if a is not None:
                a.enabled_caps["vpn_always_on"] = "always-on VPN%s" % (" with lockdown" if lock else "")
        text, src = self.dumpsys("connectivity")
        for m in re.finditer(r"Transports: VPN.{0,400}?OwnerUid: (\d+)", text, re.S):
            for pkg in self.pkg_of_uid(int(m.group(1))):
                a = self.apps.get(pkg)
                if a is not None and not a.system:
                    a.enabled_caps.setdefault("vpn_active", "VPN connected at acquisition")
        text, src = self.dumpsys("wifi")
        if text:
            found = []
            for m in re.finditer(r"(?:Proxy settings|proxySettings)[:=]\s*(STATIC|PAC)(.{0,300})", text, re.S):
                detail = re.sub(r"\s+", " ", m.group(2))[:200]
                found.append("%s %s" % (m.group(1), detail))
            if found:
                self.f.add("AND-WIFI-PROXY", "MEDIUM", C_MITM, "Wi-Fi network(s) with a proxy configured (%d)" % len(found),
                           "Traffic on these Wi-Fi networks goes through a proxy.",
                           evidence=[Evidence(src, 0, sanitize(x, 300)) for x in found[:5]], attack=["T1638"])

    def check_device_admin(self) -> None:
        text, src = self.dumpsys("device_policy")
        if not text:
            self.f.note("device admin", "missing", "no dumpsys device_policy output")
            return
        dp = parse_device_policy(text)
        self.ctx.inventory["device_admins"] = [a["component"] for a in dp["admins"]]
        for adm in dp["admins"]:
            pkg, cls = expand_component(adm["component"])
            a = self.apps.get(pkg)
            if a is not None:
                pol = ", ".join(adm["policies"][:12])
                a.enabled_caps["device_admin"] = "active device admin (user %s)%s" % (adm["user"], (": " + pol) if pol else "")
        if dp["device_owner"]:
            pkg, cls = expand_component(dp["device_owner"])
            a = self.apps.get(pkg)
            self.f.add("AND-DEVICE-OWNER", "MEDIUM", C_SPY, "Device is fully managed by %s (device owner)" % pkg,
                       "A device owner can install apps silently, read network logs, enforce settings and hide apps. "
                       "Normal for company phones; on a personal phone find out who set it up.", subject=pkg,
                       evidence=[Evidence(src, 0, dp["device_owner"])], attack=["T1626.001"])
            if a is not None:
                a.enabled_caps["device_owner"] = "device owner"
        for user, comp in dp["profile_owners"]:
            pkg, cls = expand_component(comp)
            self.f.add("AND-PROFILE-OWNER", "INFO", C_CONFIG, "Profile owner in user %s: %s" % (user, pkg),
                       "A work profile is managed by this app.", subject=pkg, evidence=[Evidence(src, 0, comp)])
            a = self.apps.get(pkg)
            if a is not None:
                a.enabled_caps["profile_owner"] = "profile owner (user %s)" % user

    def check_capabilities(self) -> None:
        ctx = self.ctx
        sec_ev = ctx.ev("device/settings_secure.txt")
        a11y_on = self.setting("secure", "accessibility_enabled") != "0"
        enabled = parse_component_list(self.setting("secure", "enabled_accessibility_services") or "")
        ctx.inventory["accessibility_services"] = ["%s/%s" % x for x in enabled]
        for pkg, cls in enabled:
            a = self.apps.get(pkg)
            if a is not None and a11y_on:
                a.enabled_caps["accessibility"] = "accessibility service enabled (%s)" % cls
        if enabled:
            self.f.add("AND-INV-A11Y", "INFO", C_SPY, "Enabled accessibility services: %d" % len(enabled),
                       "; ".join("%s/%s" % x for x in enabled), evidence=[sec_ev])
        for pkg, cls in parse_component_list(self.setting("secure", "enabled_notification_listeners") or ""):
            a = self.apps.get(pkg)
            if a is not None:
                a.enabled_caps["notification_listener"] = "notification listener enabled (%s)" % cls
            ctx.inventory.setdefault("notification_listeners", []).append("%s/%s" % (pkg, cls))
        ime_default = parse_component_list(self.setting("secure", "default_input_method") or "")
        for pkg, cls in parse_component_list(self.setting("secure", "enabled_input_methods") or ""):
            a = self.apps.get(pkg)
            if a is not None:
                a.enabled_caps["input_method"] = "keyboard enabled%s" % (" and default" if (pkg, cls) in ime_default else "")
        for pkg, cls in parse_component_list(self.setting("secure", "autofill_service") or ""):
            a = self.apps.get(pkg)
            if a is not None:
                a.enabled_caps["autofill"] = "autofill service"
        roles: Dict[str, List[str]] = {}
        text, src = self.dumpsys("role")
        if text:
            roles = parse_roles(text)
        sms_default = self.setting("secure", "sms_default_application")
        if sms_default and "android.app.role.SMS" not in roles:
            roles["android.app.role.SMS"] = [sms_default]
        ctx.inventory["roles"] = {k: v for k, v in roles.items()}
        for role, holders in roles.items():
            short = role.rsplit(".", 1)[-1]
            if short not in ("SMS", "DIALER", "ASSISTANT", "CALL_SCREENING", "CALL_REDIRECTION", "EMERGENCY", "HOME", "BROWSER"):
                continue
            for pkg in holders:
                a = self.apps.get(pkg)
                if a is not None:
                    a.enabled_caps["role_" + short.lower()] = "default %s app" % short.lower().replace("_", " ")
        wl, src = self.dumpsys("deviceidle")
        for pkg in parse_deviceidle_user_whitelist(wl):
            a = self.apps.get(pkg)
            if a is not None:
                a.enabled_caps["battery_exempt"] = "exempt from battery optimization"

    def check_appops(self) -> None:
        text, src = self.dumpsys("appops")
        if not text:
            self.f.note("app-ops", "missing", "no dumpsys appops output; recent camera/microphone/location use is unknown")
            return
        ops = parse_appops(text, self.dump_local)
        for pkg, d in ops.items():
            a = self.apps.get(pkg)
            if a is not None:
                a.ops = d
                a.info.setdefault("_appops_src", src)
        self.f.note("app-ops", "ok", "%d packages with app-op records (%s)" % (len(ops), src))

    def check_apks(self) -> None:
        ctx = self.ctx
        scope = ctx.opts.get("apk_scope", "3p")
        if scope == "none":
            self.f.note("APK static analysis", "skipped", "--apk-scope none")
            return
        root = ctx.p("apks")
        if not os.path.isdir(root):
            self.f.note("APK static analysis", "missing", "no apks/ folder (APKs were not pulled)")
            return
        done = 0
        errors = 0
        limit = int(ctx.opts.get("max_apks", 2000))
        for pkg in sorted(os.listdir(root)):
            d = os.path.join(root, pkg)
            if not os.path.isdir(d) or not PKG_RE.match(pkg):
                continue
            a = self.apps.get(pkg) or self.app(pkg)
            files = sorted(f for f in os.listdir(d) if f.endswith(".apk") and os.path.isfile(os.path.join(d, f)))
            for fn in files:
                path = os.path.join(d, fn)
                rel = "apks/%s/%s" % (pkg, fn)
                deep = fn == "base.apk" or len(files) == 1
                if scope == "3p" and a.system:
                    deep = False
                if not deep:
                    continue
                if done >= limit:
                    break
                try:
                    rep = apkmod.analyze_apk(path)
                except Exception as e:
                    errors += 1
                    self.f.error("apk:%s" % rel, e)
                    continue
                done += 1
                a.apk = rep
                if rep.label:
                    a.label = rep.label
                self._apk_iocs(rep, rel, pkg)
                for rule, sev, title in rep.families:
                    self.f.add(rule, sev, C_BACKDOOR, "%s in %s" % (title, pkg),
                               "Static analysis of %s found code or files of this tool. Signals: %s" % (
                                   rel, "; ".join(t for _, _, t, _ in rep.signals[:8])),
                               subject=pkg, evidence=[ctx.ev(rel)], attack=["T1663"],
                               recommendation="Treat as a backdoor until proven otherwise; preserve the APK and case.")
                if a.launcher is None and rep.manifest is not None and not rep.manifest.split:
                    lc = rep.manifest.launcher_components()
                    a.launcher = bool(lc)
                    a.launcher_components = {c.name for c in lc}
                    a.launcher_src = rel + " (manifest)"
        ctx.inventory["apks_analyzed"] = done
        self.f.note("APK static analysis", "ok" if done else "partial",
                    "%d APKs analyzed (scope %s)%s" % (done, scope, ", %d failed" % errors if errors else ""))
        # APK hash IOC matches from the hash table (covers splits and apps not analyzed in depth)
        rel = "packages/apk_hashes.csv"
        for n, line in iter_lines(ctx.p(rel), 64 * MiB):
            parts = line.split(",")
            if n == 1 or len(parts) < 5:
                continue
            for h in parts[:3]:
                r = ctx.iocs.match_hash(h)
                if r:
                    self.f.add("AND-IOC-APKHASH", ctx.ioc_severity(r[2]), C_IOC,
                               "APK file matches a known-bad %s: %s" % (r[0], parts[3]),
                               "File %s; indicator source: %s." % (parts[4], "; ".join(r[2])), subject=parts[3],
                               evidence=[ctx.ev(rel, n, line)])
            ctx.observe("sha256", parts[0], "APK %s" % parts[4])

    def _apk_iocs(self, rep: apkmod.ApkReport, rel: str, pkg: str) -> None:
        ctx = self.ctx
        for s in rep.signers:
            for kind in ("cert_sha256", "cert_sha1"):
                refs = ctx.iocs.match_exact(kind, s.get(kind.split("_")[1], ""))
                if refs:
                    self.f.add("AND-IOC-CERT", ctx.ioc_severity(refs), C_IOC, "App signed with a known-bad certificate: %s" % pkg,
                               "Signer %s (%s); indicator source: %s." % (s.get("subject", ""), s.get("sha256", ""), "; ".join(refs)),
                               subject=pkg, evidence=[ctx.ev(rel)])
            ctx.observe("cert_sha256", str(s.get("sha256", "")), "signer of %s" % pkg)
        for h in rep.dex_hashes:
            r = ctx.iocs.match_hash(h)
            if r:
                self.f.add("AND-IOC-DEXHASH", ctx.ioc_severity(r[2]), C_IOC, "Code (DEX) inside %s matches a known-bad hash" % pkg,
                           "DEX sha256 %s; indicator source: %s." % (h, "; ".join(r[2])), subject=pkg, evidence=[ctx.ev(rel)])
        for u in rep.urls:
            r = ctx.iocs.match_url(u)
            if r:
                self._ioc_apk_net(pkg, rel, "URL", u, r[1])
            ctx.observe("url", u, "string in %s" % pkg)
        for ip in rep.ips:
            host = ip.split(":")[0]
            r = ctx.iocs.match_ip(host)
            if r:
                self._ioc_apk_net(pkg, rel, "IP address", ip, r[1])
            ctx.observe("ip", host, "string in %s" % pkg)
        for h in rep.hosts:
            r = ctx.iocs.match_host(h)
            if r:
                self._ioc_apk_net(pkg, rel, "domain", h, r[1])
            ctx.observe("domain", h, "string in %s" % pkg)

    def _ioc_apk_net(self, pkg: str, rel: str, what: str, value: str, refs: List[str]) -> None:
        self.f.add("AND-IOC-APK-NET", self.ctx.ioc_severity(refs), C_IOC,
                   "App %s contains a known-bad %s" % (pkg, what),
                   "%s found in the code of %s; indicator source: %s." % (sanitize(value, 200), rel, "; ".join(refs)),
                   subject=pkg, evidence=[self.ctx.ev(rel, 0, value)], attack=["T1437.001"])

    def _ioc_any(self, value: str, rule: str, title: str, rel: str) -> None:
        iocs = self.ctx.iocs
        host = re.sub(r"(?i)^[a-z]+://", "", value).split("/")[0].split(":")[0]
        r = iocs.match_host(host) or iocs.match_ip(host) or iocs.match_url(value)
        if r:
            self.f.add(rule, self.ctx.ioc_severity(r[1]), C_IOC, title, "%s; indicator source: %s." % (sanitize(value, 200), "; ".join(r[1])),
                       evidence=[self.ctx.ev(rel, 0, value)])

    def check_processes(self) -> None:
        ctx = self.ctx
        rel = "device/processes.txt"
        procs = parse_ps(ctx.text(rel, 64 * MiB)) if ctx.has(rel) else []
        relz = "device/processes_selinux.txt"
        procz = parse_ps_z(ctx.text(relz, 64 * MiB)) if ctx.has(relz) else []
        if not procs and not procz:
            self.f.note("processes", "missing", "no process list")
            return
        self.f.note("processes", "ok", "%d processes%s" % (len(procs) or len(procz), "; SELinux labels: yes" if procz else "; SELinux labels: not collected"))
        for src_rel, plist in ((rel, procs), (relz, procz)):
            for pr in plist:
                cmd = pr["cmd"]
                ctx.observe("process", cmd.split()[0] if cmd else "", "running process")
                refs = ctx.iocs.match_exact("process", os.path.basename(cmd.split()[0])) if cmd else None
                if refs:
                    self.f.add("AND-IOC-PROCESS", ctx.ioc_severity(refs), C_IOC, "Running process matches a known-bad name: %s" % cmd.split()[0],
                               "Indicator source: %s." % "; ".join(refs), subject=cmd.split()[0], evidence=[ctx.ev(src_rel, 0, cmd)])
                for rule, sev, cat, rx, title, attack in PROC_RULES:
                    if rx.search(cmd):
                        self.f.add(rule, sev, cat, title, "Process: %s (user %s, pid %s)." % (sanitize(cmd, 200), pr["user"], pr["pid"]),
                                   evidence=[ctx.ev(src_rel, 0, "%s %s %s" % (pr["user"], pr["pid"], cmd))], attack=attack)
                first = cmd.split()[0] if cmd else ""
                if WRITABLE_EXEC.match(first):
                    sev = "HIGH" if pr["user"] in ("root", "0", "shell", "2000") else "MEDIUM"
                    if "/com.termux/" in first and sev == "MEDIUM":
                        sev = "LOW"  # the Termux terminal app runs its programs from its data folder
                    self.f.add("AND-PROC-WRITABLE", sev, C_BACKDOOR, "Program running from a writable location: %s" % sanitize(first, 120),
                               "Native programs normally run from /system or /vendor. Running from %s means someone pushed or "
                               "dropped it there (user %s)." % (os.path.dirname(first), pr["user"]),
                               evidence=[ctx.ev(src_rel, 0, "%s %s %s" % (pr["user"], pr["pid"], cmd))], attack=["T1623.001"])
        for pr in procz:
            lab = pr["label"]
            if re.search(r":(magisk|su|ksu|apatch)(_\w+)?:", lab):
                self.f.add("AND-ROOT-SELINUX", "HIGH", C_ROOT, "Processes running in a root SELinux domain (%s)" % lab.split(":")[2],
                           "Process %s runs as %s." % (sanitize(pr["cmd"], 120), lab), evidence=[ctx.ev(relz, 0, "%s %s" % (lab, pr["cmd"]))],
                           attack=["T1404"])

    def check_sockets(self) -> None:
        ctx = self.ctx
        rel = "device/net_sockets.txt"
        if not ctx.has(rel):
            self.f.note("network sockets", "missing", "device/net_sockets.txt not collected")
            return
        txt = ctx.text(rel, 64 * MiB)
        socks, seen = parse_proc_net(txt)
        if not seen:
            self.f.note("network sockets", "partial", "/proc/net tables were not readable on this device (newer Android restricts them)")
        else:
            self.f.note("network sockets", "ok", "%d sockets from /proc/net (%s)" % (len(socks), ", ".join(sorted(seen))))
        listeners: Dict[Tuple[int, int, str], Dict[str, object]] = {}
        for s in socks:
            rip = str(s["remote_ip"])
            if s["state"] == "ESTABLISHED" and rip not in ("0.0.0.0", "::", "127.0.0.1", "::1"):
                ctx.observe("ip", rip, "connection from the device (%s port %d)" % (s["proto"], s["remote_port"]))
                r = ctx.iocs.match_ip(rip)
                if r:
                    owners = self.pkg_of_uid(int(s["uid"])) or ["uid %s" % s["uid"]]
                    self.f.add("AND-IOC-CONN", ctx.ioc_severity(r[1]), C_IOC, "Open connection to a known-bad IP address %s" % rip,
                               "Owner: %s; port %d; indicator source: %s." % (", ".join(owners), s["remote_port"], "; ".join(r[1])),
                               subject=", ".join(owners), evidence=[ctx.ev(rel, 0, "%s %s:%d" % (s["proto"], rip, s["remote_port"]))],
                               attack=["T1437.001"])
            if s["state"] != "LISTEN":
                continue
            lip = str(s["local_ip"])
            if lip in ("127.0.0.1", "::1") or lip.startswith("127."):
                continue
            listeners[(int(s["uid"]), int(s["local_port"]), str(s["proto"]))] = s
        for (uid, port, proto), s in sorted(listeners.items()):
            owners = self.pkg_of_uid(uid)
            known = BACKDOOR_PORTS.get(port, "")
            if proto.startswith("udp") and not known:
                continue  # UDP 'listeners' are mostly mDNS/DHCP/QUIC clients
            third = [o for o in owners if o in self.apps and not self.apps[o].system]
            if uid >= 10000 and third:
                for o in third:
                    self.apps[o].add(20 if not known else 30, "listen", "listens for inbound %s connections on port %d%s" % (
                        proto, port, " (%s)" % known if known else ""), ["T1509"], [ctx.ev(rel, 0, "%s port %d uid %d" % (proto, port, uid))])
                continue
            if uid == 2000 or known or uid == 0:
                who = {0: "root", 2000: "shell (adb)", 1000: "system"}.get(uid, ", ".join(owners) or "uid %d" % uid)
                sev = "HIGH" if (known and uid in (0, 2000)) or port in (27042, 27043) else "MEDIUM"
                if uid == 1000 and not known:
                    continue
                self.f.add("AND-LISTEN", sev, C_BACKDOOR, "%s listening on %s port %d%s" % (who, proto, port, " (%s)" % known if known else ""),
                           "A process accepts inbound network connections on %s:%d." % (s["local_ip"], port),
                           subject=who, evidence=[ctx.ev(rel, 0, "%s %s:%d uid %d" % (proto, s["local_ip"], port, uid))], attack=["T1509", "T1663"])

    def check_files(self) -> None:
        ctx = self.ctx
        rel = "files/ls_data_local_tmp.txt"
        if ctx.has(rel):
            entries = parse_ls_lR(ctx.text(rel, 32 * MiB))
            benign = re.compile(r"(?i)^(scrcpy-server(\.jar)?|minicap(\.so)?|minitouch|atx-agent|perfd|uiautomator.*|"
                                r"local\.prop|\.studio|lldb|traces?|perfetto.*|simpleperf)$")
            bad = re.compile(r"(?i)frida|magisk|busybox|\bsu\b|exploit|root|payload|meterpreter|reverse|shell|dirtycow|cve-|"
                             r"zergrush|mempodipper|towelroot|kingroot|iovyroot|nc$|socat|dropbear|sshd|telnetd")
            for e in entries:
                full = "%s/%s" % (e["dir"], e["name"])
                if e["mtime"]:
                    ctx.event(e["mtime"], "files", "file modified", full, "%s %s bytes" % (e["mode"], e["size"]), rel)
                if not e["exec"] or benign.match(str(e["name"])):
                    continue
                sev = "HIGH" if bad.search(str(e["name"])) else "MEDIUM"
                self.f.add("AND-TMP-EXEC", sev, C_BACKDOOR, "Executable file in /data/local/tmp: %s" % sanitize(e["name"], 100),
                           "%s (%s, %d bytes, modified %s device time). /data/local/tmp is where tools pushed over ADB "
                           "(exploits, Frida, shells) are run from." % (full, e["mode"], e["size"], e["mtime"] or "?"),
                           subject=full, evidence=[ctx.ev(rel, 0, full)], attack=["T1623.001"])
        rel = "files/find_exec_like_sdcard.txt"
        if ctx.has(rel):
            code, apks = [], []
            for n, line in iter_lines(ctx.p(rel), 16 * MiB):
                s = line.strip()
                if not s.startswith("/"):
                    continue
                if s.lower().endswith(".apk"):
                    apks.append((n, s))
                elif s.lower().endswith((".dex", ".jar", ".so", ".elf", ".sh")):
                    code.append((n, s))
            if code:
                self.f.add("AND-SDCARD-CODE", "MEDIUM", C_EVASION, "Executable code files in shared storage (%d)" % len(code),
                           "DEX/JAR/SO/ELF/shell files in user storage are a common staging place for payloads loaded at runtime.",
                           evidence=[ctx.ev(rel, n, s) for n, s in code[:15]], attack=["T1407"])
            if apks:
                self.f.add("AND-SDCARD-APK", "LOW", C_SIDELOAD, "APK installer files in shared storage (%d)" % len(apks),
                           "Leftover installer files show what was sideloaded; pulled copies are analyzed when present.",
                           evidence=[ctx.ev(rel, n, s) for n, s in apks[:15]], attack=["T1407"])
        pulled = ctx.p("files/pulled")
        if os.path.isdir(pulled):
            n_apk = 0
            from .util import walk_files
            for path in walk_files(pulled, max_files=200000):
                try:
                    with open(path, "rb") as fh:
                        head = fh.read(8)
                except OSError:
                    continue
                relp = os.path.relpath(path, ctx.case)
                if head[:4] == b"PK\x03\x04" and path.lower().endswith(".apk") and n_apk < 200:
                    n_apk += 1
                    try:
                        rep = apkmod.analyze_apk(path)
                    except Exception as e:
                        self.f.error("apk:%s" % relp, e)
                        continue
                    pkg = rep.manifest.package if rep.manifest else "?"
                    self._apk_iocs(rep, relp, pkg)
                    for rule, sev, title in rep.families:
                        self.f.add(rule, sev, C_BACKDOOR, "%s in a file in user storage" % title, "File %s (package %s)." % (relp, pkg),
                                   subject=relp, evidence=[ctx.ev(relp)], attack=["T1663"])
                    sev = severity_for_score(rep.score())
                    if sev:
                        self.f.add("AND-STORAGE-APK", sev, C_SIDELOAD, "Risky APK file in user storage: %s" % (rep.label or pkg),
                                   "File %s, package %s, static score %d: %s" % (relp, pkg, rep.score(),
                                                                                "; ".join("%s (+%d)" % (t, p) for p, _, t, _ in sorted(rep.signals, key=lambda x: -x[0])[:10])),
                                   subject=relp, evidence=[ctx.ev(relp)])
                elif head[:4] == b"dex\n" or head[:4] == b"\x7fELF":
                    self.f.add("AND-PULLED-CODE", "MEDIUM", C_EVASION, "Executable code in pulled user files",
                               "%s is %s." % (relp, "DEX bytecode" if head[:4] == b"dex\n" else "an ELF program"),
                               subject=relp, evidence=[ctx.ev(relp)], attack=["T1407"])

    def check_logcat(self) -> None:
        ctx = self.ctx
        rel = "logcat/logcat_all.txt"
        if not ctx.has(rel):
            self.f.note("logcat", "missing", "logcat not collected")
            return
        hits: Dict[str, List[Tuple[int, str]]] = {}
        meta = {r[0]: r for r in LOGCAT_RULES}
        for n, line in iter_lines(ctx.p(rel), 512 * MiB):
            for rule, sev, cat, rx, title, attack in LOGCAT_RULES:
                if rx.search(line):
                    lst = hits.setdefault(rule, [])
                    if len(lst) < 20:
                        lst.append((n, line))
                    elif len(lst) == 20:
                        lst.append((0, ""))
        for rule, lst in hits.items():
            _, sev, cat, _, title, attack = meta[rule]
            real = [(n, l) for n, l in lst if n]
            self.f.add(rule, sev, cat, title, "%s%d matching log lines (first ones shown)." % ("at least " if len(lst) > 20 else "", len(real)),
                       evidence=[ctx.ev(rel, n, l) for n, l in real[:10]], attack=attack)
        self.f.note("logcat", "ok", "logcat scanned for root, hooking, Frida and code-loading traces")

    def check_active_sensors(self) -> None:
        text, src = self.dumpsys("media.camera")
        if text:
            clients = set(re.findall(r"Client package:\s*([A-Za-z0-9_.]+)", text))
            for pkg in clients:
                a = self.apps.get(pkg)
                if a is not None and not a.system:
                    a.enabled_caps["camera_active"] = "using the camera at acquisition"
                    self.f.add("AND-CAMERA-ACTIVE", "MEDIUM", C_SPY, "Camera in use at acquisition by %s" % pkg,
                               "The camera service lists this app as an active client.", subject=pkg,
                               evidence=[Evidence(src, 0, "Client package: %s" % pkg)], attack=["T1512"])
        text, src = self.dumpsys("audio")
        if text:
            for m in re.finditer(r"source:\s*(\w+).{0,200}?pack:\s*([A-Za-z0-9_.]+)", text, re.S):
                pkg = m.group(2)
                a = self.apps.get(pkg)
                if a is not None and not a.system:
                    a.enabled_caps["mic_active"] = "recording audio at acquisition (%s)" % m.group(1)
                    self.f.add("AND-MIC-ACTIVE", "MEDIUM", C_SPY, "Microphone recording at acquisition by %s" % pkg,
                               "Audio recording client with source %s." % m.group(1), subject=pkg,
                               evidence=[Evidence(src, 0, sanitize(m.group(0), 200))], attack=["T1429"])
        text, src = self.dumpsys("media_projection")
        if text:
            for m in re.finditer(r"(?:Media Projection|MediaProjection).{0,300}?(?:package|pkg)[=: ]+([A-Za-z0-9_.]+)", text, re.S):
                pkg = m.group(1)
                a = self.apps.get(pkg)
                if a is not None and not a.system:
                    a.enabled_caps["screen_capture_active"] = "capturing the screen at acquisition"
                    self.f.add("AND-SCREEN-ACTIVE", "HIGH", C_SPY, "Screen capture active at acquisition by %s" % pkg,
                               "MediaProjection session owned by this app.", subject=pkg,
                               evidence=[Evidence(src, 0, sanitize(m.group(0), 200))], attack=["T1513"])

    # ------------------------------------------------------------------ per-app scoring
    def score_apps(self) -> None:
        ctx = self.ctx
        window = int(ctx.opts.get("recent_days", 30))
        for name, a in sorted(self.apps.items()):
            if a.system:
                continue
            info = a.info
            granted = set(info.get("granted", set()))
            label = a.label or name
            evd = [ctx.ev("packages/packages_full.txt", 0, name)]
            # capabilities switched on by someone on the device
            caps = a.enabled_caps
            if "accessibility" in caps:
                a.add(30, "a11y", caps["accessibility"] + ": can read everything on screen and tap for the user", ["T1417.002"],
                      [ctx.ev("device/settings_secure.txt", 0, "enabled_accessibility_services")])
            if "notification_listener" in caps:
                a.add(15, "notif", caps["notification_listener"] + ": reads all notifications (messages, OTP codes)", ["T1517"],
                      [ctx.ev("device/settings_secure.txt", 0, "enabled_notification_listeners")])
            if "device_owner" in caps:
                a.add(25, "owner", "is the device owner (full management control)", ["T1626.001"])
            elif "device_admin" in caps:
                a.add(20, "admin", caps["device_admin"] + " (blocks uninstall, can lock/wipe)", ["T1626.001", "T1629.001"])
            if "profile_owner" in caps:
                a.add(10, "po", caps["profile_owner"])
            for role, pts in (("role_sms", 10), ("role_assistant", 10), ("role_dialer", 5), ("role_call_screening", 5),
                              ("role_call_redirection", 5)):
                if role in caps:
                    a.add(pts, role, caps[role], ["T1582"] if role == "role_sms" else [])
            if "input_method" in caps:
                a.add(10, "ime", caps["input_method"] + ": sees everything typed", ["T1417.001"])
            if "autofill" in caps:
                a.add(5, "autofill", caps["autofill"])
            if "vpn_always_on" in caps:
                a.add(10, "vpn", caps["vpn_always_on"] + ": all traffic passes through the app", ["T1638"])
            elif "vpn_active" in caps:
                a.add(5, "vpn", caps["vpn_active"], ["T1638"])
            if "battery_exempt" in caps:
                a.add(5, "doze", caps["battery_exempt"] + " (keeps running in the background)", ["T1541"])
            for k in ("camera_active", "mic_active", "screen_capture_active"):
                if k in caps:
                    a.add(15, k, caps[k], ["T1512" if k == "camera_active" else ("T1429" if k == "mic_active" else "T1513")])
            # hidden
            u0 = info.get("users", {}).get("0", {}) if isinstance(info.get("users"), dict) else {}
            if u0.get("hidden") == "true":
                a.add(25, "pm_hidden", "hidden from the user with 'pm hide' (needs device owner, root or ADB)", ["T1628.001"])
            if a.launcher is False:
                a.add(20, "no_launcher", "has no launcher icon (%s)" % a.launcher_src, ["T1628.001"])
            elif a.launcher and a.launcher_components:
                dis = {c if not c.startswith(".") else name + c for c in info.get("disabled_components", set())}
                if a.launcher_components and a.launcher_components <= dis:
                    a.add(25, "icon_disabled", "launcher icon disabled at runtime (the app hid itself)", ["T1628.001"])
            # install source
            inst = a.installer or str(info.get("installer", "") or "")
            src = str(info.get("package_source", ""))
            initiating = str(info.get("initiating", "") or "")
            from_store = inst in self.stores
            if inst == ADB_INSTALLER or initiating == ADB_INSTALLER:
                a.add(15, "adb_install", "installed over ADB from a computer (installer com.android.shell)", ["T1474"])
            elif not from_store:
                how = {"3": "from a local file", "4": "from a downloaded file"}.get(src, "")
                who = inst or "unknown installer"
                a.add(10, "sideload", "not installed from an app store (%s%s)" % (who, ", " + how if how else ""))
                if initiating and initiating not in INSTALLER_UIS and initiating != "null" and initiating in self.apps \
                        and not self.apps[initiating].system and initiating != name:
                    a.add(15, "dropper", "installed by another third-party app (%s): possible dropper" % initiating, ["T1407"])
            # permissions
            groups = [g for g, perms in SURVEILLANCE_GROUPS if granted & perms]
            if len(groups) >= 5:
                a.add(15, "spy_perms", "granted %d surveillance permission groups: %s" % (len(groups), ", ".join(groups)),
                      ["T1636.004", "T1430", "T1429"])
            if "android.permission.ACCESS_BACKGROUND_LOCATION" in granted:
                a.add(10, "bg_location", "allowed to track location in the background", ["T1430"])
            for perm, (pts, why) in ADB_GRANT_PERMS.items():
                if perm in granted:
                    a.add(pts, "grant:" + perm.rsplit(".", 1)[-1], "holds %s (%s; for a normal app only grantable over ADB/root)"
                          % (perm.rsplit(".", 1)[-1], why), ["T1626.001"] if "SECURE_SETTINGS" in perm else [])
            # special access app-ops
            ops = a.ops
            mode = lambda op: str(ops.get(op, {}).get("mode", ""))
            if mode("ACCESS_RESTRICTED_SETTINGS") == "allow":
                a.add(15, "restricted_ok", "someone tapped 'Allow restricted settings' for this sideloaded app (needed to enable its accessibility/notification access)", ["T1417.002"])
            if mode("SYSTEM_ALERT_WINDOW") == "allow":
                a.add(5, "overlay", "may draw over other apps", ["T1417.002"])
            if mode("REQUEST_INSTALL_PACKAGES") == "allow":
                a.add(5, "can_install", "allowed to install other apps", ["T1407"])
            if mode("GET_USAGE_STATS") == "allow":
                a.add(5, "usage", "can see which apps are used and when", ["T1418"])
            if mode("MANAGE_EXTERNAL_STORAGE") == "allow":
                a.add(5, "all_files", "has all-files access to shared storage")
            if mode("PROJECT_MEDIA") == "allow":
                a.add(5, "projection", "may capture the screen without asking again", ["T1513"])
            recent = []
            ref = ctx.acq_time
            for op, what in SENSITIVE_OPS.items():
                last = ops.get(op, {}).get("last")
                if isinstance(last, dt.datetime):
                    lu, ok = ctx.clock.to_utc(last)
                    if ref is not None and ok and (ref - lu).days <= window:
                        recent.append(what)
                    elif not ok and self.dump_local is not None and (self.dump_local - last).days <= window:
                        recent.append(what)
            if recent:
                recent = uniq(recent)
                a.add(min(15, 5 * len(recent)), "recent_use", "used %s in the %d days before acquisition" % (", ".join(recent), window),
                      ["T1429", "T1430", "T1512"])
            # masquerading
            if name.startswith(MASQUERADE_PREFIXES) and not from_store:
                a.add(20, "masq_pkg", "package name imitates a system/vendor app but it is a sideloaded user app", ["T1655.001"])
            if a.label and GENERIC_LABEL.match(a.label.strip()) and not from_store:
                a.add(15, "masq_label", "generic system-like name '%s'" % sanitize(a.label, 60), ["T1655.001"])
            # static analysis signals not already covered by device facts
            if a.apk is not None:
                covered = {"accessibility": "a11y", "notif_listener": "notif", "device_admin": "admin",
                           "no_launcher": "no_launcher", "ime": "ime", "vpn": "vpn", "autofill": "autofill"}
                pts_static = 0
                for p_, code, text, attack in sorted(a.apk.signals, key=lambda x: -x[0]):
                    dev = covered.get(code)
                    if dev and (a.has(dev) or (code == "no_launcher" and a.launcher is not None)):
                        continue
                    if code in ("accessibility", "notif_listener", "device_admin") and code in covered:
                        p_ = p_ // 2  # declared but not switched on
                    if pts_static + p_ > 60:
                        p_ = max(0, 60 - pts_static)
                    if p_ <= 0:
                        continue
                    pts_static += p_
                    a.add(p_, "apk:" + code, "APK: " + text, attack)
            else:
                for cap, why in (("accessibility", "declares an accessibility service"), ("device_admin", "declares a device admin receiver"),
                                 ("notification_listener", "declares a notification listener"), ("sms_receiver", "receives SMS"),
                                 ("boot", "starts at boot")):
                    if cap in a.declared and not a.has({"accessibility": "a11y", "device_admin": "admin",
                                                        "notification_listener": "notif"}.get(cap, "-")):
                        a.add({"accessibility": 10, "device_admin": 8, "notification_listener": 5, "sms_receiver": 8, "boot": 3}[cap],
                              "decl:" + cap, why)
            score = sum(p for p, _, _, _, _ in a.signals)
            store_discount = from_store and not a.has("pm_hidden") and not a.has("no_launcher") and not a.has("icon_disabled")
            final = int(round(score * 0.6)) if store_discount else score
            sev = severity_for_score(final)
            rec = {"package": name, "label": sanitize(a.label, 100), "installer": inst or "", "score": final, "raw_score": score,
                   "store_discount": bool(store_discount), "severity": sev or "", "path": a.path,
                   "first_install": self._utc_text(str(info.get("first_install") or info.get("timestamp") or "")),
                   "last_update": self._utc_text(str(info.get("last_update") or "")), "version": str(info.get("version_name") or ""),
                   "launcher": a.launcher, "signals": [{"points": p, "code": c, "text": t} for p, c, t, _, _ in
                                                       sorted(a.signals, key=lambda x: -x[0])]}
            if a.apk is not None:
                rec["apk"] = apkmod.report_to_dict(a.apk)
            ctx.apps.append(rec)
            if sev:
                attack = uniq([x for _, _, _, att, _ in a.signals for x in att])
                ev = list(evd)
                for _, _, _, _, e in a.signals:
                    ev.extend(e)
                detail = "Risk score %d%s. Signals: %s." % (
                    final, " (60%% of %d: installed from an app store and not hidden)" % score if store_discount else "",
                    "; ".join("%s (+%d)" % (t, p) for p, _, t, _, _ in sorted(a.signals, key=lambda x: -x[0])))
                shown = name if not label or label == name else "%s (%s)" % (sanitize(label, 80), name)
                self.f.add("AND-APP-RISK", sev, C_SPY, "%s app: %s" % ({"HIGH": "High-risk", "MEDIUM": "Suspicious",
                                                                       "LOW": "Noteworthy"}[sev], shown),
                           detail, subject=name, evidence=ev[:20], attack=attack,
                           recommendation="Check who installed this app and why. Stalkerware usually needs physical access: "
                                          "sideloading, then switching on accessibility, notification access and device admin.")
        ctx.apps.sort(key=lambda r: -int(r["score"]))

    def _utc_text(self, v: str) -> str:
        """Device-local 'YYYY-MM-DD hh:mm:ss' -> UTC ISO text, or the local text marked as such."""
        t = parse_local_ts(v)
        if t is None:
            return sanitize(v, 40)
        u, ok = self.ctx.clock.to_utc(t)
        return u.strftime("%Y-%m-%dT%H:%M:%SZ") if ok else t.strftime("%Y-%m-%d %H:%M:%S") + " (device local)"

    # ------------------------------------------------------------------ external tool outputs
    def check_scanner_outputs(self) -> None:
        check_scanner_outputs(self.ctx)

    def check_mvt(self) -> None:
        check_mvt_outputs(self.ctx, "mvt")

    def timeline_events(self) -> None:
        ctx = self.ctx
        for name, a in self.apps.items():
            info = a.info
            for key, kind in (("first_install", "app installed"), ("last_update", "app updated")):
                v = str(info.get(key) or (info.get("timestamp") if key == "first_install" else "") or "")
                t = parse_local_ts(v)
                if t:
                    who = a.installer or str(info.get("installer") or "") or "unknown installer"
                    ctx.event(t, "dumpsys package", kind, name, "installer %s%s" % (who, "" if not a.system else " (system app)"),
                              self._dsrc.get("package", ""))
            for op, d in a.ops.items():
                if op in SENSITIVE_OPS and isinstance(d.get("last"), dt.datetime) and not a.system:
                    ctx.event(d["last"], "dumpsys appops", "sensitive access", name, "%s (%s)" % (SENSITIVE_OPS[op], op),
                              self._dsrc.get("appops", ""))
        up = re.search(r"(?m)^(\d+(?:\.\d+)?) \d+(?:\.\d+)?\s*$", ctx.text("device/uname_proc_version.txt", MiB))
        if up and ctx.acq_time is not None:
            boot = ctx.acq_time - dt.timedelta(seconds=float(up.group(1)))
            ctx.event(boot, "/proc/uptime", "device booted", "device", "derived from uptime at acquisition (approximate)",
                      "device/uname_proc_version.txt")


# ============================================================================ shared with iOS
YARA_SEVERITY = {"MFA_CRIT_": "CRITICAL", "MFA_HIGH_": "HIGH", "MFA_MED_": "MEDIUM", "MFA_LOW_": "LOW", "MFA_INFO_": "INFO"}


def check_scanner_outputs(ctx: Context) -> None:
    f = ctx.f
    rel = "scans/ioc_hash_hits.txt"
    if ctx.has(rel):
        for n, line in iter_lines(ctx.p(rel), 16 * MiB):
            if not line.strip():
                continue
            cols = line.split(",")
            if len(cols) == 6:
                # apk_hashes.csv row (sha256,sha1,md5,package,file,size): the APK check may already report it
                same = [x for x in f.with_subject(cols[3], C_IOC) if x.rule == "AND-IOC-APKHASH"]
                if same:
                    f.attach(same[0], [ctx.ev(rel, n, line)], "The acquisition script's hash scan matched it too.")
                    continue
                subject = cols[4]
            else:
                subject = line.split()[-1]
            f.add("SCAN-IOC-HASH", "CRITICAL", C_IOC, "File hash matches a known-bad indicator", sanitize(line, 400),
                  subject=sanitize(subject, 200), evidence=[ctx.ev(rel, n, line)])
    rel = "scans/clamav_infected.txt"
    if ctx.has(rel):
        for n, line in iter_lines(ctx.p(rel), 16 * MiB):
            m = re.match(r"^(.*): (\S+) FOUND$", line.strip())
            if m:
                f.add("SCAN-CLAMAV", "HIGH", C_SCANNER, "ClamAV detection: %s" % m.group(2),
                      "File %s." % m.group(1), subject=m.group(1), evidence=[ctx.ev(rel, n, line)],
                      recommendation="Confirm with a second engine; ClamAV mobile signatures include adware and PUA.")
    scans = ctx.p("scans")
    if os.path.isdir(scans):
        for fn in sorted(os.listdir(scans)):
            if not (fn.startswith("yara_") and fn.endswith(".txt")):
                continue
            rel = "scans/" + fn
            for n, line in iter_lines(ctx.p(rel), 64 * MiB):
                if not line.strip() or line.startswith("0x"):
                    continue
                m = re.match(r"^(\S+)\s+(?:\[[^\]]*\]\s+)?(.+)$", line)
                if not m:
                    continue
                rule, target = m.group(1), m.group(2)
                sev = "HIGH"
                for pre, s in YARA_SEVERITY.items():
                    if rule.startswith(pre):
                        sev = s
                f.add("SCAN-YARA", sev, C_SCANNER, "YARA rule %s matched" % rule, "File %s (rules: %s)." % (target, fn[5:-4]),
                      subject=target, evidence=[ctx.ev(rel, n, line)])
            err = ctx.p("scans/" + fn[:-4] + ".err")
            if os.path.isfile(err) and os.path.getsize(err) > 0:
                f.note("YARA %s" % fn[5:-4], "partial", "yara wrote errors (%s); a rules file may not have loaded" % ("scans/" + fn[:-4] + ".err"))
    rel = "scans/flagged_executables.txt"
    if ctx.has(rel):
        lines = [(n, l) for n, l in iter_lines(ctx.p(rel), 16 * MiB) if l.strip()]
        if lines:
            f.add("SCAN-EXECUTABLES", "MEDIUM", C_EVASION, "Executable-type files among pulled files (%d)" % len(lines),
                  "file(1) reports programs, scripts, DEX or packages in pulled user/device files.",
                  evidence=[ctx.ev(rel, n, l) for n, l in lines[:15]], attack=["T1407"])
    rel = "scans/apk_unpack_skipped.txt"
    if ctx.has(rel):
        f.note("YARA APK unpacking", "partial", "some APKs were not unpacked for YARA (see %s)" % rel)


def _summarize_record(rec: object) -> str:
    if isinstance(rec, dict):
        keys = ("matched_indicator", "indicator", "package_name", "name", "process_name", "url", "domain", "file_path",
                "path", "sha256", "bundle_id", "isodate", "timestamp")
        parts = []
        for k in keys:
            v = rec.get(k)
            if v not in (None, "", [], {}):
                parts.append("%s=%s" % (k, json.dumps(v, ensure_ascii=True)[:200] if not isinstance(v, str) else v[:200]))
        if not parts:
            parts = ["%s=%s" % (k, str(v)[:100]) for k, v in list(rec.items())[:6]]
        return sanitize("; ".join(parts), 600)
    return sanitize(str(rec), 600)


# MVT alert levels (MVT 2026.x keeps one per alert) mapped to ours.
MVT_LEVELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "INFO", "INFORMATIONAL": "INFO"}
# Console log record: level label (padded), then [logger] and the message. Rich wraps long messages
# at 80 columns, so a record can continue on the following lines.
_MVT_REC = re.compile(r"^(?P<lvl>(?:CRITICAL|HIGH|MEDIUM|LOW|INFO) ALERT|FATAL|CRITICAL|ERROR|WARNING|INFO|DEBUG)?\s*"
                      r"\[(?P<logger>mvt[\w.]*)\]\s?(?P<msg>.*)$")
_MVT_BOX = re.compile(r"^\s*[\u2500-\u257f]")
# Operational warnings that say nothing about the device.
_MVT_NOISE = re.compile(r"(?i)new version|update|download|deprecat|no indicators|indicators? (file|folder)|virustotal|"
                        r"persist\.sys\.timezone|timezone|not found, skipping|skipping")


def _mvt_log_records(path: str) -> List[Tuple[int, str, str]]:
    """(line, level, message) for each record of an MVT console log, with wrapped lines joined."""
    out: List[List] = []
    prev = ""
    for n, line in iter_lines(path, 64 * MiB):
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).rstrip("\r\n")
        if not clean.strip() or _MVT_BOX.match(clean) or "MVT produced" in clean:
            prev = ""
            continue
        m = _MVT_REC.match(clean)
        if m:
            out.append([n, (m.group("lvl") or "INFO").upper(), m.group("msg").strip()])
        elif out and prev:
            # rich breaks a word only when the word alone fills the line (a long path); otherwise at a space
            joiner = "" if len(prev) >= 79 and " " not in prev.strip() else " "
            out[-1][2] = (out[-1][2] + joiner + clean.strip()).strip()
        prev = clean if out else ""
    return [(n, lvl, sanitize(msg, 600)) for n, lvl, msg in out]


def _mvt_alert_text(rec: object) -> str:
    """One line per MVT record: the alert message and matched indicator (MVT 2026.x), or key fields (older MVT)."""
    if isinstance(rec, dict) and isinstance(rec.get("message"), str) and rec["message"].strip():
        text = rec["message"].strip()
        mi = rec.get("matched_indicator")
        if isinstance(mi, dict) and mi.get("value"):
            text += " [indicator %s %s, %s]" % (mi.get("type", "?"), mi.get("value"), mi.get("name") or mi.get("stix2_file_name") or "?")
        return sanitize(text, 600)
    return _summarize_record(rec)


def check_mvt_outputs(ctx: Context, folder: str) -> None:
    """MVT results: the alerts in *_detected.json and alerts.json, and MVT runs that stopped or skipped data.

    MVT 2026.x writes each alert with a level, its message, the record and the indicator that matched
    (null for heuristics such as "root app installed"). Indicator matches become MVT-DETECTED at MVT's
    level (CRITICAL, or HIGH for weaker matches such as a domain named in a backup file path);
    heuristic alerts keep MVT's level, capped at HIGH, as MVT-ALERT. Older MVT wrote only the flagged
    records; those stay CRITICAL MVT-DETECTED, as before.
    """
    f = ctx.f
    root = ctx.p(folder)
    groups: Dict[Tuple[str, str, str, str], List[Tuple[str, object]]] = {}
    seen: Set[str] = set()
    total = 0
    current_format = False
    checks: Dict[str, int] = {}
    if os.path.isdir(root):
        for d, dirs, files in os.walk(root):
            dirs.sort()
            check = os.path.relpath(d, root)
            if check != "." and ("info.json" in files or "command.log" in files):
                checks.setdefault(check, 0)
            if "alerts_timeline.csv" in files or "alerts.json" in files:
                current_format = True
            names = sorted(fn for fn in files if fn.endswith("_detected.json"))
            if "alerts.json" in files:
                names.append("alerts.json")   # the union of the module files; only records not seen there are added
            for fn in names:
                path = os.path.join(d, fn)
                rel = os.path.relpath(path, ctx.case)
                try:
                    with open(path, "rb") as fh:
                        data = json.loads(fh.read(256 * MiB).decode("utf-8", "replace"))
                except (OSError, ValueError) as e:
                    f.note("MVT results", "partial", "%s unreadable: %s" % (rel, e))
                    continue
                recs = data if isinstance(data, list) else ([data] if data else [])
                for rec in recs:
                    key = d + "\0" + json.dumps(rec, sort_keys=True, default=str)
                    if key in seen:
                        continue
                    seen.add(key)
                    total += 1
                    if check != ".":
                        checks[check] = checks.get(check, 0) + 1
                    # MVT 2026.x names the module in each record; older files are named after it
                    named = rec.get("module") if isinstance(rec, dict) else None
                    module = (sanitize(named.strip(), 80) if isinstance(named, str) and named.strip()
                              else fn[: -len("_detected.json")] if fn != "alerts.json" else "alerts")
                    level = rec.get("level") if isinstance(rec, dict) else None
                    if isinstance(level, str) and level.upper() in MVT_LEVELS:
                        current_format = True
                        lv = MVT_LEVELS[level.upper()]
                        if rec.get("matched_indicator"):
                            kind, sev = "ioc", (lv if lv in ("CRITICAL", "HIGH") else "HIGH")
                        else:
                            kind, sev = "alert", ("HIGH" if lv == "CRITICAL" else lv)
                    else:
                        kind, sev = ("old-ioc" if isinstance(rec, dict) and rec.get("matched_indicator") else "old-flagged"), "CRITICAL"
                    groups.setdefault((kind, sev, check, module), []).append((rel, rec))
    for (kind, sev, check, module), items in sorted(groups.items(), key=lambda kv: (RANK[kv[0][1]], kv[0][2], kv[0][3], kv[0][0])):
        texts = [_mvt_alert_text(r) for _, r in items]
        n = len(items)
        plural = "s" if n != 1 else ""
        src = "MVT check-%s" % check if check != "." else "MVT"
        ev = [ctx.ev(rel, 0, t) for (rel, _), t in zip(items[:10], texts[:10])]
        # titles name the check and level: findings with the same rule, subject and title are merged
        if kind == "alert":
            title = ("%s %s alert (%s): %s" % (src, sev, module, texts[0][:160]) if n == 1
                     else "%s raised %d %s alerts in %s" % (src, n, sev, module))
            f.add("MVT-ALERT", sev, C_SCANNER, title,
                  "%s flagged this with its own heuristics (no indicator matched): %s" % (src, " | ".join(texts[:5])),
                  subject=module, evidence=ev,
                  recommendation="MVT's alert levels are its own; open the JSON file for the full record.")
        else:
            if kind == "ioc":
                title = "%s matched indicators in %s (%d %s record%s)" % (src, module, n, sev, plural)
            else:
                title = "%s %s in %s (%d record%s)" % (
                    src, "matched indicators" if kind == "old-ioc" else "flagged records", module, n, plural)
            f.add("MVT-DETECTED", sev, C_IOC, title,
                  "%s compared this data against the loaded indicator files and found matches: %s" % (src, " | ".join(texts[:5])),
                  subject=module, evidence=ev,
                  recommendation="Open the JSON file for the full records and the indicator that matched.")
    # how each MVT run ended (commands.tsv has the exit status; the console log says why)
    # runs are matched by the first word after "check": the script's labels and log names differ for
    # intrusion logs (mvt_check_intrusion / mvt_check_intrusion_logs.log / mvt/intrusion_logs)
    token = lambda name: name.split("_")[0]
    failed: Dict[str, str] = {}
    for n, line in iter_lines(ctx.p("logs/commands.tsv"), 16 * MiB):
        cols = line.rstrip("\r\n").split("\t")
        if len(cols) >= 4 and cols[3].startswith("mvt_check_") and cols[2].startswith("rc=") and cols[2] != "rc=0":
            failed[token(cols[3][len("mvt_check_"):])] = cols[2]
    logs = ctx.p("logs")
    warn: List[Tuple[str, int, str]] = []
    if os.path.isdir(logs):
        for fn in sorted(os.listdir(logs)):
            if not (fn.startswith("mvt_check_") and fn.endswith(".log")):
                continue
            rel = "logs/" + fn
            label = fn[len("mvt_check_"): -len(".log")]
            area = "MVT check-" + label
            recs = _mvt_log_records(ctx.p(rel))
            if any(lvl.endswith(" ALERT") for _, lvl, _ in recs):
                current_format = True
            stops = [(n, msg) for n, lvl, msg in recs if lvl in ("FATAL", "CRITICAL")]
            if token(label) in failed or stops:
                why = stops[0][1] if stops else "see %s" % rel
                f.note(area, "missing", "MVT did not finish (%s): %s" % (failed.get(token(label), "error"), why))
            for n, lvl, msg in recs:
                if lvl != "WARNING":
                    continue
                if re.search(r"(?i)no .*modules have been loaded", msg):
                    f.note(area, "partial", msg)
                elif not _MVT_NOISE.search(msg) and len(warn) < 40:
                    warn.append((rel, n, msg))
    if warn:
        if current_format:
            # MVT 2026.x reports its detections as alerts (above); what remains is about the run itself
            f.add("MVT-WARNINGS", "INFO", C_COVERAGE, "MVT printed %d warning(s)" % len(warn),
                  "Warnings about the MVT run (detections are listed as MVT alerts): " +
                  " | ".join(sanitize(w[2], 160) for w in warn[:5]),
                  evidence=[ctx.ev(r, n, l) for r, n, l in warn[:15]])
        else:
            f.add("MVT-WARNINGS", "MEDIUM", C_SPY, "MVT reported %d warning(s)" % len(warn),
                  "Older MVT versions print heuristic detections as warnings; review each line. " +
                  " | ".join(sanitize(w[2], 160) for w in warn[:5]),
                  evidence=[ctx.ev(r, n, l) for r, n, l in warn[:15]])
    for check, count in sorted(checks.items()):
        if token(check) not in failed:
            f.note("MVT check-%s" % check, "ok", "%d alert(s) or flagged record(s)" % count)
    ctx.inventory["mvt_detected_records"] = total
    if not os.path.isdir(root) or not os.listdir(root):
        f.note("MVT results", "missing", "no MVT output folder")
