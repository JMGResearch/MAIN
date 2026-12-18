"""iOS analysis of an ios_forensic.sh case folder (lockdown data, app list, profiles, crash logs,
syslog, sysdiagnose archive, iTunes-style backup). Reads files only; never contacts a device."""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import plistlib
import re
import sqlite3
import tarfile
from typing import Dict, List, Optional, Tuple

from . import der
from .android import check_mvt_outputs, check_scanner_outputs
from .context import Context
from .findings import (C_BACKDOOR, C_CONFIG, C_INTEGRITY, C_IOC, C_MITM, C_ROOT, C_SIDELOAD, C_SPY, Evidence)
from .util import MiB, iter_lines, parse_colon_kv, sanitize, uniq, walk_files

APP_STORE_SIGNER = "Apple iPhone OS Application Signing"

JAILBREAK_BUNDLES = {
    "com.saurik.Cydia": "Cydia", "org.coolstar.SileoStore": "Sileo", "xyz.willy.Zebra": "Zebra",
    "com.opa334.TrollStore": "TrollStore", "com.opa334.trollstorepersistencehelper": "TrollStore persistence helper",
    "com.opa334.Dopamine": "Dopamine jailbreak", "com.tigisoftware.Filza": "Filza (root file manager)",
    "science.xnu.undecimus": "unc0ver jailbreak", "com.electrateam.chimera": "Chimera jailbreak",
    "org.coolstar.electra1141": "Electra jailbreak", "com.palera1n.loader": "palera1n loader",
}
SIDELOAD_BUNDLES = {"com.rileytestut.AltStore": "AltStore", "com.SideStore.SideStore": "SideStore"}

JB_PROC = re.compile(r"(?i)(^|/)(jailbreakd|amfidebilitate|substrated|substituted?|libhooker|ellekit|frida(-server|-helper|-agent)?|"
                     r"cydia|sileo|zebra|dropbear|sshd|launchd_payload|trollstorehelper|jbctl|roothelper|pspawn_payload)\b")
JB_LOG = re.compile(r"(?i)MobileSubstrate|TweakInject|libhooker|ellekit|substitute-loader|\bfrida\b|/var/jb/|/private/preboot/[0-9A-F]{8,}/jb-|"
                    r"\bCydia\b|\bSileo\b|jailbreakd|amfidebilitate|TrollStore")
STANDARD_PATHS = ("/System/", "/usr/", "/Applications/", "/private/var/containers/Bundle/Application/",
                  "/var/containers/Bundle/Application/", "/Developer/", "/private/preboot/Cryptexes/",
                  "/System/Cryptexes/", "/private/var/staged_system_apps/", "/var/staged_system_apps/",
                  "/sbin/launchd", "/sbin/", "/bin/", "/AppleInternal/", "/private/preboot/")
PRIVATE_ENT = re.compile(r"^(com\.apple\.private\.|platform-application$|task_for_pid-allow$|com\.apple\.system-task-ports|"
                         r"com\.apple\.springboard\.launchapplications$|run-unsigned-code$|dynamic-codesigning$|"
                         r"com\.apple\.security\.exception\.)")

PAYLOAD_RISK = {
    "com.apple.security.root": ("HIGH", C_MITM, "installs a trusted root certificate (can read HTTPS traffic)", ["T1638"]),
    "com.apple.security.pem": ("MEDIUM", C_MITM, "installs a certificate", ["T1638"]),
    "com.apple.security.pkcs1": ("MEDIUM", C_MITM, "installs a certificate", ["T1638"]),
    "com.apple.security.pkcs12": ("MEDIUM", C_MITM, "installs an identity certificate", []),
    "com.apple.proxy.http.global": ("HIGH", C_MITM, "forces a global HTTP proxy", ["T1638"]),
    "com.apple.vpn.managed": ("MEDIUM", C_MITM, "configures a VPN", ["T1638"]),
    "com.apple.vpn.managed.applayer": ("MEDIUM", C_MITM, "configures a per-app VPN", ["T1638"]),
    "com.apple.dnsSettings.managed": ("MEDIUM", C_MITM, "forces DNS settings (encrypted DNS server)", ["T1638"]),
    "com.apple.dnsProxy.managed": ("MEDIUM", C_MITM, "installs a DNS proxy", ["T1638"]),
    "com.apple.webcontent-filter": ("MEDIUM", C_SPY, "installs a web content filter (sees browsing)", ["T1638"]),
    "com.apple.mdm": ("HIGH", C_SPY, "enrolls the phone in remote management (MDM)", ["T1626.001"]),
    "com.apple.app.lock": ("MEDIUM", C_SPY, "locks the phone to one app", []),
}


def _plist_from_mobileprovision(blob: bytes) -> Optional[dict]:
    s = blob.find(b"<?xml")
    e = blob.find(b"</plist>", s)
    if s < 0 or e < 0:
        return None
    try:
        return plistlib.loads(blob[s:e + 8])
    except Exception:
        return None


def _load_json_loose(text: str):
    """pymobiledevice3 prints JSON (sometimes after log lines); parse from the first { or [."""
    for opener in ("{", "["):
        i = text.find(opener)
        while i >= 0:
            try:
                return json.loads(text[i:])
            except ValueError:
                i = text.find(opener, i + 1)
                if i > 200000:
                    break
    return None


def _nonstandard_path(p: str) -> bool:
    p = p.strip()
    if not p.startswith("/"):
        return False
    return not p.startswith(STANDARD_PATHS)


class IOSAnalyzer:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.f = ctx.f
        self.info: Dict[str, str] = {}
        self.apps: Dict[str, Dict[str, object]] = {}
        self.backup_dir: Optional[str] = None
        self.manifest_db: Optional[str] = None
        self.process_names: Dict[str, List[Tuple[str, int]]] = {}

    def run_check(self, name, fn) -> None:
        try:
            fn()
        except Exception as e:
            self.f.error("ios:" + name, e)

    def run(self) -> None:
        for name, fn in (("device", self.check_device), ("apps", self.check_apps), ("profiles", self.check_profiles),
                         ("provisioning", self.check_provisioning), ("backup", self.check_backup),
                         ("crash", self.check_crash_logs), ("syslog", self.check_syslog),
                         ("sysdiagnose", self.check_sysdiagnose), ("process-iocs", self.check_process_iocs),
                         ("scanners", lambda: check_scanner_outputs(self.ctx)), ("mvt", self.check_mvt)):
            self.run_check(name, fn)

    # ------------------------------------------------------------------ device
    def check_device(self) -> None:
        ctx = self.ctx
        rel = "device/ideviceinfo.txt"
        if not ctx.has(rel):
            self.f.note("lockdown device info", "missing", "device/ideviceinfo.txt not found")
        self.info = parse_colon_kv(ctx.text(rel, 8 * MiB))
        inf = self.info
        for k, label in (("ProductType", "model"), ("ProductVersion", "ios_version"), ("BuildVersion", "build"),
                         ("DeviceName", "name"), ("TimeZone", "timezone"), ("SerialNumber", "serial"),
                         ("ActivationState", "activation")):
            if inf.get(k):
                ctx.device[label] = sanitize(inf[k], 200)
        if inf.get("TimeZone"):
            from .util import DeviceClock
            ctx.clock = DeviceClock(inf["TimeZone"])
        if inf.get("PasswordProtected", "").lower() == "false":
            self.f.add("IOS-NO-PASSCODE", "MEDIUM", C_CONFIG, "No passcode is set",
                       "Without a passcode anyone holding the phone can install profiles or apps, pair it with a computer and read data.",
                       evidence=[ctx.ev(rel, 0, "PasswordProtected: false")])
        ver = inf.get("ProductVersion", "")
        m = re.match(r"^(\d+)\.", ver + ".")
        if m and int(m.group(1)) < 17:
            self.f.add("IOS-OLD-VERSION", "MEDIUM", C_CONFIG, "Old iOS version %s" % ver,
                       "Versions before iOS 17 no longer receive regular security updates; exploited flaws stay open.",
                       evidence=[ctx.ev(rel, 0, "ProductVersion: %s" % ver)], attack=["T1404"])
        rel = "device/domain_com.apple.mobile.wireless_lockdown.txt"
        kv = parse_colon_kv(ctx.text(rel, MiB))
        if kv.get("EnableWifiConnections", "").lower() == "true":
            self.f.add("IOS-WIFI-SYNC", "MEDIUM", C_BACKDOOR, "Wi-Fi sync is enabled",
                       "Any computer this phone has trusted can back it up over the local network without a cable. "
                       "Some iOS monitoring products work exactly this way.", evidence=[ctx.ev(rel, 0, "EnableWifiConnections: true")],
                       recommendation="If unexpected, turn off Wi-Fi sync and reset trusted computers (Settings > General > "
                                      "Transfer or Reset > Reset > Reset Location & Privacy).")
        rel = "device/developer_mode.txt"
        # pymobiledevice3 prints JSON true/false; ideviceinfo -k DeveloperModeStatus prints true/false
        if ctx.has(rel) and re.search(r"(?im)^\s*(?:DeveloperModeStatus:\s*)?\"?true\"?\s*$", ctx.text(rel, MiB)):
            self.f.add("IOS-DEVMODE", "MEDIUM", C_INTEGRITY, "Developer Mode is on",
                       "Developer Mode allows running development-signed apps and debugging; used by sideloading tools.",
                       evidence=[ctx.ev(rel)])
        rel = "profiles/cloud_configuration.txt"
        if ctx.has(rel):
            data = _load_json_loose(ctx.text(rel, 4 * MiB))
            if isinstance(data, dict):
                sup = data.get("IsSupervised")
                org = data.get("OrganizationName") or data.get("OrganizationDisplayName") or ""
                if sup is True or str(sup).lower() == "true":
                    self.f.add("IOS-SUPERVISED", "MEDIUM", C_SPY, "Phone is supervised%s" % (" by %s" % sanitize(org, 80) if org else ""),
                               "Supervision gives the managing organization (or whoever holds the supervision identity) much more "
                               "control: silent app installs, restrictions, web filtering. Normal for company phones.",
                               evidence=[ctx.ev(rel)], attack=["T1626.001"])
                ctx.inventory["cloud_configuration"] = {k: sanitize(str(v), 200) for k, v in data.items()
                                                        if k in ("IsSupervised", "OrganizationName", "IsMDMUnremovable",
                                                                 "ConfigurationURL", "IsMandatory")}
                if data.get("IsMDMUnremovable") in (True, "true"):
                    self.f.add("IOS-MDM-UNREMOVABLE", "HIGH", C_SPY, "MDM enrollment cannot be removed by the user",
                               evidence=[ctx.ev(rel)], attack=["T1626.001"])
        else:
            self.f.note("supervision status", "missing", "profiles/cloud_configuration.txt not collected (older case)")

    # ------------------------------------------------------------------ apps
    def _load_apps(self) -> None:
        ctx = self.ctx
        rel = "apps/apps_all.xml"
        if ctx.has(rel):
            try:
                with open(ctx.p(rel), "rb") as fh:
                    data = plistlib.loads(fh.read(256 * MiB))
                if isinstance(data, list):
                    for d in data:
                        if isinstance(d, dict) and d.get("CFBundleIdentifier"):
                            self.apps[str(d["CFBundleIdentifier"])] = dict(d, _src=rel)
            except Exception as e:
                self.f.note("app list (ideviceinstaller XML)", "partial", "unreadable: %s" % sanitize(str(e), 200))
        rel = "apps/apps_pymobiledevice3.txt"
        if ctx.has(rel):
            data = _load_json_loose(ctx.text(rel, 256 * MiB))
            if isinstance(data, dict):
                for bid, d in data.items():
                    if isinstance(d, dict):
                        cur = self.apps.setdefault(str(bid), {"_src": rel})
                        for k, v in d.items():
                            cur.setdefault(k, v)
        if not self.apps:
            rel = "apps/apps_all.txt"
            for line in ctx.text(rel, 16 * MiB).splitlines():
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]+),\s*\"?([^,\"]*)\"?,\s*\"?(.*?)\"?$", line.strip())
                if m and "." in m.group(1) and m.group(1) != "CFBundleIdentifier":
                    self.apps[m.group(1)] = {"CFBundleIdentifier": m.group(1), "CFBundleShortVersionString": m.group(2),
                                             "CFBundleDisplayName": m.group(3), "_src": rel}

    def check_apps(self) -> None:
        ctx = self.ctx
        self._load_apps()
        if not self.apps:
            self.f.note("app list", "missing", "no app list (ideviceinstaller/pymobiledevice3 output)")
            return
        user = [b for b, d in self.apps.items() if str(d.get("ApplicationType", "User")) == "User"]
        ctx.inventory["apps_total"] = len(self.apps)
        ctx.inventory["apps_user"] = len(user)
        self.f.note("app list", "ok", "%d apps (%d user-installed)" % (len(self.apps), len(user)))
        for bid, d in sorted(self.apps.items()):
            src = str(d.get("_src", "apps/"))
            name = sanitize(d.get("CFBundleDisplayName") or d.get("CFBundleName") or bid, 80)
            ctx.observe("app_id", bid, "installed app")
            refs = ctx.iocs.match_exact("app_id", bid)
            if refs:
                self.f.add("IOS-IOC-APP", ctx.ioc_severity(refs), C_IOC, "Installed app matches a known-bad bundle ID: %s" % bid,
                           "App '%s'; indicator source: %s." % (name, "; ".join(refs)), subject=bid, evidence=[ctx.ev(src, 0, bid)])
            if bid in JAILBREAK_BUNDLES:
                self.f.add("IOS-JB-APP", "HIGH", C_ROOT, "Jailbreak / TrollStore tool installed: %s" % JAILBREAK_BUNDLES[bid],
                           "Bundle %s. These tools remove iOS protections; spyware installed through them is invisible to normal checks." % bid,
                           subject=bid, evidence=[ctx.ev(src, 0, bid)], attack=["T1404"],
                           recommendation="If the owner did not install it, treat the phone as compromised.")
            elif bid in SIDELOAD_BUNDLES:
                self.f.add("IOS-SIDELOAD-TOOL", "MEDIUM", C_SIDELOAD, "Sideloading tool installed: %s" % SIDELOAD_BUNDLES[bid],
                           "Bundle %s installs apps outside the App Store." % bid, subject=bid, evidence=[ctx.ev(src, 0, bid)])
            if str(d.get("ApplicationType", "User")) != "User":
                continue
            signer = str(d.get("SignerIdentity", "") or "")
            ents = d.get("Entitlements") if isinstance(d.get("Entitlements"), dict) else {}
            private = sorted(k for k in ents if PRIVATE_ENT.match(str(k)))
            reasons = []
            sev = None
            if signer and signer != APP_STORE_SIGNER:
                reasons.append("signed by '%s' instead of the App Store" % sanitize(signer, 120))
                sev = "MEDIUM"
            if d.get("ProfileValidated") in (True, "true"):
                reasons.append("relies on an installed provisioning profile")
                sev = sev or "LOW"
            if ents.get("get-task-allow") in (True, "true"):
                reasons.append("debuggable (get-task-allow)")
                sev = sev or "LOW"
            if private:
                reasons.append("holds private Apple entitlements: %s" % ", ".join(private[:8]))
                sev = "HIGH"
            if reasons:
                self.f.add("IOS-SIDELOADED-APP", sev, C_SIDELOAD if sev != "HIGH" else C_ROOT,
                           "%s app outside App Store rules: %s (%s)" % ("Privileged" if sev == "HIGH" else "Sideloaded", name, bid),
                           "The app %s. App Store apps are signed by Apple and cannot hold private entitlements; "
                           "TrollStore or a jailbreak is needed for those." % "; ".join(reasons),
                           subject=bid, evidence=[ctx.ev(src, 0, bid)], attack=["T1404"] if private else [])
            ctx.apps.append({"package": bid, "label": name, "installer": "App Store" if signer == APP_STORE_SIGNER else (signer or "?"),
                             "score": 0, "severity": sev or "", "signals": [{"points": 0, "code": "reason", "text": r} for r in reasons],
                             "version": sanitize(str(d.get("CFBundleShortVersionString", "")), 40)})

    # ------------------------------------------------------------------ profiles
    def check_profiles(self) -> None:
        ctx = self.ctx
        rel = "profiles/config_profiles.txt"
        if ctx.has(rel):
            data = _load_json_loose(ctx.text(rel, 16 * MiB))
            meta = data.get("ProfileMetadata", {}) if isinstance(data, dict) else {}
            ids = data.get("OrderedIdentifiers", list(meta)) if isinstance(data, dict) else []
            profiles = []
            for pid in ids:
                md = meta.get(pid, {}) if isinstance(meta, dict) else {}
                name = md.get("PayloadDisplayName", pid)
                org = md.get("PayloadOrganization", "")
                profiles.append("%s (%s%s)" % (name, pid, ", " + org if org else ""))
                # MVT's profile indicators are payload UUIDs; others name the identifier
                for val in (str(pid), str(md.get("PayloadUUID") or "")):
                    refs = ctx.iocs.match_exact("profile_id", val)
                    if refs:
                        self.f.add("IOS-IOC-PROFILE", ctx.ioc_severity(refs), C_IOC, "Configuration profile matches a known-bad identifier: %s" % val,
                                   "Profile %s; indicator source: %s." % (pid, "; ".join(refs)), subject=val, evidence=[ctx.ev(rel, 0, val)])
                if md.get("PayloadRemovalDisallowed") in (True, "true"):
                    self.f.add("IOS-PROFILE-LOCKED", "MEDIUM", C_SPY, "Configuration profile cannot be removed: %s" % sanitize(name, 80),
                               "Profile %s%s is marked as not removable by the user." % (pid, " from " + sanitize(org, 80) if org else ""),
                               subject=str(pid), evidence=[ctx.ev(rel, 0, str(pid))], attack=["T1629.001"])
            if profiles:
                self.f.add("IOS-PROFILES", "LOW", C_CONFIG, "%d configuration profile(s) installed" % len(profiles),
                           "Profiles can install certificates, VPNs, proxies, DNS and management. Installed: " + "; ".join(
                               sanitize(p, 160) for p in profiles[:20]), evidence=[ctx.ev(rel)],
                           recommendation="Check each profile in Settings > General > VPN & Device Management.")
            ctx.inventory["config_profiles"] = [sanitize(p, 200) for p in profiles]
            self.f.note("configuration profiles", "ok", "%d profiles listed" % len(profiles))
        else:
            self.f.note("configuration profiles", "missing", "profiles/config_profiles.txt not collected")
        # payload details from MVT's configuration profile module output, when present
        for d, _dirs, files in os.walk(ctx.p("mvt")):
            for fn in files:
                if fn != "configuration_profiles.json":
                    continue
                path = os.path.join(d, fn)
                relp = os.path.relpath(path, ctx.case)
                try:
                    with open(path, "rb") as fh:
                        recs = json.loads(fh.read(64 * MiB).decode("utf-8", "replace"))
                except (OSError, ValueError):
                    continue
                for r in recs if isinstance(recs, list) else []:
                    self._profile_payloads(r.get("plist", r) if isinstance(r, dict) else {}, relp)

    def _profile_payloads(self, pl: dict, rel: str) -> None:
        if not isinstance(pl, dict):
            return
        name = sanitize(pl.get("PayloadDisplayName", pl.get("PayloadIdentifier", "?")), 80)
        for key in ("PayloadUUID", "PayloadIdentifier"):
            val = pl.get(key)
            refs = self.ctx.iocs.match_exact("profile_id", val) if isinstance(val, str) else None
            if refs:
                self.f.add("IOS-IOC-PROFILE", self.ctx.ioc_severity(refs), C_IOC, "Configuration profile matches a known-bad identifier: %s" % val,
                           "Profile '%s' (%s %s); indicator source: %s." % (name, key, val, "; ".join(refs)), subject=val,
                           evidence=[self.ctx.ev(rel, 0, val)])
        content = pl.get("PayloadContent") if isinstance(pl.get("PayloadContent"), list) else []
        for p in content:
            if not isinstance(p, dict):
                continue
            ptype = str(p.get("PayloadType", ""))
            risk = PAYLOAD_RISK.get(ptype)
            if not risk:
                continue
            sev, cat, what, attack = risk
            extra = ""
            if ptype == "com.apple.proxy.http.global":
                extra = " (%s:%s%s)" % (p.get("ProxyServer", "?"), p.get("ProxyServerPort", "?"),
                                        ", PAC " + str(p.get("ProxyPACURL")) if p.get("ProxyPACURL") else "")
                for v in (p.get("ProxyServer"), p.get("ProxyPACURL")):
                    if v:
                        host = re.sub(r"(?i)^[a-z]+://", "", str(v)).split("/")[0].split(":")[0]
                        r = self.ctx.iocs.match_host(host) or self.ctx.iocs.match_ip(host)
                        if r:
                            self.f.add("IOS-IOC-PROXY", self.ctx.ioc_severity(r[1]), C_IOC, "Profile proxy points at a known-bad host",
                                       "%s; indicator source: %s." % (sanitize(v, 200), "; ".join(r[1])), evidence=[self.ctx.ev(rel)])
            elif ptype == "com.apple.mdm":
                extra = " (server %s)" % sanitize(p.get("ServerURL", "?"), 120)
            elif ptype == "com.apple.dnsSettings.managed":
                ds = p.get("DNSSettings", {}) if isinstance(p.get("DNSSettings"), dict) else {}
                extra = " (%s)" % sanitize(ds.get("ServerURL") or ds.get("ServerName") or "?", 120)
            self.f.add("IOS-PROFILE-PAYLOAD", sev, cat, "Profile '%s' %s" % (name, what), "Payload type %s%s." % (ptype, extra),
                       subject=name, evidence=[self.ctx.ev(rel, 0, ptype)], attack=attack)

    def check_provisioning(self) -> None:
        ctx = self.ctx
        d = ctx.p("profiles/mobileprovision")
        files = sorted(f for f in os.listdir(d) if f.endswith(".mobileprovision")) if os.path.isdir(d) else []
        if not files:
            self.f.note("provisioning profiles", "missing" if not ctx.has("profiles/provisioning_list.txt") else "partial",
                        "no provisioning profile files")
            return
        for fn in files:
            rel = "profiles/mobileprovision/" + fn
            try:
                with open(ctx.p(rel), "rb") as fh:
                    blob = fh.read(16 * MiB)
            except OSError:
                continue
            pl = _plist_from_mobileprovision(blob)
            if not pl:
                self.f.note("provisioning profiles", "partial", "%s unreadable" % rel)
                continue
            name = sanitize(pl.get("Name", fn), 100)
            team = sanitize(pl.get("TeamName", ""), 100)
            ents = pl.get("Entitlements", {}) if isinstance(pl.get("Entitlements"), dict) else {}
            app_id = sanitize(ents.get("application-identifier", ""), 200)
            certs = []
            for c in pl.get("DeveloperCertificates", []) or []:
                try:
                    certs.append(der.parse_certificate(bytes(c)).get("subject", ""))
                except (der.DerError, TypeError, ValueError):
                    pass
            created = pl.get("CreationDate")
            if isinstance(created, dt.datetime):
                ctx.event(created.replace(tzinfo=dt.timezone.utc) if created.tzinfo is None else created, "provisioning profile",
                          "profile created", name, "team %s, app id %s" % (team, app_id), rel)
            facts = "team '%s', app id %s, signer %s, created %s, expires %s" % (
                team, app_id or "?", "; ".join(sanitize(c, 120) for c in certs[:2]) or "?", pl.get("CreationDate", "?"),
                pl.get("ExpirationDate", "?"))
            if pl.get("ProvisionsAllDevices"):
                self.f.add("IOS-ENTERPRISE-PROFILE", "MEDIUM", C_SIDELOAD, "Enterprise distribution profile: %s" % name,
                           "Lets apps from this organization install on any iPhone without App Store review (abused by "
                           "spyware and 'signing services'); %s." % facts, subject=name, evidence=[ctx.ev(rel)])
            elif ents.get("get-task-allow"):
                self.f.add("IOS-DEV-PROFILE", "LOW", C_SIDELOAD, "Development provisioning profile: %s" % name,
                           "Development profile (debuggable apps) for %d device(s); %s." % (len(pl.get("ProvisionedDevices", []) or []), facts),
                           subject=name, evidence=[ctx.ev(rel)])
            else:
                self.f.add("IOS-ADHOC-PROFILE", "LOW", C_SIDELOAD, "Ad-hoc/other provisioning profile: %s" % name, facts,
                           subject=name, evidence=[ctx.ev(rel)])

    # ------------------------------------------------------------------ backup
    def _find_backup(self) -> None:
        ctx = self.ctx
        for base in ("backup_decrypted", "backup"):
            root = ctx.p(base)
            if not os.path.isdir(root):
                continue
            cands = []
            if os.path.isfile(os.path.join(root, "Manifest.db")):
                cands.append(root)
            for sub in sorted(os.listdir(root)):
                p = os.path.join(root, sub)
                if os.path.isdir(p) and not sub.startswith("partial_attempt_") and os.path.isfile(os.path.join(p, "Manifest.plist")):
                    cands.append(p)
            for c in cands:
                if self.backup_dir is None and os.path.isfile(os.path.join(c, "Manifest.plist")):
                    self.backup_dir = c
                if self.manifest_db is None and os.path.isfile(os.path.join(c, "Manifest.db")):
                    try:
                        with open(os.path.join(c, "Manifest.db"), "rb") as fh:
                            if fh.read(16) == b"SQLite format 3\x00":
                                self.manifest_db = c
                    except OSError:
                        pass

    def check_backup(self) -> None:
        ctx = self.ctx
        self._find_backup()
        if self.backup_dir is None:
            self.f.note("backup", "missing", "no backup with Manifest.plist")
        else:
            rel = os.path.relpath(os.path.join(self.backup_dir, "Manifest.plist"), ctx.case)
            try:
                with open(ctx.p(rel), "rb") as fh:
                    man = plistlib.loads(fh.read(64 * MiB))
            except Exception as e:
                man = {}
                self.f.note("backup", "partial", "Manifest.plist unreadable: %s" % sanitize(str(e), 200))
            if man.get("WasPasscodeSet") is False and not any(True for x in self.f.sorted() if x.rule == "IOS-NO-PASSCODE"):
                self.f.add("IOS-NO-PASSCODE", "MEDIUM", C_CONFIG, "No passcode was set when the backup was made",
                           evidence=[ctx.ev(rel, 0, "WasPasscodeSet: false")])
            apps = man.get("Applications", {}) if isinstance(man.get("Applications"), dict) else {}
            for bid in apps:
                if bid not in self.apps:
                    refs = ctx.iocs.match_exact("app_id", bid)
                    ctx.observe("app_id", bid, "app in backup manifest")
                    if refs:
                        self.f.add("IOS-IOC-APP", ctx.ioc_severity(refs), C_IOC, "Backed-up app matches a known-bad bundle ID: %s" % bid,
                                   "Indicator source: %s." % "; ".join(refs), subject=bid, evidence=[ctx.ev(rel, 0, bid)])
            self.f.note("backup", "ok", "backup at %s (%s, %d apps listed)" % (
                os.path.relpath(self.backup_dir, ctx.case), "encrypted" if man.get("IsEncrypted") else "not encrypted", len(apps)))
            ld = man.get("Date")
            if isinstance(ld, dt.datetime):
                ctx.event(ld if ld.tzinfo else ld.replace(tzinfo=dt.timezone.utc), "backup", "backup made", "device", "", rel)
        rel = "scans/interesting_paths.txt"
        if ctx.has(rel):
            hits = [(n, l) for n, l in iter_lines(ctx.p(rel), 16 * MiB) if l.strip()]
            jb = [(n, l) for n, l in hits if re.search(r"(?i)cydia|sileo|zebra|substrate|libhooker|frida|trollstore|palera1n|checkra1n|unc0ver|/var/jb", l)]
            if jb:
                self.f.add("IOS-JB-FILES", "HIGH", C_ROOT, "Jailbreak / tweak files in the backup (%d paths)" % len(jb),
                           "The backup contains files of jailbreak or hooking tools.", evidence=[ctx.ev(rel, n, l) for n, l in jb[:15]],
                           attack=["T1404"])
        if self.manifest_db:
            self._backup_profiles()
            self._backup_network_prefs()

    def _backup_query(self, sql: str, args: tuple = ()) -> List[Tuple[str, str, str]]:
        db = os.path.join(self.manifest_db, "Manifest.db")
        # as_uri() percent-encodes spaces, '?', '#' and '%' in the case path; immutable=1 keeps SQLite from
        # creating -wal/-shm files or taking locks next to the evidence.
        uri = pathlib.Path(db).resolve().as_uri() + "?mode=ro&immutable=1"
        con = sqlite3.connect(uri, uri=True)
        try:
            return [tuple(r) for r in con.execute(sql, args)]
        finally:
            con.close()

    def _backup_file(self, file_id: str) -> Optional[str]:
        if not re.match(r"^[0-9a-f]{40}$", file_id):
            return None
        p = os.path.join(self.manifest_db, file_id[:2], file_id)
        return p if os.path.isfile(p) else None

    def _backup_profiles(self) -> None:
        try:
            rows = self._backup_query(
                "SELECT fileID, domain, relativePath FROM Files WHERE domain LIKE '%configurationprofiles%' "
                "AND (relativePath LIKE '%.stub' OR relativePath LIKE '%ProfileTruth%' OR relativePath LIKE '%MCProfileEvents%')")
        except sqlite3.Error as e:
            self.f.note("backup profiles", "partial", "Manifest.db query failed: %s" % e)
            return
        for fid, dom, relpath in rows:
            p = self._backup_file(fid)
            if not p:
                continue
            try:
                with open(p, "rb") as fh:
                    pl = plistlib.loads(fh.read(16 * MiB))
            except Exception:
                continue
            rel = os.path.relpath(p, self.ctx.case) + " (%s)" % sanitize(relpath, 120)
            if relpath.endswith(".stub") and isinstance(pl, dict):
                self._profile_payloads(pl, rel)
                inst = pl.get("InstallDate")
                if isinstance(inst, dt.datetime):
                    self.ctx.event(inst if inst.tzinfo else inst.replace(tzinfo=dt.timezone.utc), "backup", "profile installed",
                                   sanitize(pl.get("PayloadDisplayName", relpath), 120), "", rel)

    def _backup_network_prefs(self) -> None:
        try:
            rows = self._backup_query(
                "SELECT fileID, domain, relativePath FROM Files WHERE relativePath LIKE '%SystemConfiguration/preferences.plist'")
        except sqlite3.Error:
            return
        for fid, dom, relpath in rows:
            p = self._backup_file(fid)
            if not p:
                continue
            try:
                with open(p, "rb") as fh:
                    pl = plistlib.loads(fh.read(16 * MiB))
            except Exception:
                continue
            rel = os.path.relpath(p, self.ctx.case) + " (%s)" % relpath
            found = []

            def walk(o, depth=0):
                if depth > 12:
                    return
                if isinstance(o, dict):
                    px = o.get("Proxies")
                    if isinstance(px, dict) and (px.get("HTTPEnable") in (1, True) or px.get("HTTPSEnable") in (1, True)
                                                 or px.get("ProxyAutoConfigEnable") in (1, True)):
                        found.append("%s:%s%s" % (px.get("HTTPProxy", px.get("HTTPSProxy", "?")), px.get("HTTPPort", px.get("HTTPSPort", "?")),
                                                  " PAC " + str(px.get("ProxyAutoConfigURLString")) if px.get("ProxyAutoConfigURLString") else ""))
                    for v in o.values():
                        walk(v, depth + 1)
                elif isinstance(o, list):
                    for v in o:
                        walk(v, depth + 1)
            walk(pl)
            if found:
                self.f.add("IOS-PROXY", "HIGH", C_MITM, "Network proxy configured (%s)" % sanitize(found[0], 120),
                           "Network settings route web traffic through a proxy: %s." % "; ".join(sanitize(x, 160) for x in uniq(found)[:5]),
                           evidence=[self.ctx.ev(rel)], attack=["T1638"])

    # ------------------------------------------------------------------ crash logs, syslog, sysdiagnose
    def _note_proc(self, name: str, where: str, line: int) -> None:
        if not name:
            return
        lst = self.process_names.setdefault(name, [])
        if len(lst) < 5:
            lst.append((where, line))

    def check_crash_logs(self) -> None:
        ctx = self.ctx
        root = ctx.p("crash")
        if not os.path.isdir(root):
            self.f.note("crash logs", "missing", "no crash/ folder")
            return
        n = 0
        odd = []
        jb = []
        for path in walk_files(root, max_files=100000):
            if not path.endswith((".ips", ".crash", ".synced", ".log", ".txt", ".plist")):
                continue
            rel = os.path.relpath(path, ctx.case)
            try:
                with open(path, "rb") as fh:
                    raw = fh.read(32 * MiB).decode("utf-8", "replace")
            except OSError:
                continue
            n += 1
            self._parse_crash_text(raw, rel, odd, jb)
        self.f.note("crash logs", "ok" if n else "partial", "%d crash/diagnostic files read" % n)
        self._report_paths(odd, jb, "crash and diagnostic logs")

    def _parse_crash_text(self, raw: str, rel: str, odd: list, jb: list) -> None:
        head, _, body = raw.partition("\n")
        hdr = None
        try:
            hdr = json.loads(head)
        except ValueError:
            hdr = None
        js = None
        if body.lstrip().startswith("{"):
            try:
                js = json.loads(body)
            except ValueError:
                js = None
        names = []
        paths = []
        when = None
        if isinstance(hdr, dict):
            names += [str(hdr.get(k)) for k in ("app_name", "name", "procName") if hdr.get(k)]
            ts = hdr.get("timestamp")
            if isinstance(ts, str):
                m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)? ([+-]\d{4})", ts)
                if m:
                    try:
                        when = dt.datetime.strptime(m.group(1) + m.group(2), "%Y-%m-%d %H:%M:%S%z")
                    except ValueError:
                        when = None
        if isinstance(js, dict):
            for k in ("procName", "procPath", "parentProc", "responsibleProc", "coalitionName"):
                v = js.get(k)
                if isinstance(v, str):
                    (paths if k == "procPath" else names).append(v)
            for p in js.get("processes", []) if isinstance(js.get("processes"), list) else []:
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    names.append(p["name"])
        for m in re.finditer(r"(?m)^(?:Path|Process):\s+(\S.*)$", raw[:200000]):
            v = m.group(1).strip()
            (paths if v.startswith("/") else names).append(re.sub(r"\s*\[\d+\]$", "", v))
        for nm in names:
            self._note_proc(os.path.basename(nm), rel, 0)
            if JB_PROC.search(nm):
                jb.append((rel, nm))
        for p in paths:
            self._note_proc(os.path.basename(p), rel, 0)
            if _nonstandard_path(p):
                odd.append((rel, p))
            if JB_PROC.search(p):
                jb.append((rel, p))
        if when is not None and names:
            kind = "jetsam event" if "JetsamEvent" in rel else "crash/diagnostic report"
            self.ctx.event(when, "crash logs", kind, names[0], os.path.basename(rel), rel)

    def _report_paths(self, odd: list, jb: list, where: str) -> None:
        ctx = self.ctx
        if odd:
            uniq_paths = uniq(p for _, p in odd)
            self.f.add("IOS-ODD-PROCPATH", "HIGH", C_BACKDOOR, "Processes ran from unusual locations (%s)" % where,
                       "iOS programs run from /System, /usr, /Applications or app bundles. Seen elsewhere: %s. Commercial spyware "
                       "(e.g. Pegasus) has run from such paths." % ", ".join(sanitize(p, 120) for p in uniq_paths[:8]),
                       evidence=[ctx.ev(r, 0, p) for r, p in odd[:15]], attack=["T1655.001"])
        if jb:
            self.f.add("IOS-JB-PROC", "HIGH", C_ROOT, "Jailbreak or instrumentation processes seen (%s)" % where,
                       ", ".join(uniq(sanitize(p, 100) for _, p in jb)[:10]), evidence=[ctx.ev(r, 0, p) for r, p in jb[:15]],
                       attack=["T1404"])

    def check_syslog(self) -> None:
        ctx = self.ctx
        rel = "syslog/syslog_live.txt"
        if not ctx.has(rel):
            self.f.note("syslog", "missing", "no live syslog")
            return
        jb = []
        rx = re.compile(r"^\w{3}\s+\d+\s+\d\d:\d\d:\d\d\s+\S+\s+([^\[(]+?)(?:\([^)]*\))?\[\d+\]")
        for n, line in iter_lines(ctx.p(rel), 256 * MiB):
            m = rx.match(line)
            if m:
                self._note_proc(m.group(1).strip(), rel, n)
            if JB_LOG.search(line) and len(jb) < 30:
                jb.append((n, line))
        if jb:
            self.f.add("IOS-JB-LOG", "HIGH", C_ROOT, "Jailbreak / tweak injection traces in the live syslog",
                       "%d matching lines (first shown)." % len(jb), evidence=[ctx.ev(rel, n, l) for n, l in jb[:10]], attack=["T1404"])
        self.f.note("syslog", "ok", "live syslog scanned (%d distinct process names)" % len(self.process_names))

    def check_sysdiagnose(self) -> None:
        ctx = self.ctx
        d = ctx.p("sysdiagnose")
        archives = [os.path.join(d, f) for f in sorted(os.listdir(d))] if os.path.isdir(d) else []
        archives = [a for a in archives if a.endswith((".tar.gz", ".tgz", ".tar")) and os.path.isfile(a)]
        if not archives:
            self.f.note("sysdiagnose", "missing", "no sysdiagnose archive")
            return
        for arc in archives[:2]:
            self._scan_sysdiagnose(arc)

    def _scan_sysdiagnose(self, arc: str) -> None:
        ctx = self.ctx
        rel_arc = os.path.relpath(arc, ctx.case)
        odd, jb = [], []
        shutdown_odd = []
        members = 0
        sweeper = ctx.opts.get("sweeper")
        try:
            tf = tarfile.open(arc, "r|*")
        except (tarfile.TarError, OSError) as e:
            self.f.note("sysdiagnose", "partial", "%s unreadable: %s" % (rel_arc, e))
            return
        try:
            for m in tf:
                if not m.isfile():
                    continue
                members += 1
                name = m.name
                base = os.path.basename(name)
                where = "%s!%s" % (rel_arc, name)
                want = (base == "shutdown.log" or base == "ps.txt" or base.startswith("mobile_installation.log")
                        or name.endswith((".ips", ".crash")) or base == "ps_thread.txt")
                text_like = base.endswith((".txt", ".log", ".ips", ".crash", ".plist", ".json", ".csv")) or "." not in base
                if not want and not (sweeper is not None and text_like and m.size < 256 * MiB):
                    continue
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                data = fh.read(min(m.size, 256 * MiB))
                if sweeper is not None and text_like:
                    import io
                    sweeper.scan_stream(io.BytesIO(data), where, binary_strings=data[:4] == b"bpli")
                if not want:
                    continue
                text = data.decode("utf-8", "replace")
                if base == "shutdown.log":
                    for n, line in enumerate(text.splitlines(), 1):
                        mm = re.search(r"remaining client pid: (\d+) \((/[^)]*)\)", line)
                        if mm:
                            self._note_proc(os.path.basename(mm.group(2)), where, n)
                            if _nonstandard_path(mm.group(2)):
                                shutdown_odd.append((where, n, mm.group(2)))
                        ms = re.search(r"SIGTERM: \[(\d{9,})\]", line)
                        if ms:
                            try:
                                t = dt.datetime.fromtimestamp(int(ms.group(1)), dt.timezone.utc)
                                ctx.event(t, "shutdown.log", "reboot/shutdown", "device", "", where, n)
                            except (ValueError, OverflowError, OSError):
                                pass
                elif base in ("ps.txt", "ps_thread.txt"):
                    for n, line in enumerate(text.splitlines(), 1):
                        mm = re.search(r"\s(/\S+)", line)
                        if mm and not line.lstrip().startswith("USER"):
                            p = mm.group(1)
                            self._note_proc(os.path.basename(p), where, n)
                            if _nonstandard_path(p):
                                odd.append((where, p))
                            if JB_PROC.search(p):
                                jb.append((where, p))
                elif base.startswith("mobile_installation.log"):
                    for n, line in enumerate(text.splitlines(), 1):
                        mm = re.search(r"(?:Made container live for|Installing <MIInstallableBundle ID=|Uninstalling identifier) ?([A-Za-z0-9._-]+)", line)
                        if mm:
                            bid = mm.group(1)
                            ts = re.match(r"^\w{3} (\w{3})\s+(\d+) (\d\d:\d\d:\d\d) (\d{4})", line)
                            when = None
                            if ts:
                                try:
                                    when = dt.datetime.strptime("%s %s %s %s" % (ts.group(1), ts.group(2), ts.group(3), ts.group(4)),
                                                                "%b %d %H:%M:%S %Y")
                                except ValueError:
                                    when = None
                            kind = "app uninstalled" if "Uninstalling" in line else "app installed/updated"
                            if when:
                                ctx.event(when, "mobile_installation.log", kind, bid, "", where, n)
                            if bid in JAILBREAK_BUNDLES:
                                jb.append((where, "%s (%s)" % (bid, JAILBREAK_BUNDLES[bid])))
                            refs = ctx.iocs.match_exact("app_id", bid)
                            if refs:
                                self.f.add("IOS-IOC-APP-HISTORY", ctx.ioc_severity(refs), C_IOC,
                                           "Known-bad app in the installation history: %s" % bid,
                                           "Indicator source: %s." % "; ".join(refs), subject=bid, evidence=[Evidence(where, n, line)])
                else:
                    self._parse_crash_text(text, where, odd, jb)
        except (tarfile.TarError, OSError, EOFError) as e:
            self.f.note("sysdiagnose", "partial", "%s: read stopped early: %s" % (rel_arc, e))
        finally:
            tf.close()
        if shutdown_odd:
            self.f.add("IOS-SHUTDOWN-LOG", "HIGH", C_BACKDOOR, "shutdown.log: processes from unusual paths delayed a reboot",
                       "Processes still running at shutdown from non-system locations (the 'iShutdown' method for spotting "
                       "Pegasus-style implants): %s." % ", ".join(uniq(sanitize(p, 120) for _, _, p in shutdown_odd)[:8]),
                       evidence=[Evidence(w, n, p) for w, n, p in shutdown_odd[:15]], attack=["T1655.001"])
        self._report_paths(odd, jb, "sysdiagnose")
        self.f.note("sysdiagnose", "ok", "%s: %d files read" % (rel_arc, members))

    def check_process_iocs(self) -> None:
        ctx = self.ctx
        for name, where in self.process_names.items():
            ctx.observe("process", name, "process name in logs")
            refs = ctx.iocs.match_exact("process", name)
            if refs:
                self.f.add("IOS-IOC-PROCESS", ctx.ioc_severity(refs), C_IOC, "Process name matches a known-bad indicator: %s" % name,
                           "Indicator source: %s." % "; ".join(refs), subject=name, evidence=[Evidence(w, n, name) for w, n in where[:5]])

    def check_mvt(self) -> None:
        check_mvt_outputs(self.ctx, "mvt")
