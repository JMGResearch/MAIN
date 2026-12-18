#!/usr/bin/env python3
"""
build_extra_iocs.py - turn non-STIX mobile IOC sources into STIX2 files that MVT loads.

Inputs
  --zimperium DIR    a local clone of github.com/Zimperium/IOC (CSV/TXT files, no STIX)
  --manual FILE      manual_sources.json (indicators read from reports: Lookout, NCSC, ...).
                     Each source: id, campaign, tier, url (the report's address) and indicator
                     lists sha1, sha256, md5, ip, domain, urls, app_id, file_path. Read strictly:
                     duplicate keys or malformed entries stop the build.
  --mvt-ioc-dir DIR  optional: MVT's downloaded *.stix2 files, used to skip values MVT already has

Outputs (in --out)
  nation_state_spyware.stix2       named-actor / government-advisory sets
  rat_trojan_stealer.stix2         RATs, spyware, stealers
  banking_fraud_phishing.stix2     banking trojans, fraud, phishing, adware
  optional/watchlist_package_names.stix2   OPT-IN: package names that also match real apps
  optional/bulk_otp_stealer.stix2          OPT-IN: ~106k sample hashes, adds ~45 s to each MVT load
  build_report.txt                 counts, duplicates, every rejected value and why
  reference_only.txt               values deliberately not converted

Only values MVT's STIX parser can match are written. MVT splits each pattern on '=',
so one indicator = one comparison, and a value containing '=' would break loading.
Everything read is treated as untrusted text: it is parsed, never executed.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import json
import re
import subprocess
import sys
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

try:
    from tld import get_tld  # installed together with MVT
except ImportError:  # pragma: no cover
    get_tld = None

NS = uuid.UUID("5d0c6c7e-7a41-5a53-9a39-3f2b9a8f0c11")  # fixed, so reruns give the same ids
REPO_URL = "https://github.com/Zimperium/IOC"

# --- grouping of Zimperium folders (the grouping is mine, not Zimperium's) -----------
NATION = {
    "2025-01-DoNot": "Folder name says DoNot; attribution is Zimperium's.",
    "2025-08-Lazarus": "Folder name says Lazarus; attribution is Zimperium's.",
    "2026-10-CorunaDarkSword": "iOS exploit kits Coruna and DarkSword (MVT already has other sets for these).",
}
RAT = {
    "2024-07-OTP-Stealer", "2024-10-FakeCall", "2024-10-Necro.N", "2025-02-FatBoyPanel",
    "2025-04-BTMOB-RAT", "2025-07-SarangTrap", "2025-08-InfoStealers", "2025-10-ClayRat",
    "2025-12-ClayRatv3", "2025-12-DroidLock", "2026-01-ArsinkRAT", "2026-03-Oblivion-RAT",
    "2026-03-TaxiSpyRat", "2026-06-Rokarolla", "2026-07-RedWing", "2026-09-MantaxOtax",
    "2026-09-RatHat", "2026-11-ArticRAT",
}
# everything else under the repo goes to banking_fraud_phishing

# (folder, file) -> handling
SKIP = {
    ("2025-07-Konfety", "mimicked-packages.csv"): "legitimate apps that Konfety copies; flagging them would flag the real apps",
    ("2026-10-CorunaDarkSword", "native_module_inventory.csv"): "capability table, no indicators",
}
PACKAGE_FILES = {("2024-10-FakeCall", "package-names.csv")}
COLUMNS = {  # only these columns hold indicators
    ("2026-10-CorunaDarkSword", "loader_delivery_paths.csv"): ["site", "collector"],  # ip_lookup is a benign service
    ("2026-10-CorunaDarkSword", "lure_websites.csv"): ["website", "collector"],
    ("2026-10-CorunaDarkSword", "native_payloads.csv"): ["sha256"],
}
NET_TYPES_OK = {"domain", "url", "ip", "host_port"}  # network_indicators.csv; skips cert_subject, uri_path
BULK = {("2024-07-OTP-Stealer", "apks.csv")}  # md5, sha256, pkgname rows, ~107k

# Hosts that many unrelated sites share. They are never added as a domain indicator.
SHARED_HOSTS = {
    "github.com", "www.github.com", "raw.githubusercontent.com", "gist.github.com", "githubusercontent.com",
    "github.io", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com", "mediafire.com",
    "www.mediafire.com", "drive.google.com", "docs.google.com", "google.com", "www.google.com",
    "play.google.com", "youtube.com", "www.youtube.com", "youtu.be", "t.me", "telegram.org", "telegram.me",
    "facebook.com", "x.com", "twitter.com", "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "amazonaws.com",
    "s3.amazonaws.com", "workers.dev", "pages.dev", "web.app", "firebaseapp.com", "firebasedatabase.app",
    "herokuapp.com", "vercel.app", "netlify.app", "blogspot.com", "weebly.com", "wixsite.com", "sites.google.com",
    "discord.com", "cdn.discordapp.com", "pastebin.com", "ipfs.io", "icanhazip.com", "ipv4.icanhazip.com",
    # service APIs that legitimate apps call too (a specific URL path on them is still accepted)
    "api.telegram.org", "core.telegram.org", "web.telegram.org", "discordapp.com", "api.ipify.org", "ipinfo.io",
    "ip-api.com", "checkip.amazonaws.com", "ifconfig.me",
}
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]

# Mainstream apps whose real package id appears in NCSC Appendix B. A hit would only mean
# "the real app is installed", so they are not put in the watchlist file.
WELL_KNOWN_APPS = {
    "com.whatsapp", "org.thoughtcrime.securesms", "com.skype.raider", "com.truecaller", "com.adobe.reader",
    "com.netflix.Speedtest", "com.touchtype.swiftkey", "com.camerasideas.instashot", "com.kmplayer",
    "com.nexstreaming.app.kinemasterfree", "com.windyty.android", "com.transferwise.android",
    "com.rebelvox.voxer", "org.thunderdog.challegram", "com.mobisystems.mobiscanner", "com.snaptube.premium",
    "com.alphainventor.filemanager", "com.apkpure.aegon", "com.kvadgroup.photostudio", "gogolook.callgogolook2",
    "us.ultrasurf.mobile.ultrasurf", "dentex.youtube.downloader", "com.mallocprivacy.antistalkerfree",
    "im.zom.messenger", "com.guidedways.iQuran", "com.arashpayan.prayerbook",
}

HEX = re.compile(r"^[0-9a-f]+$")
IPV4 = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$")
HOST = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
PKG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}
PATTERN_KEY = {
    "sha256": "file:hashes.'SHA-256'", "sha1": "file:hashes.'SHA-1'", "md5": "file:hashes.MD5",
    "domain": "domain-name:value", "ip": "ipv4-addr:value", "url": "url:value", "app_id": "app:id",
    "file_path": "file:path",
}


def refang(s: str) -> str:
    s = s.strip().strip("\"'").strip()
    s = re.sub(r"(?i)^hxxp", "http", s)
    for a, b in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://")):
        s = s.replace(a, b)
    return s


def valid_host(h: str) -> bool:
    if not HOST.match(h):
        return False
    if get_tld is not None:
        return get_tld(h, fix_protocol=True, fail_silently=True) is not None
    return bool(re.search(r"\.[a-z]{2,24}$", h))


class Rejects:
    def __init__(self):
        self.items = defaultdict(list)

    def add(self, reason, source, value):
        self.items[reason].append((source, value))


def ip_ok(ip: str, rejects: Rejects, src: str):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        rejects.add("invalid IP address", src, ip)
        return None
    if not a.is_global:
        rejects.add("private/reserved IP address (not routable on the internet)", src, ip)
        return None
    if any(a in n for n in CLOUDFLARE):
        rejects.add("Cloudflare address (shared by unrelated sites)", src, ip)
        return None
    return str(a)


def classify(raw: str, src: str, rejects: Rejects, package: bool = False):
    """Return a list of (kind, value) for one cell, or [] when it is not an indicator."""
    s = refang(raw)
    if not s:
        return []
    low = s.lower()
    if package:
        if PKG.match(s):
            return [("app_id", s)]
        rejects.add("not a package name", src, s)
        return []
    if HEX.match(low) and len(low) in HASH_KIND:
        return [(HASH_KIND[len(low)], low)]
    m = IPV4.match(s)
    if m:
        ip = ip_ok(m.group(1), rejects, src)
        return [("ip", ip)] if ip else []
    if re.match(r"(?i)^https?://", s):
        return classify_url(s, src, rejects)
    m = re.match(r"^([A-Za-z0-9_.-]+\.[A-Za-z0-9-]{2,63})(?::\d{1,5})?(/.*)?$", s)
    if m and valid_host(m.group(1).lower()):
        host = m.group(1).lower()
        if host.startswith("www.") and valid_host(host[4:]):
            host = host[4:]  # MVT drops a leading www. from the URL it tests, so an IOC with it never matches
        if host in SHARED_HOSTS:
            rejects.add("shared hosting/service domain (would match unrelated traffic)", src, s)
            return []
        return [("domain", host)]
    return []


def classify_url(s: str, src: str, rejects: Rejects):
    out = []
    try:
        sp = urlsplit(s)
        host = (sp.hostname or "").lower()
    except ValueError:
        rejects.add("unparsable URL", src, s)
        return []
    if not host:
        rejects.add("URL without host", src, s)
        return []
    if IPV4.match(host):
        ip = ip_ok(host, rejects, src)
        if ip:
            out.append(("ip", ip))
    elif valid_host(host):
        dom = host[4:] if host.startswith("www.") and valid_host(host[4:]) else host
        if dom in SHARED_HOSTS or host in SHARED_HOSTS:
            pass  # only the full URL can be used
        else:
            out.append(("domain", dom))
    else:
        rejects.add("host is not a valid domain", src, s)
        return []
    if sp.path not in ("", "/") or sp.query:
        url = f"{sp.scheme.lower()}://{sp.netloc.lower()}{sp.path}" + (f"?{sp.query}" if sp.query else "")
        if any(c in url for c in "='\\ ") or "[" in url or "]" in url:
            rejects.add("URL contains '=' or a quote/space; MVT cannot load it from a pattern", src, s)
        else:
            out.append(("url", url))
    elif host in SHARED_HOSTS:
        rejects.add("shared hosting/service domain without a specific path", src, s)
    return out


def load_mvt_index(folder: Path):
    have = defaultdict(set)
    if not folder or not folder.is_dir():
        return have
    key_to_kind = {
        "domain-name:value": "domain", "ipv4-addr:value": "ip", "url:value": "url", "app:id": "app_id",
        "file:path": "file_path",
        "file:hashes.sha256": "sha256", "file:hashes.sha1": "sha1", "file:hashes.md5": "md5",
    }
    rx = re.compile(r"^\[\s*([^=]+?)\s*=\s*'(.*)'\s*\]$")
    for f in sorted(folder.glob("*.stix2")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for o in data.get("objects", []):
            if o.get("type") != "indicator":
                continue
            m = rx.match(o.get("pattern", ""))
            if not m:
                continue
            key = m.group(1).replace("'", "").replace("-", "").lower()
            kind = key_to_kind.get(key)
            if kind:
                v = m.group(2).strip()
                have[kind].add(v.lower() if kind not in ("url", "app_id", "file_path") else v)
    return have


class Builder:
    def __init__(self, ts: str, mvt_have, rejects: Rejects):
        self.ts = ts
        self.mvt = mvt_have
        self.rejects = rejects
        self.camp = {}  # (tier, campaign) -> dict(desc, refs)
        self.rows = defaultdict(list)  # tier -> list[(campaign, kind, value, note)]
        self.seen = {}  # (kind, value) -> campaign that owns it
        self.stats = defaultdict(Counter)  # campaign -> counter
        self.dups_mvt = Counter()
        self.dups_here = Counter()

    def campaign(self, tier, name, desc, refs):
        self.camp.setdefault((tier, name), {"desc": desc, "refs": refs})

    def add(self, tier, campaign, kind, value, note):
        if kind in ("md5", "sha1", "sha256", "domain"):
            value = value.lower()
        if value in self.mvt.get(kind, ()):
            self.dups_mvt[campaign] += 1
            return
        if (kind, value) in self.seen:
            self.dups_here[campaign] += 1
            return
        self.seen[(kind, value)] = campaign
        self.rows[tier].append((campaign, kind, value, note))
        self.stats[campaign][kind] += 1

    def bundle(self, tier):
        objs, malware_ids = [], {}
        for (t, name), meta in self.camp.items():
            if t != tier:
                continue
            mid = f"malware--{uuid.uuid5(NS, 'malware:' + name)}"
            malware_ids[name] = mid
            m = {"type": "malware", "spec_version": "2.1", "id": mid, "created": self.ts, "modified": self.ts,
                 "name": name, "is_family": True, "description": meta["desc"]}
            if meta["refs"]:
                m["external_references"] = meta["refs"]
            objs.append(m)
        for campaign, kind, value, note in self.rows[tier]:
            iid = f"indicator--{uuid.uuid5(NS, kind + ':' + value)}"
            objs.append({
                "type": "indicator", "spec_version": "2.1", "id": iid, "created": self.ts, "modified": self.ts,
                "name": campaign, "description": note, "indicator_types": ["malicious-activity"],
                "pattern": f"[{PATTERN_KEY[kind]} = '{value}']", "pattern_type": "stix", "valid_from": self.ts,
            })
            if tier != "bulk":  # MVT scans relationships once per indicator; a 100k set would take hours
                objs.append({
                    "type": "relationship", "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid5(NS, iid + malware_ids[campaign])}",
                    "created": self.ts, "modified": self.ts, "relationship_type": "indicates",
                    "source_ref": iid, "target_ref": malware_ids[campaign],
                })
        if tier == "bulk":  # malware objects are useless without relationships
            objs = [o for o in objs if o["type"] != "malware"]
        return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, 'bundle:' + tier + self.ts)}", "objects": objs}


def git_head(repo: Path):
    try:
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=20).stdout.strip()
        day = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%cI"], capture_output=True, text=True, timeout=20).stdout.strip()
        return sha or "unknown", day or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown", "unknown"


def process_zimperium(repo: Path, b: Builder, rejects: Rejects):
    sha, day = git_head(repo)
    for folder in sorted(p for p in repo.iterdir() if p.is_dir() and not p.name.startswith(".")):
        name = folder.name
        if name in NATION:
            tier, extra = "nation_state", NATION[name]
        elif name in RAT:
            tier, extra = "rat", "Grouped as RAT/spyware/stealer by folder name."
        else:
            tier, extra = "banking", "Grouped as banking/fraud/phishing by folder name."
        camp = f"Zimperium zLabs {name}"
        desc = (f"Source: Zimperium/IOC folder {name}, repo commit {sha} ({day}). {extra} "
                "Converted from CSV/TXT by build_extra_iocs.py; Zimperium publishes no STIX2.")
        refs = [{"source_name": "Zimperium/IOC", "url": f"{REPO_URL}/tree/main/{name}"}]
        for f in sorted(folder.rglob("*")):
            if not f.is_file() or f.suffix.lower() not in (".csv", ".txt"):
                continue
            key = (name, f.name)
            src = f"{name}/{f.name}"
            if key in SKIP:
                rejects.add("file skipped: " + SKIP[key], src, f"({f.name})")
                continue
            t = "bulk" if key in BULK else tier
            b.campaign(t, camp, desc, refs)
            note = f"Zimperium/IOC {src}"
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if key in BULK:
                rows = csv.DictReader(text.splitlines(), delimiter="\t")
                for r in rows:
                    for kind, v in classify(r.get("sha256") or "", src, rejects):
                        b.add(t, camp, kind, v, note)
                continue
            if key in COLUMNS or f.name == "network_indicators.csv":
                rows = csv.DictReader(text.splitlines())
                cols = COLUMNS.get(key, ["indicator"])
                for r in rows:
                    # csv.DictReader fills a short row's missing fields with None, so "or" guards each read
                    rtype = (r.get("type") or "").strip()
                    if f.name == "network_indicators.csv" and rtype not in NET_TYPES_OK:
                        if rtype:
                            rejects.add("network_indicators type not usable by MVT: " + rtype, src, r.get("indicator") or "")
                        continue
                    for c in cols:
                        for kind, v in classify(r.get(c) or "", src, rejects):
                            b.add(t, camp, kind, v, note)
                continue
            pkg = key in PACKAGE_FILES
            for line in text.splitlines():
                whole = classify(line.rstrip("\r\n"), src, rejects, package=pkg)
                if whole:  # the line is one indicator; do not also split it
                    for kind, v in whole:
                        b.add(t, camp, kind, v, note)
                    continue
                if pkg or not any(c in line for c in "\t,;"):
                    continue
                for part in re.split(r"[\t,;]", line.rstrip("\r\n")):
                    for kind, v in classify(part, src, rejects):
                        b.add(t, camp, kind, v, note)


TIERS = {"nation_state", "rat", "banking", "watchlist", "bulk"}
# Indicator lists a manual source may carry. "url" is the report's own address (a string);
# indicator URLs go in "urls". (An earlier manual_sources.json used "url" twice in one entry:
# JSON keeps the last value, so the report address was silently replaced by the indicator list.)
MANUAL_KINDS = ("sha1", "sha256", "md5", "ip", "domain", "urls", "app_id", "file_path")


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r} in one JSON object; the first value would be lost")
        out[k] = v
    return out


def load_manual(path: Path) -> dict:
    """Read manual_sources.json strictly: duplicate keys and malformed entries are errors."""
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    problems = []
    ids = set()
    for n, s in enumerate(data.get("sources", [])):
        where = f"sources[{n}] ({s.get('id', '?')})"
        for key in ("id", "campaign", "tier", "url"):
            if not isinstance(s.get(key), str) or not s.get(key):
                problems.append(f"{where}: '{key}' must be a non-empty string")
        if s.get("tier") not in TIERS:
            problems.append(f"{where}: unknown tier {s.get('tier')!r} (expected one of {sorted(TIERS)})")
        if s.get("id") in ids:
            problems.append(f"{where}: id used twice")
        ids.add(s.get("id"))
        if isinstance(s.get("url"), str) and not re.match(r"^https?://", s["url"]):
            problems.append(f"{where}: 'url' (the report address) must start with http:// or https://")
        for key in MANUAL_KINDS:
            v = s.get(key, [])
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                problems.append(f"{where}: '{key}' must be a list of strings")
    if problems:
        raise ValueError("manual sources file is not valid:\n  " + "\n  ".join(problems))
    return data


def process_manual(path: Path, b: Builder, rejects: Rejects, ref_out: list):
    data = load_manual(path)
    for s in data["sources"]:
        tier = s["tier"]
        desc = (f"Source: {s['url']} (published {s.get('published', 'n/a')}). {s.get('attribution', '')} "
                f"{s.get('note', '')} Entered by hand into manual_sources.json; read twice with agreeing results.").strip()
        refs = [{"source_name": s["id"], "url": s["url"]}]
        if s.get("pdf"):
            refs.append({"source_name": s["id"] + "-pdf", "url": s["pdf"]})
        camp = s["campaign"]
        b.campaign(tier, camp, desc, refs)
        note = f"{camp}: {s['url']}"
        for kind_key in MANUAL_KINDS:
            for raw in s.get(kind_key, []):
                if kind_key == "file_path":
                    # a device path, kept case-sensitive; MVT splits patterns on '=', so those, quotes,
                    # whitespace and printf-style placeholders cannot be loaded or matched literally
                    if not raw.startswith("/") or re.search(r"[='\"\s%]", raw):
                        rejects.add("file path MVT cannot load or match literally", s["id"], raw)
                        continue
                    res = [("file_path", raw)]
                elif kind_key == "app_id":
                    if raw in WELL_KNOWN_APPS:
                        rejects.add("mainstream app id left out of the watchlist", s["id"], raw)
                        continue
                    res = [("app_id", raw)]
                else:
                    res = classify(raw, s["id"], rejects)
                    # A value must be what its list says it is: a typo in a "sha1" list must not
                    # quietly become a domain indicator. A URL also yields its host as a domain.
                    allowed = {"urls": {"url", "domain", "ip"}}.get(kind_key, {kind_key})
                    wrong = [k for k, _ in res if k not in allowed]
                    if wrong or (raw.strip() and not res and kind_key != "urls"):
                        rejects.add(f"value in the '{kind_key}' list is not a valid {kind_key} indicator", s["id"], raw)
                        continue
                for kind, v in res:
                    b.add(tier, camp, kind, v, note)
    ref_out.append("Values read from reports but not converted to STIX2 (MVT cannot match them):")
    ref_out.append(json.dumps(data.get("reference_only", {}), indent=2))


def write_report(path: Path, b: Builder, rejects: Rejects, files: dict, args, sha, day, removed=()):
    L = []
    L.append("build_extra_iocs report")
    L.append(f"built:       {b.ts}")
    L.append(f"zimperium:   {Path(args.zimperium).name if args.zimperium else 'not used'}  commit {sha}  ({day})")
    L.append(f"mvt index:   {Path(args.mvt_ioc_dir).name if args.mvt_ioc_dir else 'not used'}  (values already there are skipped)")
    L.append("")
    L.append("OUTPUT FILES (indicators by kind)")
    for fn, tier in files.items():
        c = Counter(k for _, k, _, _ in b.rows[tier])
        L.append(f"  {fn:34s} total={sum(c.values()):7d}  " + "  ".join(f"{k}={v}" for k, v in sorted(c.items()))
                 + ("" if c else "(not written)"))
    for fn in removed:
        L.append(f"  removed {fn}: left over from an earlier build; this build has no data for it")
    L.append("")
    L.append("PER CAMPAIGN (added, skipped as already in MVT index, skipped as duplicate of another set here)")
    for camp in sorted(set(c for c, *_ in sum(b.rows.values(), []))):
        c = b.stats[camp]
        L.append(f"  {camp:62s} added={sum(c.values()):6d}  mvt_dup={b.dups_mvt[camp]:5d}  dup_here={b.dups_here[camp]:5d}")
    L.append("")
    L.append("REJECTED / NOT CONVERTED (reason: count, first 5 examples)")
    for reason, items in sorted(rejects.items.items()):
        L.append(f"  {reason}: {len(items)}")
        for src, val in items[:5]:
            L.append(f"      {src}: {val[:150]}")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zimperium", help="local clone of Zimperium/IOC")
    ap.add_argument("--manual", help="manual_sources.json")
    ap.add_argument("--mvt-ioc-dir", help="folder with MVT's downloaded *.stix2 files (to skip duplicates)")
    ap.add_argument("--out", required=True, help="output folder (created if missing)")
    ap.add_argument("--timestamp", help="fixed STIX timestamp (YYYY-MM-DDTHH:MM:SS.000Z) for reproducible output")
    args = ap.parse_args()
    if not args.zimperium and not args.manual:
        ap.error("give --zimperium and/or --manual")
    ts = args.timestamp or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    rejects = Rejects()
    have = load_mvt_index(Path(args.mvt_ioc_dir)) if args.mvt_ioc_dir else defaultdict(set)
    b = Builder(ts, have, rejects)
    sha = day = "n/a"
    if args.zimperium:
        repo = Path(args.zimperium)
        sha, day = git_head(repo)
        process_zimperium(repo, b, rejects)
    ref = []
    if args.manual:
        process_manual(Path(args.manual), b, rejects, ref)

    # Top-level files are the default set (--ioc-dir reads only these). The opt-in files go
    # in optional/ so a directory load never pulls them in by accident.
    files = {
        "nation_state_spyware.stix2": "nation_state",
        "rat_trojan_stealer.stix2": "rat",
        "banking_fraud_phishing.stix2": "banking",
        "optional/watchlist_package_names.stix2": "watchlist",
        "optional/bulk_otp_stealer.stix2": "bulk",
    }
    (out / "optional").mkdir(exist_ok=True)
    # An output this build has no data for is removed if an earlier build left one: otherwise
    # --ioc-dir would keep loading stale indicators that build_report.txt no longer accounts for.
    removed = []
    for fn, tier in files.items():
        if not b.rows[tier]:
            if (out / fn).is_file():
                (out / fn).unlink()
                removed.append(fn)
            continue
        (out / fn).write_text(json.dumps(b.bundle(tier), separators=(",", ":")), encoding="utf-8")
    if ref:
        (out / "reference_only.txt").write_text("\n".join(ref) + "\n", encoding="utf-8")
    elif (out / "reference_only.txt").is_file():
        (out / "reference_only.txt").unlink()
        removed.append("reference_only.txt")
    for fn in removed:
        print(f"removed {out / fn} (left over from an earlier build; no data for it in this one)", file=sys.stderr)
    write_report(out / "build_report.txt", b, rejects, files, args, sha, day, removed)
    print(f"wrote {out}; see build_report.txt", file=sys.stderr)


if __name__ == "__main__":
    main()
