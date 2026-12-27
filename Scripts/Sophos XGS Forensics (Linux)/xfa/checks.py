"""The checks: each method reads a few sections of the case and adds findings, inventory, timeline
events and the state that a later comparison needs."""
from __future__ import annotations

import datetime as dt
import os
import re
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Set, Tuple

from . import kb
from . import parsers as P
from .context import Context
from .findings import (C_ACCESS, C_EVASION, C_FILES, C_FIRMWARE, C_HIDDEN, C_IOC, C_NET, C_PERSIST, C_PROC, C_SCANNER,
                       C_VULN, Evidence)
from .util import MiB, iter_lines, read_text, sanitize, walk_files

PULL_HINT = "The file is in pulled/ if it could be copied: check its hash, then have it examined."


def base(path: str) -> str:
    return path.rsplit("/", 1)[-1]


# a command that would use a value, at the place in a line where a command can stand
COMMAND = re.compile(r"(?:^|[;&|(`{]|\b(?:then|do|else|sudo|nohup|exec|eval)\s)\s*(?:/\S*/)?(?:wget|curl|fetch|t?ftp|scp|ncat|nc|telnet|chmod|chown|nohup|"
                     r"insmod|modprobe|mkfifo|crontab|openssl|cp|mv|rm|ln|sh|ash|bash|python\d?|perl|php)\s")


def raw_context(text: str, value: str, names: Set[str]) -> str:
    """What the text around a value on the raw disk does with it: "used" (a link, a command, a redirection),
    "listed" (a search for it, a block list, a list of several names of attack tools) or "alone"."""
    low, v = text.lower(), re.escape(value.lower())
    if re.search(r"://[^\s\"']*" + v + r"|(?:>|/dev/tcp/|ld_preload=)\s*[\"']?" + v, low) or COMMAND.search(low):
        return "used"
    if re.search(r"\b[a-z]?grep\b[^;]*" + v, low) or re.match(r"(?:add|del) \S+ " + v + r"\b", low):
        return "listed"
    if re.match(v + r",[^,]*,[a-z0-9]+/[a-z0-9.~_-]+,\d{9,10}$", low):     # value, nothing, threat name, date
        return "listed"
    words = {w.strip("\"'") for w in low.split()}
    return "listed" if len({n for n in names if any(w == n or w.endswith("/" + n) for w in words)}) >= 3 else "alone"


def is_temp(path: str) -> bool:
    return kb.in_dirs(path, kb.TEMP_DIRS)


def tool(p: P.Proc) -> str:
    """Name of the running program. BusyBox is one file for many tools (shell, DHCP client, time sync):
    there the first word of the command line says which one it is."""
    name = base(p.exe_path)
    if name != "busybox":
        return name
    words = p.cmdline.split() or [p.comm]
    first = base(words[0]).lstrip("-")
    return words[1] if first == "busybox" and len(words) > 1 else first


def interpreter(p: P.Proc) -> bool:
    return tool(p) in kb.INTERPRETERS or (p.comm in kb.INTERPRETERS and base(p.exe_path) != "busybox")


def hidden_name(path: str) -> bool:
    """A name part that starts with a dot, apart from a few that ordinary software uses."""
    return any(x.startswith(".") and x not in (".", "..", ".X11-unix", ".ICE-unix", ".XIM-unix", ".font-unix", ".Test-unix")
               and not x.startswith(".s.PGSQL.") for x in path.split("/"))


class Analyzer:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.f = ctx.f
        self.procs: Dict[int, P.Proc] = {}
        self.fds: List[P.Fd] = []
        self.owner: Dict[int, List[P.Fd]] = defaultdict(list)     # socket inode -> who has it open
        self.net: Dict[str, List] = {}
        self.types: Dict[str, Tuple[str, int]] = {}
        self.sha: Dict[str, Tuple[str, int]] = {}
        self.boot: Optional[dt.datetime] = None
        self.version: Optional[P.Version] = None
        self.fetch: Dict[str, Tuple[int, str]] = {}     # files worth copying from the firewall -> (rank, reason)

    def want(self, path: str, why: str, rank: int = 1) -> None:
        """Remember a file that should be copied for a closer look (rank 0 = first)."""
        if path.startswith("/") and "\n" not in path and rank < self.fetch.get(path, (9, ""))[0]:
            self.fetch[path] = (rank, why)

    def run(self) -> None:
        for step in (self.setup, self.identity, self.hardware, self.coverage, self.processes, self.libraries, self.sockets, self.kernel,
                     self.accounts, self.ssh, self.persistence, self.resolver, self.sophos, self.file_index, self.files, self.changed_files,
                     self.copied, self.disk, self.logs, self.scanners):
            try:
                step()
            except Exception as e:      # one unreadable section must not stop the others
                self.f.error(step.__name__, e)

    # ------------------------------------------------------------------ basics
    def setup(self) -> None:
        ctx = self.ctx
        self.procs = P.processes(ctx.sec("proc/processes"))
        self.fds = P.fds(ctx.sec("proc/fds"))
        for x in self.fds:
            m = re.match(r"^socket:\[(\d+)\]", x.target)
            if m:
                self.owner[int(m.group(1))].append(x)
        self.net = P.proc_net(ctx.sec("net/proc_net"))
        lines = ctx.sec("device/time_start").split("\n")
        try:
            now = dt.datetime.strptime(lines[0].strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        except (ValueError, IndexError):
            return
        if not ctx.acq_time:
            ctx.acq_time = now
        if ctx.mode in ("disk", "root"):
            return      # uptime and time zone are those of the boot stick, not of the firewall's own system
        m = re.search(r"([A-Z][a-z]{2}) +(\d+) (\d\d:\d\d:\d\d).*?(\d{4})", lines[1] if len(lines) > 1 else "")
        if m:
            try:
                local = dt.datetime.strptime(" ".join(m.groups()), "%b %d %H:%M:%S %Y")
                offset = local - now.replace(tzinfo=None)
                minutes = round(offset.total_seconds() / 900) * 15      # zones differ by quarter hours
                ctx.clock = type(ctx.clock)(dt.timedelta(minutes=minutes))
            except ValueError:
                pass
        if len(lines) > 2 and re.match(r"^\d+(\.\d+)? ", lines[2]):
            self.boot = now - dt.timedelta(seconds=float(lines[2].split()[0]))
            ctx.device["last_start"] = self.boot.strftime("%Y-%m-%dT%H:%M:%SZ")
            ctx.event(self.boot, "uptime", "firewall started", ctx.device.get("model", ""))
        host = ctx.case_info.get("host_utc", "")
        if host and ctx.acq_time:
            drift = (now - ctx.acq_time).total_seconds()
            if abs(drift) > 120 and ctx.mode == "live":
                self.f.note("firewall clock", "partial", "the firewall's clock differs from the workstation's by about %d minutes" % round(drift / 60))

    def identity(self) -> None:
        ctx = self.ctx
        sources = [("prompt", str(ctx.session.get("prompt", ""))), ("sophos/showfw", ctx.sec("sophos/showfw")),
                   ("device/identity", ctx.sec("device/identity")), ("logs", "")]
        for where, text in sources:
            v = P.find_version(text)
            if v and (self.version is None or (v.build and not self.version.build)):
                self.version = v
        dmi = P.kv(ctx.sec("boot/dmi"))
        d = ctx.device
        for key, name in (("sys_vendor", "vendor"), ("product_name", "model"), ("product_serial", "serial"), ("bios_vendor", "bios_vendor"),
                          ("bios_version", "bios_version"), ("bios_date", "bios_date"), ("board_name", "board")):
            if dmi.get(key):
                d[name] = sanitize(dmi[key], 80)
        if re.match(r"^XGS?$", d.get("model", "")) and re.match(r"^\d{2,4}w?(r\d+)?$", dmi.get("product_version", "")):
            d["model"] += " " + dmi["product_version"]      # some models: name "XGS", version "NNNr1"
        for key in ("machine", "serial"):       # written by the USB stick
            if ctx.case_info.get(key) and not d.get({"machine": "model"}.get(key, key)):
                d[{"machine": "model"}.get(key, key)] = sanitize(ctx.case_info[key], 80)
        if self.version:
            d["firmware"] = self.version.text
        m = re.search(r"\b(XGS? ?\d{2,4}w?|SFV?[A-Z0-9]{2,6})_[A-Z0-9]+_SFOS", str(ctx.session.get("prompt", "")))
        if m and "model" not in d:
            d["model"] = m.group(1)
        kernel = ctx.sec("device/uname").split("\n")[0]
        if kernel and ctx.mode != "disk":       # there it is the boot stick's kernel
            d["kernel"] = sanitize(kernel, 160)
        ctx.inventory["firmware version"] = d.get("firmware", "not found: missing security fixes were not checked")

    def coverage(self) -> None:
        """What is missing or arrived damaged."""
        ctx, f = self.ctx, self.f
        rows = [line.split("\t") for line in read_text(ctx.p("collected/sections.tsv"), 4 * MiB).split("\n")[1:] if line]
        bad = [r for r in rows if len(r) == 4 and r[3] in ("DAMAGED", "not decoded")]
        cut = [r for r in rows if len(r) == 4 and r[3] == "incomplete"]
        if rows:
            f.note("collected sections", "partial" if bad or cut else "ok", "%d sections%s%s" % (
                len(rows), ", damaged on the way: %s" % ", ".join(r[0] for r in bad[:10]) if bad else "",
                ", cut off: %s" % ", ".join(r[0] for r in cut[:10]) if cut else ""))
        offline = ctx.mode in ("disk", "root")
        for sec, what in kb.AREAS.items():
            if ctx.has(sec) and ctx.sec(sec, 4096).strip():
                continue
            if offline and sec.startswith(kb.LIVE_ONLY):
                continue
            f.note(what, "missing", "section %s is empty or was not collected" % sec)
        if offline:
            f.note("running system", "skipped", "a disk copy holds no processes, connections, kernel modules or memory: "
                                               "only a collection from the running firewall shows those")
        else:
            tool = ctx.sec("device/collector")
            if re.search(r"^uid=(?!0$)\d+", tool, re.M):
                f.note("permissions", "partial", "the collector did not run as root: files, sockets and processes of others are missing")
        if str(ctx.session.get("status", "")) not in ("", "complete"):
            f.note("collection", "partial", "the collection ended early: %s" % ctx.session.get("status"))

    # ------------------------------------------------------------------ hardware and boot chain
    def hardware(self) -> None:
        ctx, f = self.ctx, self.f
        inv = ctx.inventory
        efi = ctx.sec("boot/efi")
        entries, state = [], {}
        for line in efi.split("\n"):
            m = re.match(r"^var ([A-Za-z0-9]+)-\S+ ([0-9a-f]*)$", line)
            if not m:
                m = re.match(r"^name (\S+) ([0-9a-f]{32,64})$", line)
                if m:
                    state[m.group(1)] = m.group(2)
                continue
            name, data = m.group(1), bytes.fromhex(m.group(2)[:len(m.group(2)) // 2 * 2])
            if re.match(r"^Boot[0-9A-F]{4}$", name):
                o = P.efi_load_option(data)
                entries.append("%s: %s%s%s" % (name, sanitize(o["description"], 80), " -> " + sanitize(o["path"], 120) if o["path"] else "",
                                               "" if o["active"] == "yes" else " (off)"))
            elif name in ("SecureBoot", "SetupMode") and len(data) >= 5:
                inv["UEFI " + name] = {"SecureBoot": ("off", "on"), "SetupMode": ("no", "yes: no platform key is set")}[name][data[4] & 1]
        if "boot=" in efi:
            inv["starts through"] = "UEFI" if "boot=uefi" in efi else "legacy BIOS"
        if entries:
            inv["UEFI boot entries"] = entries
        disks = [P.fields(line) for line in ctx.sec("boot/disks").split("\n") if line.startswith("disk ")]
        if disks:
            inv["disks"] = ["%s: %s MiB, %s%s" % (d.get("name"), int(d.get("sectors") or 0) // 2048, d.get("bus"),
                                                 ", " + d["model"] if d.get("model") else "") for d in disks if (d.get("sectors") or "0").isdigit()]
        usb = []
        for n, line in enumerate(ctx.sec("boot/usb").split("\n"), 1):
            d = P.fields(line)
            if not line.startswith("usb ") or d.get("id", "").startswith("1d6b:"):     # 1d6b = the kernel's own root hubs
                continue
            kinds = {"03": "keyboard or mouse", "08": "storage", "02": "network or modem", "e0": "wireless or network", "0a": "serial data"}
            what = sorted({kinds[c] for c in d.get("classes", "").split(",") if c in kinds})
            usb.append("%s %s %s%s" % (d.get("id"), d.get("maker", ""), d.get("name", ""), " (%s)" % ", ".join(what) if what else ""))
        if usb:
            inv["USB devices"] = [sanitize(x, 160) for x in usb]
        hw = ctx.sec("device/hardware")
        m = re.search(r"^model name\s*: (.*)$", hw, re.M)
        if m:
            inv["processor"] = sanitize(m.group(1), 100)
        pci = re.findall(r"^pci (\S+) id=0x(\w+):0x(\w+) class=0x(\w+) driver=(\S*)$", hw, re.M)
        if pci:
            inv["PCI devices"] = ["%s %s:%s class %s%s" % (a, v, d, c, " driver " + drv if drv else "") for a, v, d, c, drv in pci]
        tpm = dict(re.findall(r"^tpm pcr=(\d+) sha256=(\w+)$", hw, re.M))
        ctx.state["hardware"] = {"bios": " ".join(ctx.device.get(k, "") for k in ("bios_vendor", "bios_version", "bios_date")).strip(),
                                 "boot entries": entries, "uefi variables": state, "usb": inv.get("USB devices", []),
                                 "pci": inv.get("PCI devices", []), "tpm": tpm}
        path = ctx.p("firmware/bios_region.bin")
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                vols = P.firmware_volumes(fh.read(64 * MiB))
            inv["UEFI firmware volumes"] = ["0x%06x %s %d KiB sha256 %s%s" % (v["offset"], v["guid"], int(str(v["size"])) // 1024, v["sha256"],
                                                                            " (variables: changes all the time)" if v["variables"] else "") for v in vols]
            ctx.state["firmware volumes"] = {"0x%x %s" % (v["offset"], v["guid"]): v["sha256"] for v in vols if not v["variables"]}
            f.note("UEFI/BIOS firmware", "ok" if vols else "partial", "%d firmware volumes hashed" % len(vols) if vols else
                   "a copy was saved, but no UEFI volumes were recognized in it")
        elif ctx.mode == "disk":
            f.note("UEFI/BIOS firmware", "missing", "no copy of the firmware: the machine did not allow reading it, or the image came without it")

    # ------------------------------------------------------------------ processes
    def processes(self) -> None:
        ctx, f, procs = self.ctx, self.f, self.procs
        if not procs:
            return
        for p in P.processes(ctx.sec("proc/hidden")).values():
            f.add("PROC-HIDDEN", "HIGH", C_HIDDEN, "Hidden process %d: %s" % (p.pid, p.name()),
                  "The process answers when asked for by number but is missing from the process list. That is what a rootkit does. "
                  "Program: %s" % (p.exe or "unknown"), subject=p.exe or p.comm, evidence=[ctx.ev("proc/hidden", p.line, p.name())],
                  attack=["T1014"], recommendation="Copy the disk with the boot stick before restarting anything else.")
            self.want("/proc/%d/exe" % p.pid, "program of a hidden process", 0)
        before, after = P.ps_pids(ctx.sec("proc/ps_before")), P.ps_pids(ctx.sec("proc/ps_after"))
        common = [p for p in procs if p in before]
        if len(common) * 5 >= len(procs) * 4:       # ps lists (nearly) everything on this system
            newest = max((procs[p].start for p in common), default=0)
            for p in procs.values():
                if p.pid not in before and p.pid not in after and 0 < p.start < newest - 200:
                    f.add("PROC-PS", "HIGH", C_HIDDEN, "ps does not show process %d: %s" % (p.pid, p.name()),
                          "The kernel lists the process, the ps command left it out twice. The ps program may have been replaced.",
                          subject=p.exe or p.comm, evidence=[ctx.ev("proc/processes", p.line, p.name())], attack=["T1014"])
                    self.want("/proc/%d/exe" % p.pid, "program that ps does not show", 0)
        listed = {r.path for r in P.file_list(ctx.sec("files/list"))} if any(p.deleted for p in procs.values()) else set()
        for p in procs.values():
            before_n = len(f)
            exe, ev = p.exe_path, [ctx.ev("proc/processes", p.line, "%d %s (%s)" % (p.pid, p.name(), p.exe))]
            start = self.boot + dt.timedelta(seconds=p.start / 100) if self.boot and p.start else None
            if exe:
                ctx.event(start, "processes", "process started", p.name(), "pid %d, program %s" % (p.pid, p.exe), ctx.rel("proc/processes"), p.line)
            if exe.startswith("/memfd:"):
                f.add("PROC-MEMFD", "HIGH", C_PROC, "Program running from memory only: %s" % p.name(),
                      "The process was started from an anonymous memory file (%s), so nothing of it is on the disk." % exe,
                      subject=exe, evidence=ev, attack=["T1620"], recommendation=PULL_HINT)
            elif is_temp(exe) or exe.startswith("/dev/"):
                f.add("PROC-TEMP", "HIGH", C_PROC, "Program running from a temporary folder: %s" % exe,
                      "Process %d: %s. System services do not run from there." % (p.pid, p.name()), subject=exe, evidence=ev,
                      attack=["T1036.005"], recommendation=PULL_HINT)
            elif p.deleted and exe in listed:
                f.add("PROC-REPLACED", "LOW", C_PROC, "Running program was replaced on disk: %s" % exe,
                      "Normal after an update without a restart.", subject=exe, evidence=ev)
            elif p.deleted:
                inside = p.root not in ("", "/")
                f.add("PROC-DELETED", "MEDIUM" if inside else "HIGH", C_PROC, "Running program was deleted from disk: %s" % exe,
                      "Process %d: %s. Intruders delete their program after starting it.%s" % (
                          p.pid, p.name(), " It runs in its own root folder (%s), so an update can also explain this." % p.root if inside else ""),
                      subject=exe, evidence=ev, attack=["T1070.004"], recommendation=PULL_HINT)
            elif exe and hidden_name(exe):
                f.add("PROC-HIDNAME", "HIGH", C_PROC, "Program with a hidden name: %s" % exe, "Process %d: %s" % (p.pid, p.name()),
                      subject=exe, evidence=ev, attack=["T1564.001"], recommendation=PULL_HINT)
            if exe and p.pid != 2 and (p.ppid == 2 or kb.KERNEL_NAMES.match(p.comm) or re.match(r"^\[.*\]\s*$", p.cmdline)):
                f.add("PROC-KTHREAD", "HIGH", C_HIDDEN, "Process disguised as a kernel thread: %s" % p.name(),
                      "It is named like a part of the kernel but runs the program %s." % p.exe, subject=exe, evidence=ev, attack=["T1036.004"])
            for r in kb.commands(p.cmdline):
                f.add(r.id, r.severity, C_PROC, "Process %d %s" % (p.pid, r.what), p.cmdline[:1000], subject=p.comm, evidence=ev, attack=[r.attack])
            for kind, value in (("process", p.comm), ("process", base(exe)), ("file_path", exe), ("file_name", base(exe))):
                refs = ctx.iocs.match_exact(kind, value)
                if refs:
                    f.add("PROC-IOC", ctx.ioc_severity(refs), C_IOC, "Process matches a known-bad name: %s" % value,
                          "Process %d: %s. Source: %s" % (p.pid, p.name(), "; ".join(refs)), subject=value, evidence=ev)
            if len(f) > before_n and exe and not (p.deleted and exe in listed):
                self.want("/proc/%d/exe" % p.pid, "program of a suspicious process: " + exe, 0)
        ctx.inventory["processes"] = "%d, of which %d with a program file" % (len(procs), sum(bool(p.exe) for p in procs.values()))
        ctx.state["programs"] = sorted({p.exe_path for p in procs.values() if p.exe})

    def libraries(self) -> None:
        """Preloaded and oddly placed libraries."""
        ctx, f = self.ctx, self.f

        def odd(path: str) -> bool:
            return is_temp(path) or hidden_name(path) or path.startswith(("/dev/", "/root/", "/home/", "/var/", "/proc/"))
        for n, line in enumerate(ctx.sec("proc/ld_env").split("\n"), 1):
            pid, _, var = line.partition("\t")
            name, _, value = var.partition("=")
            if name not in ("LD_PRELOAD", "LD_AUDIT") or not pid.isdigit() or not value.strip():
                continue
            p = self.procs.get(int(pid))
            who = p.name() if p else "process " + pid
            sshd = bool(p and (p.comm.startswith("sshd") or p.comm.startswith("dropbear")))
            sev = "HIGH" if sshd or any(odd(x) for x in re.split(r"[:\s]+", value) if x) else "LOW"
            f.add("LIB-PRELOAD", sev, C_HIDDEN, "%s loads an extra library first: %s" % ("The SSH server" if sshd else "A process", value),
                  "%s has %s set. The Pygmy Goat backdoor was loaded into the SSH server this way; some vendors use it for harmless purposes."
                  % (who, name), subject=value, evidence=[ctx.ev("proc/ld_env", n, line)], attack=["T1574.006"], recommendation=PULL_HINT)
            for x in re.split(r"[:\s]+", value):
                self.want(x, "library that is loaded first", 0 if sev == "HIGH" else 2)
        for b in P.blocks(ctx.sec("persist/preload")):
            if base(b.path) != "ld.so.preload":
                continue
            self.want(b.path, "list of libraries loaded into every program", 1)
            for i, line in enumerate(b.lines):
                line = line.split("#")[0].strip()
                if line and not line.startswith("---") and "LD_PRELOAD" not in line:
                    f.add("LIB-LDSOPRELOAD", "HIGH", C_HIDDEN, "A library is loaded into every program: %s" % line,
                          "%s is rarely used by legitimate software and often by rootkits." % b.path, subject=line,
                          evidence=[ctx.ev("persist/preload", b.line + i, line)], attack=["T1574.006"], recommendation=PULL_HINT)
                    for x in re.split(r"[:\s]+", line):
                        self.want(x, "library that is loaded into every program", 0)
        for n, line in enumerate(ctx.sec("persist/preload").split("\n"), 1):
            m = re.match(r"^(/\S+?):(\d+):(.*)$", line)
            if not m:
                continue
            lib = re.search(r"LD_PRELOAD=[\"']?([^\s\"';]+)", m.group(3))
            if lib and odd(lib.group(1)):
                f.add("LIB-SCRIPT", "HIGH", C_PERSIST, "A script preloads a library from an unusual place: %s" % lib.group(1),
                      "In %s, line %s." % (m.group(1), m.group(2)), subject=m.group(1), evidence=[ctx.ev("persist/preload", n, line)], attack=["T1574.006"])
                self.want(m.group(1), "script that preloads a library", 0)
                self.want(lib.group(1), "library preloaded by a script", 0)
        for n, line in enumerate(ctx.sec("proc/maps").split("\n"), 1):
            c = line.split("\t")
            if c[0] != "F" or len(c) < 3:
                continue
            path = c[1][:-10] if c[1].endswith(" (deleted)") else c[1]
            for kind, value in (("file_path", path), ("file_name", base(path))):
                refs = ctx.iocs.match_exact(kind, value)
                if refs:
                    f.add("LIB-IOC", ctx.ioc_severity(refs), C_IOC, "Known-bad file is loaded in memory: %s" % path,
                          "Loaded by %s process(es): %s. Source: %s" % (c[2], c[3] if len(c) > 3 else "?", "; ".join(refs)),
                          subject=path, evidence=[ctx.ev("proc/maps", n, line)], attack=["T1574.006"], recommendation=PULL_HINT)
                    self.want(path, "known-bad file name in memory", 0)
            if not path.startswith("/") or path.startswith(("/dev/zero", "/SYSV", "/memfd:", "/anon_hugepage", "/dev/shm/")):
                continue
            if (is_temp(path) or hidden_name(path)) and path not in {p.exe_path for p in self.procs.values()}:
                f.add("LIB-ODD", "HIGH", C_HIDDEN, "Code loaded from an unusual place: %s" % path, "Used by %s process(es): %s" % (
                    c[2], c[3] if len(c) > 3 else "?"), subject=path, evidence=[ctx.ev("proc/maps", n, line)], attack=["T1574.006"], recommendation=PULL_HINT)
                self.want(path, "code loaded from an unusual place", 0)
        libs: Dict[str, int] = {}
        for b in P.blocks(ctx.sec("proc/ssh_maps")):
            for i, line in enumerate(b.lines):
                c = line.split(None, 5)
                if len(c) == 6 and c[5].startswith("/"):
                    libs.setdefault(c[5], b.line + i)
        if libs:
            ctx.inventory["files loaded by the SSH server"] = sorted(libs)
            ctx.state["ssh libraries"] = sorted(libs)
            for path, n in libs.items():
                if not path.startswith(("/lib/", "/lib64/", "/usr/", "/bin/", "/sbin/", "/dev/zero", "/SYSV")):
                    f.add("LIB-SSH", "HIGH", C_HIDDEN, "The SSH server has loaded an unexpected file: %s" % path, "", subject=path,
                          evidence=[ctx.ev("proc/ssh_maps", n, path)], attack=["T1574.006"], recommendation=PULL_HINT)
                    self.want(path, "file loaded by the SSH server", 0)

    # ------------------------------------------------------------------ network
    def who(self, inode: int) -> Tuple[str, List[P.Proc]]:
        ps = [self.procs[x.pid] for x in self.owner.get(inode, []) if x.pid in self.procs]
        return ", ".join(sorted({"%s (%d)" % (p.comm, p.pid) for p in ps})[:4]), ps

    def sockets(self) -> None:
        ctx, f = self.ctx, self.f
        if not self.net:
            return
        by_inode: Dict[int, P.Sock] = {}
        ip_socks = [s for k in ("tcp", "tcp6", "udp", "udp6") for s in self.net.get(k, [])]
        for s in ip_socks:
            if s.inode:
                by_inode[s.inode] = s
            for ip in (s.lip, s.rip):
                hit = ctx.iocs.match_ip(ip)
                if hit:
                    f.add("NET-IOC", ctx.ioc_severity(hit[1]), C_IOC, "Connection with a known-bad address: %s" % ip,
                          "%s %s:%d - %s:%d %s, process: %s. Source: %s" % (s.proto, s.lip, s.lport, s.rip, s.rport, s.state,
                                                                          self.who(s.inode)[0] or "unknown", "; ".join(hit[1])),
                          subject=hit[0], evidence=[ctx.ev("net/proc_net", s.line)], attack=["T1071.001"])
            if P.is_public(s.rip):
                ctx.observe("ip", s.rip, "connection of %s" % (self.who(s.inode)[0] or "unknown process"))
        # a shell or script interpreter whose input or output is a network connection
        for x in self.fds:
            m = re.match(r"^socket:\[(\d+)\]", x.target)
            p = self.procs.get(x.pid)
            if not m or x.fd > 2 or p is None:
                continue
            s = by_inode.get(int(m.group(1)))
            if s and interpreter(p) and s.rip not in ("0.0.0.0", "::"):
                f.add("NET-SHELL", "HIGH", C_NET, "Shell connected to the network: %s" % p.name(),
                      "Process %d reads or writes a %s connection with %s:%d as its terminal. That is a remote shell." % (p.pid, s.proto, s.rip, s.rport),
                      subject="%s:%d" % (s.rip, s.rport), evidence=[ctx.ev("proc/fds", x.line, x.target), ctx.ev("net/proc_net", s.line)], attack=["T1059.004"])
                self.want("/proc/%d/exe" % p.pid, "program behind a remote shell", 0)
        # listening sockets
        listen = [s for s in ip_socks if s.state == "LISTEN" or (s.proto.startswith("udp") and s.rip in ("0.0.0.0", "::") and s.rport == 0)]
        owned = [s for s in listen if self.owner.get(s.inode)]
        inv, seen = [], set()
        netstat = ctx.sec("net/netstat")
        for s in listen:
            who, ps = self.who(s.inode)
            key = "%s %s:%d" % (s.proto, s.lip, s.lport)
            if key not in seen:
                seen.add(key)
                inv.append("%s  %s" % (key, who or "?"))
            if not who and s.proto.startswith("tcp") and s.inode and len(owned) * 5 >= len(listen) * 4 and \
                    re.search(r"[:.]%d\s.*LISTEN" % s.lport, netstat):
                f.add("NET-NOOWNER", "HIGH", C_HIDDEN, "TCP port %d is open but no process owns it" % s.lport,
                      "Listening on %s. Either the kernel itself listens (some file and VPN services do) or the process is hidden." % s.lip,
                      subject=str(s.lport), evidence=[ctx.ev("net/proc_net", s.line)], attack=["T1014"])
            for p in ps:
                if is_temp(p.exe_path) or p.deleted or tool(p) in kb.INTERPRETERS - {"python", "python2", "python3", "perl", "php", "ruby", "lua"}:
                    f.add("NET-LISTEN", "HIGH", C_NET, "Suspicious program waits for connections on %s port %d: %s" % (s.proto, s.lport, p.name()),
                          "Program: %s" % p.exe, subject=str(s.lport), evidence=[ctx.ev("net/proc_net", s.line), ctx.ev("proc/processes", p.line, p.name())],
                          attack=["T1205"])
                    self.want("/proc/%d/exe" % p.pid, "program that waits for connections", 0)
        ctx.inventory["listening"] = sorted(inv)
        ctx.state["listening"] = sorted({"%s %s:%d %s" % (s.proto, s.lip, s.lport, ",".join(sorted({p.comm for p in self.who(s.inode)[1]})))
                                         for s in listen if s.proto.startswith("tcp") or s.lport < 32768})
        # sockets that see all traffic or use protocols without ports
        raw = []
        for s in self.net.get("raw", []) + self.net.get("raw6", []) + self.net.get("icmp", []) + self.net.get("icmp6", []):
            raw.append((s.inode, s.line, "%s protocol %d" % (s.proto, s.lport)))
        for d in self.net.get("packet", []):
            raw.append((d["inode"], d["line"], "packet capture, protocol 0x%s" % d["proto"]))
        rows = []
        for inode, line, what in raw:
            who, ps = self.who(inode)
            rows.append("%s: %s" % (what, who or "no visible process"))
            for p in ps:
                if p.comm.startswith(("sshd", "dropbear")) or is_temp(p.exe_path) or p.deleted or interpreter(p):
                    f.add("NET-RAW", "HIGH", C_NET, "Unexpected program reads raw network traffic: %s" % p.name(),
                          "It holds a raw socket (%s). Backdoors such as Pygmy Goat and Cloud Snooper wait for a secret packet this way." % what,
                          subject=p.exe or p.comm, evidence=[ctx.ev("net/proc_net", line), ctx.ev("proc/processes", p.line, p.name())], attack=["T1205", "T1095"])
                    self.want("/proc/%d/exe" % p.pid, "program that reads raw network traffic", 0)
        if rows:
            ctx.inventory["raw and capture sockets"] = ["%dx %s" % (n, r) for r, n in Counter(rows).most_common(60)]
        for d in self.net.get("unix", []):
            path = d["path"].lstrip("@")
            for kind, value in (("file_path", path), ("file_name", base(path))):
                refs = ctx.iocs.match_exact(kind, value)
                if refs:
                    f.add("NET-UNIX-IOC", ctx.ioc_severity(refs), C_IOC, "Socket file of known malware: %s" % path,
                          "Held by %s. Source: %s" % (self.who(d["inode"])[0] or "unknown", "; ".join(refs)), subject=path,
                          evidence=[ctx.ev("net/proc_net", d["line"], path)])
                    break
            else:
                if is_temp(path) and hidden_name(path):
                    f.add("NET-UNIX", "MEDIUM", C_HIDDEN, "Hidden socket file in a temporary folder: %s" % path,
                          "Held by %s." % (self.who(d["inode"])[0] or "unknown"), subject=path,
                          evidence=[ctx.ev("net/proc_net", d["line"], path)], attack=["T1564.001"])

    # ------------------------------------------------------------------ kernel
    def kernel(self) -> None:
        ctx, f = self.ctx, self.f
        mods = P.modules(ctx.sec("kernel/modules"))
        files = {}
        for n, line in enumerate(ctx.sec("kernel/module_files").split("\n"), 1):
            if line.startswith("/"):
                files[re.sub(r"\.ko(\.(gz|xz|zst))?$", "", base(line)).replace("-", "_")] = (line, n)
        names = {m.name for m in mods.values()}
        if mods:
            for n, line in enumerate(ctx.sec("kernel/sys_module").split("\n"), 1):
                c = line.split("\t")
                if len(c) >= 2 and c[1] == "live" and c[0] not in names:
                    f.add("KMOD-HIDDEN", "HIGH", C_HIDDEN, "Hidden kernel module: %s" % c[0],
                          "It is loaded according to /sys/module but missing from the module list. That is what a rootkit does.",
                          subject=c[0], evidence=[ctx.ev("kernel/sys_module", n, line)], attack=["T1014", "T1547.006"])
                    self.want(files.get(c[0].replace("-", "_"), ("",))[0], "hidden kernel module", 0)
            nofile = [m for m in mods.values() if m.name.replace("-", "_") not in files]
            if files and len(nofile) <= max(3, len(mods) // 20):
                for m in nofile:
                    f.add("KMOD-NOFILE", "MEDIUM", C_HIDDEN, "Kernel module without a file: %s" % m.name,
                          "All other loaded modules have a file on the system, this one does not (flags: %s)." % (m.flags or "none"),
                          subject=m.name, evidence=[ctx.ev("kernel/modules", m.line)], attack=["T1547.006"])
            for m in mods.values():
                if "F" in m.flags:
                    f.add("KMOD-FORCED", "MEDIUM", C_PERSIST, "Kernel module was loaded by force: %s" % m.name, "", subject=m.name,
                          evidence=[ctx.ev("kernel/modules", m.line)], attack=["T1547.006"])
            ctx.inventory["kernel modules"] = "%d loaded, %d module files" % (len(mods), len(files))
            ctx.state["modules"] = sorted(names)
        for m in list(names) + list(files):
            for kind in ("process", "file_name"):
                refs = ctx.iocs.match_exact(kind, m) or ctx.iocs.match_exact(kind, m + ".ko")
                if refs:
                    where = ctx.ev("kernel/modules", mods[m].line) if m in mods else ctx.ev("kernel/module_files", files[m][1], files[m][0])
                    f.add("KMOD-IOC", ctx.ioc_severity(refs), C_IOC, "Known-bad kernel module: %s" % m, "Source: %s" % "; ".join(refs),
                          subject=m, evidence=[where], attack=["T1014"])
                    self.want(files.get(m.replace("-", "_"), ("",))[0], "known-bad kernel module", 0)
                    break
        text = ctx.sec("kernel/params")
        params = P.kv(text)
        for key in ("core_pattern", "modprobe", "hotplug"):
            v = params.get(key, "").lstrip("|").split(" ")[0]
            if v and (is_temp(v) or hidden_name(v)):
                f.add("KPARAM", "HIGH", C_PERSIST, "The kernel is set to run a program from an unusual place: %s=%s" % (key, params[key]), "",
                      subject=v, evidence=[ctx.ev("kernel/params", 0, "%s=%s" % (key, params[key]))], attack=["T1547.006"])
        for n, line in enumerate(text.split("\n"), 1):
            m = re.match(r"^binfmt (\S+): .*interpreter (\S+)", line)
            if m and (is_temp(m.group(2)) or hidden_name(m.group(2))):
                f.add("KPARAM", "HIGH", C_PERSIST, "Files of type %s are opened with a program from an unusual place: %s" % m.groups(), "",
                      subject=m.group(2), evidence=[ctx.ev("kernel/params", n, line)])

    # ------------------------------------------------------------------ accounts and SSH
    def accounts(self) -> None:
        ctx, f = self.ctx, self.f
        acc = P.accounts(ctx.sec("access/accounts"))
        state = {}
        for n, line in enumerate(ctx.sec("access/password_state").split("\n"), 1):
            c = line.split("\t")
            if len(c) >= 2:
                state[c[0]] = (c[1], n)
        for a in acc:
            ev = [ctx.ev("access/accounts", a.line, "%s uid=%d home=%s shell=%s" % (a.name, a.uid, a.home, a.shell))]
            if a.uid == 0 and a.name not in ("root", "admin"):
                f.add("ACC-ROOT", "HIGH", C_ACCESS, "Another account has full control: %s" % a.name,
                      "User number 0 is normally only used by root and admin.", subject=a.name, evidence=ev, attack=["T1136.001"])
            if a.name.lower() == "cybersupport":
                f.add("ACC-CYBERSUPPORT", "HIGH", C_ACCESS, "Account of a known attack: cybersupport",
                      "Attackers created this account through CVE-2020-29574 on Cyberoam devices, the forerunner of Sophos Firewall.",
                      subject=a.name, evidence=ev, attack=["T1136.001"])
            if state.get(a.name, ("",))[0] == "EMPTY" and not a.shell.endswith(("nologin", "false")):
                f.add("ACC-EMPTY", "MEDIUM", C_ACCESS, "Account without a password: %s" % a.name, "Shell: %s" % a.shell, subject=a.name,
                      evidence=ev + [ctx.ev("access/password_state", state[a.name][1])], attack=["T1078.003"])
        for n, line in enumerate(ctx.sec("sophos/db_accounts").split("\n"), 1):
            if re.search(r"(?i)\bcybersupport\b", line):
                f.add("ACC-CYBERSUPPORT", "HIGH", C_ACCESS, "Account of a known attack: cybersupport", "Found in the configuration database.",
                      subject="cybersupport", evidence=[ctx.ev("sophos/db_accounts", n, line)], attack=["T1136.001"])
        if acc:
            shells = [a for a in acc if a.shell and not a.shell.endswith(("nologin", "false", "sync", "halt", "shutdown"))]
            ctx.inventory["accounts with a shell"] = ["%s (uid %d, %s)" % (a.name, a.uid, a.shell) for a in shells]
            ctx.state["accounts"] = sorted("%s:%d:%s" % (a.name, a.uid, a.shell) for a in acc)

    def ssh(self) -> None:
        ctx, f = self.ctx, self.f
        keys = P.ssh_keys(ctx.sec("access/ssh_keys"))
        for k in keys:
            label = "%s %s%s" % (k.kind, k.fingerprint, " (%s)" % k.comment if k.comment else "")
            if is_temp(k.file) or k.file.startswith("/dev/"):
                f.add("SSH-KEYPLACE", "HIGH", C_ACCESS, "SSH key file in an unusual place: %s" % k.file, label, subject=k.file,
                      evidence=[ctx.ev("access/ssh_keys", k.line, label)], attack=["T1098.004"])
        if keys:
            f.add("SSH-KEYS", "LOW", C_ACCESS, "SSH keys that can log in or are stored on the firewall: %d" % len({k.fingerprint for k in keys}),
                  "Compare them with the keys you added yourself. A key nobody knows is a back door.",
                  evidence=[ctx.ev("access/ssh_keys", k.line, "%s: %s %s%s" % (k.file, k.kind, k.fingerprint, " " + k.comment if k.comment else ""))
                            for k in keys], attack=["T1098.004"])
            ctx.inventory["SSH keys"] = sorted({"%s %s %s" % (k.fingerprint, k.file, k.comment) for k in keys})
            ctx.state["ssh keys"] = sorted({k.fingerprint for k in keys})
        for b in P.blocks(ctx.sec("access/ssh_config")):
            for i, line in enumerate(b.lines):
                m = re.match(r"(?i)^\s*(AuthorizedKeysFile|AuthorizedKeysCommand|ForceCommand|Subsystem)\s+(.*)$", line)
                if m and any(is_temp(x) or (hidden_name(x) and "/.ssh/" not in x and not x.startswith(".ssh/")) for x in m.group(2).split()):
                    f.add("SSH-CONFIG", "HIGH", C_ACCESS, "SSH server uses a file from an unusual place: %s" % line.strip(), "In %s." % b.path,
                          subject=b.path, evidence=[ctx.ev("access/ssh_config", b.line + i, line)], attack=["T1098.004"])

    # ------------------------------------------------------------------ persistence
    def persistence(self) -> None:
        ctx, f = self.ctx, self.f
        jobs = []
        for sec, what in (("persist/cron", "Scheduled job"), ("persist/init", "Start script"), ("access/profiles", "Login script"),
                          ("access/shell_history", "Shell history")):
            history = sec == "access/shell_history"
            where, lines = "", []
            for n, line in enumerate(ctx.sec(sec).split("\n"), 1):
                m = P.HEADER.match(line)
                if m or line.startswith("--- "):
                    where = m.group(1) if m else line[4:]
                elif line.strip() and not line.strip().startswith("#"):
                    lines.append((where == "crontab -l", n, where, line))
            in_files = {line.strip() for listed, _, _, line in lines if not listed}
            for listed, n, where, line in sorted(lines):
                s = line.strip()
                if listed and s in in_files:        # "crontab -l" repeats what a crontab file holds
                    continue
                if sec == "persist/cron" and (re.match(r"^(@\w+|[\d*,/-]+\s+[\d*,/-]+\s+\S+\s+\S+\s+\S+)\s+\S", s)):
                    jobs.append("%s: %s" % (where, sanitize(s, 200)))
                for r in kb.commands(line):
                    f.add(r.id, "MEDIUM" if history else r.severity, C_EVASION if r.id == "CMD-LOGS" else C_PERSIST, "%s in %s %s" % (what, where or sec, r.what), s[:1000] + (" (typed by someone at the shell; support staff do this too)" if history else ""),
                          subject=where, evidence=[ctx.ev(sec, n, s)], attack=[r.attack, "T1053.003"] if sec == "persist/cron" else [r.attack])
                    self.want(where, "%s with a suspicious command" % what.lower(), 1)
                m = re.search(r"(?:^|[\s;&|])((?:/tmp|/var/tmp|/dev/shm)/\S+)\s*(?:$|[&;|>])", s)
                if m and not history and not re.search(r"\b(rm|mkdir|touch|chmod|chown|mount|cat|echo|cp|mv|ls|find|test|cd|tar|\[)\b", s[:m.start(1)]):
                    f.add("PERSIST-TEMP", "MEDIUM", C_PERSIST, "%s in %s uses a file in a temporary folder: %s" % (what, where or sec, m.group(1)), s[:600],
                          subject=where, evidence=[ctx.ev(sec, n, s)], attack=["T1053.003" if sec == "persist/cron" else "T1037"])
                    self.want(m.group(1), "started by %s" % (where or sec), 0)
                elif sec == "persist/cron" and re.search(r"(?:^|\s|/)\.[A-Za-z0-9]\S*", s) and not re.search(r"\s\.\s", s) and hidden_name(re.sub(r"\s+", "/", s)):
                    f.add("PERSIST-HIDDEN", "MEDIUM", C_PERSIST, "%s in %s uses a file with a hidden name" % (what, where or sec), s[:600],
                          subject=where, evidence=[ctx.ev(sec, n, s)], attack=["T1053.003", "T1564.001"])
        if jobs:
            ctx.inventory["scheduled jobs"] = jobs[:300]
            ctx.state["scheduled jobs"] = sorted(set(jobs))

    def resolver(self) -> None:
        ctx, f = self.ctx, self.f
        for b in P.blocks(ctx.sec("net/resolver")):
            if base(b.path) != "hosts":
                continue
            for i, line in enumerate(b.lines):
                c = line.split("#")[0].split()
                names = [x for x in c[1:] if kb.SOPHOS_NAMES.search(x)]
                if names:
                    f.add("HOSTS-SOPHOS", "HIGH", C_EVASION, "The hosts file redirects Sophos servers: %s" % ", ".join(names[:5]),
                          "%s sends them to %s. Intruders block updates, hotfixes and telemetry this way." % (b.path, c[0]), subject=names[0],
                          evidence=[ctx.ev("net/resolver", b.line + i, line)], attack=["T1562.001"],
                          recommendation="Find out who added the line. Remove it only after the evidence is saved.")

    # ------------------------------------------------------------------ Sophos specifics
    def sophos(self) -> None:
        ctx, f = self.ctx, self.f
        db = P.parts(ctx.sec("sophos/db_checks"))
        text = ctx.sec("sophos/db_checks").split("\n")

        def line_of(s: str) -> int:
            return next((n for n, x in enumerate(text, 1) if x == s), 0)
        for key in ("CCCAdminIP", "ha_aux_traffic"):
            for v in db.get(key, []):
                if re.search(r"[;|&`$<>(){}\\]|\b(?:wget|curl|sh|chmod)\b|/tmp/", v):
                    f.add("DB-INJECT", "HIGH", C_PERSIST, "The database value %s contains shell code" % key,
                          "%s. The Asnar\u00f6k attackers stored commands in this kind of setting." % v[:600], subject=key,
                          evidence=[ctx.ev("sophos/db_checks", line_of(v), v)], attack=["T1190", "T1565.001"])
        for v in db.get("telemetry post_MI", []):
            if "post_MI" in v:
                f.add("DB-POSTMI", "MEDIUM", C_PERSIST, "Telemetry entry post_MI in the database",
                      "The Asnar\u00f6k attackers left a script named .post_MI. What this entry means on your version is not documented: treat it as a lead.",
                      subject="post_MI", evidence=[ctx.ev("sophos/db_checks", line_of(v), v)])
        services = {}
        for line in ctx.sec("sophos/services").split("\n"):
            m = re.match(r"^\s*(\S+)\s+.*?\b(RUNNING|STOPPED|UNREGISTERED|UNTOUCHED|DEAD|DISABLED)\b", line)
            if m:
                services[m.group(1)] = m.group(2)
        if services:
            ctx.inventory["services"] = "%d: %s" % (len(services), ", ".join("%d %s" % (n, s.lower()) for s, n in Counter(services.values()).most_common()))
            dead = [k for k, v in services.items() if v == "DEAD"]
            if dead:
                ctx.inventory["services that crashed"] = dead
            ctx.state["services"] = sorted("%s %s" % kv for kv in services.items())
        hotfix = None
        for line in ctx.sec("sophos/hotfix_files").split("\n"):
            m = re.match(r"^present /conf/nest_hotfix_status = (\d+)", line)
            if m:
                hotfix = int(m.group(1))
                ctx.inventory["hotfix status value"] = str(hotfix)
        if self.version:
            v = self.version
            for x in kb.affected((v.major, v.minor, v.mr), hotfix):
                f.add("VULN", x.severity, C_VULN, "%s may be open to %s" % ("SFOS " + v.short(), x.ids),
                      "%s. Fixed by: %s. Hotfixes do not change the version number, so check under System > Backup & firmware whether they are installed."
                      % (x.what[:1].upper() + x.what[1:], x.fix), subject=x.ids, attack=["T1190"],
                      recommendation="Update after the evidence is saved. An update does not remove an intruder who is already in.")
        else:
            f.note("missing security fixes", "missing", "the firmware version was not found in the collected data")

    # ------------------------------------------------------------------ files
    def file_index(self) -> None:
        ctx, f = self.ctx, self.f
        self.types = P.file_types(ctx.sec("files/types"))
        self.sha = P.hashes(ctx.sec("files/sha256"))
        n = 0
        for sec in ("files/sha256", "files/md5", "files/sha1"):
            rows = self.sha if sec == "files/sha256" else P.hashes(ctx.sec(sec))
            n = max(n, len(rows))
            for path, (h, line) in rows.items():
                hit = ctx.iocs.match_hash(h)
                if hit:
                    f.add("FILE-IOC", ctx.ioc_severity(hit[2]), C_IOC, "Known-bad file: %s" % path,
                          "%s %s. Source: %s" % (hit[0].upper(), h, "; ".join(hit[2])), subject=path, evidence=[ctx.ev(sec, line, h)], recommendation=PULL_HINT)
                    self.want(path, "known-bad hash", 0)
        ctx.inventory["files hashed"] = str(n)
        ctx.state["files"] = {p: h for p, (h, _) in self.sha.items() if kb.in_dirs(p, kb.SYSTEM_DIRS)}

    def files(self) -> None:
        ctx, f = self.ctx, self.f
        total = 0
        scripts: Set[str] = {p for p, (k, _) in self.types.items() if k.startswith("script")}
        shells = {self.sha[p][0] for p in ("/bin/sh", "/bin/bash", "/bin/ash", "/bin/busybox", "/bin/dash") if p in self.sha}
        twins: Dict[str, P.FileRec] = {}
        paths: Set[str] = set()
        temp_scripts = []
        for r in P.file_list(ctx.sec("files/list")):
            total += 1
            path, name = r.path, base(r.path)
            kind = self.types.get(path, ("", 0))[0]
            ev = [ctx.ev("files/list", r.line, "%o uid=%s size=%d changed %s" % (max(r.mode, 0), r.uid, r.size, self.day(r.mtime)))]
            for k, value in (("file_path", path), ("file_name", name)):
                refs = ctx.iocs.match_exact(k, value)
                if refs:
                    f.add("FILE-NAME-IOC", ctx.ioc_severity(refs), C_IOC, "File with a known-bad name: %s" % path, "Source: %s" % "; ".join(refs),
                          subject=path, evidence=ev, recommendation=PULL_HINT)
                    self.want(path, "known-bad name", 0)
                    break
            if name.startswith(".") and len(name) > 2:
                twins[path] = r
            elif r.regular:
                paths.add(path)
            if not r.regular:
                continue
            if is_temp(path):
                if kind == "elf" or name.endswith((".so", ".ko")):
                    f.add("FILE-TEMP-ELF", "HIGH" if hidden_name(path) else "MEDIUM", C_FILES, "Program file in a temporary folder: %s" % path,
                          "Size %d, last changed %s." % (r.size, self.day(r.mtime)), subject=path, evidence=ev, attack=["T1105"], recommendation=PULL_HINT)
                    self.file_event(r, "program file in a temporary folder")
                    self.want(path, "program file in a temporary folder", 0 if hidden_name(path) else 1)
                elif kind.startswith("script") or name.endswith((".sh", ".pl", ".py", ".php", ".jsp")):
                    if hidden_name(path):
                        f.add("FILE-TEMP-HIDDEN", "HIGH", C_FILES, "Hidden script in a temporary folder: %s" % path, kind.replace("script:", "Runs with "),
                              subject=path, evidence=ev, attack=["T1564.001"], recommendation=PULL_HINT)
                    else:
                        temp_scripts.append((r, ev[0]))
                    self.file_event(r, "script in a temporary folder")
                    self.want(path, "script in a temporary folder", 0 if hidden_name(path) else 2)
        for path, r in twins.items():
            twin = "%s/%s" % (path.rsplit("/", 1)[0], base(path)[1:])
            if twin in paths and r.regular and (twin in scripts or path in scripts or self.types.get(twin, ("",))[0] == "elf"):
                f.add("FILE-TWIN", "HIGH" if twin.endswith("generate_curl_ca_bundle.sh") else "MEDIUM", C_FILES,
                      "Hidden copy next to a program or script: %s" % path,
                      "The Asnar\u00f6k attackers kept the original of a script they had changed under the same name with a dot in front.",
                      subject=twin, evidence=[ctx.ev("files/list", r.line, path)], attack=["T1564.001"], recommendation="Compare %s with %s." % (base(path), base(twin)))
                self.want(path, "hidden copy", 0)
                self.want(twin, "file with a hidden copy next to it", 0)
        if temp_scripts:
            f.add("FILE-TEMP-SCRIPT", "LOW", C_FILES, "Scripts in temporary folders: %d" % len(temp_scripts), "The firewall's own services may put some there.",
                  evidence=[e for _, e in temp_scripts], attack=["T1105"])
            for r, e in temp_scripts:
                e.text = r.path + " " + e.text
        suid = []
        for r in P.file_list(ctx.sec("files/suid")):
            suid.append(r.path)
            ev = [ctx.ev("files/suid", r.line, "%o uid=%s %s" % (max(r.mode, 0), r.uid, r.path))]
            h, n_before = self.sha.get(r.path, ("",))[0], len(f)
            if r.uid == "0" and r.mode & 0o4000 and h and h in shells and base(r.path) != "busybox" and not r.path.startswith(("/bin/", "/sbin/", "/usr/")):
                f.add("SUID-SHELL", "HIGH", C_PERSIST, "Copy of the shell that gives anyone full control: %s" % r.path, "", subject=r.path, evidence=ev, attack=["T1548.001"])
            elif is_temp(r.path) or hidden_name(r.path) or r.path.startswith(("/dev/", "/var/", "/root/", "/home/")):
                f.add("SUID-ODD", "HIGH" if r.uid == "0" else "MEDIUM", C_PERSIST, "Program with special rights in an unusual place: %s" % r.path, "",
                      subject=r.path, evidence=ev, attack=["T1548.001"], recommendation=PULL_HINT)
            if len(f) > n_before:
                self.want(r.path, "special rights in an unusual place", 0)
        if suid:
            ctx.inventory["programs with special rights (SUID/SGID)"] = sorted(suid)[:300]
            ctx.state["suid"] = sorted(suid)
        odd = []
        for n, line in enumerate(ctx.sec("files/odd_names").split("\n"), 1):
            if line.startswith("/dev/") and not line.startswith("/dev/shm/"):
                f.add("FILE-DEV", "MEDIUM", C_HIDDEN, "Ordinary file among the device files: %s" % line, "/dev should only hold devices.", subject=line,
                      evidence=[ctx.ev("files/odd_names", n, line)], attack=["T1564.001"], recommendation=PULL_HINT)
                self.want(line, "ordinary file among the device files", 1)
            elif line.startswith("/"):
                odd.append((n, line))
        serious = [x for x in odd if re.search(r"/(\.\.\.|\.\. |\. |\s)", x[1]) or is_temp(x[1])]
        if serious:
            f.add("FILE-ODDNAME", "MEDIUM", C_HIDDEN, "File names made to be overlooked: %d" % len(serious), "Names that look like '..', start with a space or end with one.",
                  evidence=[ctx.ev("files/odd_names", n, repr(x)) for n, x in serious], attack=["T1564.001"])
        for n, line in enumerate(ctx.sec("logs/listing").split("\n"), 1):
            if re.search(r"-> /dev/null\s*$", line):
                f.add("LOG-NULL", "HIGH", C_EVASION, "A log is thrown away: %s" % line.split(" -> ")[0].split()[-1], "The log file is a link to /dev/null.",
                      evidence=[ctx.ev("logs/listing", n, line)], attack=["T1070.002"])
        ctx.inventory["files listed"] = str(total)
        if total >= int(ctx.opts.get("max_files", 250000)):
            f.note("file list", "partial", "the list was cut off at %d files" % total)

    @staticmethod
    def day(t: int) -> str:
        return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if 0 < t < 4102444800 else "unknown"

    def file_event(self, r: P.FileRec, what: str) -> None:
        self.ctx.event(self.ctx.epoch(r.mtime), "files", what, r.path, "size %d" % r.size, self.ctx.rel("files/list"), r.line)

    def changed_files(self) -> None:
        """Program and web files in system folders that are newer than nearly all others there."""
        ctx, f = self.ctx, self.f
        rows = []
        for r in P.file_list(ctx.sec("files/list")):
            if r.regular and r.mtime > 0 and kb.in_dirs(r.path, kb.SYSTEM_DIRS):
                kind = self.types.get(r.path, ("", 0))[0]
                if kind or r.path.lower().endswith(kb.CODE_EXT):
                    rows.append(r)
        if len(rows) < 50:
            return
        times = sorted(r.mtime for r in rows)
        usual = times[int(len(times) * 0.97)] + 86400
        newer = [r for r in rows if r.mtime > usual]
        # files the firewall writes at every start have the time of the start
        if self.boot:
            b = self.boot.timestamp()
            newer = [r for r in newer if not b - 300 <= r.mtime <= b + 900]
        days: Dict[str, List[P.FileRec]] = defaultdict(list)
        for r in newer:
            days[self.day(r.mtime)[:10]].append(r)
            self.file_event(r, "system file changed")
            self.want(r.path, "changed after the rest of the system", 2)
        for d, items in sorted(days.items()):
            f.add("FILE-CHANGED", "MEDIUM", C_FILES, "%d program file(s) in system folders changed on %s, after the rest of the system" % (len(items), d),
                  "Nearly all others date from before %s. Hotfixes and updates also change files: compare the date with the update history, or compare "
                  "with a clean firewall (--baseline)." % self.day(usual)[:10], subject=d,
                  evidence=[ctx.ev("files/list", r.line, "%s  %s" % (self.day(r.mtime), r.path)) for r in items], attack=["T1505.003"])
        ctx.inventory["program files in system folders"] = "%d, nearly all from before %s" % (len(rows), self.day(usual)[:10])

    def copied(self) -> None:
        """Files copied from the firewall. For a program that was deleted while it runs, or that only
        exists in memory, this is the only place its hash appears."""
        ctx, f = self.ctx, self.f
        rows = []
        for n, line in enumerate(read_text(ctx.p("pulled/index.tsv"), 16 * MiB).split("\n"), 1):
            c = line.split("\t")
            if n == 1 or len(c) < 10:
                continue
            name, path, why, there, here, state = c[0], c[1], c[2], c[7], c[8], c[9]
            rows.append("%s: %s, %s" % (path, why, state))
            for h in dict.fromkeys(x for x in (there, here) if x):
                hit = ctx.iocs.match_hash(h)
                if hit:
                    f.add("FILE-IOC", ctx.ioc_severity(hit[2]), C_IOC, "Known-bad file: %s" % path, "%s %s, copied as pulled/%s. Source: %s" % (
                        hit[0].upper(), h, name, "; ".join(hit[2])), subject=path, evidence=[Evidence("pulled/index.tsv", n, h)], recommendation=PULL_HINT)
                    break
            if there or here:
                ctx.observe({32: "md5", 64: "sha256"}.get(len(there or here), "sha256"), there or here, "copied file " + path)
        if rows:
            ctx.inventory["files copied for a closer look"] = rows

    # ------------------------------------------------------------------ disk copy
    def disk(self) -> None:
        """Results of xgs_disk.py: the state of the copy, partitions, free space, recovered files."""
        ctx, f = self.ctx, self.f
        checked = [line.split("\t") for line in read_text(ctx.p("disk/verify.txt"), 1 * MiB).split("\n") if line.startswith(("ok\t", "MISMATCH\t"))]
        wrong = [c[1] for c in checked if c[0] != "ok"]
        if wrong:
            f.note("disk copy", "partial", "does not match the hash taken when the disk was copied: %s. It was changed or damaged since then: do not rely on it" % ", ".join(wrong))
        elif checked:
            f.note("disk copy", "ok", "%d image(s) match the hash taken when the disk was copied" % len(checked))
        record = read_text(ctx.p("disk/evidence.txt"), 4 * MiB) if ctx.mode == "disk" else ""
        if record and ctx.case_info.get("copy_status") != "complete":
            f.note("disk copy", "partial", "the copy was not complete when it was made (disk/evidence.txt)")
        if ctx.case_info.get("copy_method", "").startswith("live"):
            f.note("disk copy", "partial", "made while the firewall was running, so parts of it can contradict each other")
        for line in record.split("\n"):
            d = P.fields(line)
            if line.startswith("disk: ") and (d.get("verified") != "yes" or d.get("bad_sectors", "0") != "0"):
                f.note("disk %s" % d.get("name"), "partial", "verified after copying: %s, unreadable sectors: %s" % (d.get("verified", "?"), d.get("bad_sectors", "?")))
            elif line.startswith("skipped: ") and d.get("reason") != "usb_disk":
                f.note("disk %s" % d.get("name"), "missing", "not copied: %s" % d.get("reason", "?").replace("_", " "))
        rows = []
        for n, line in enumerate(read_text(ctx.p("disk/partitions.tsv"), 4 * MiB).split("\n"), 1):
            c = line.split("\t")
            if n == 1 or len(c) < 7:
                continue
            rows.append("%s %s: %s, %s%s" % (c[0], c[1], c[4], c[5], " - " + c[6] if c[6] else ""))
            if c[5] in ("encrypted", "unreadable", "unknown") or "not readable" in c[6]:
                f.note("partition %s" % c[1], "missing", "%s: its files could not be read" % (c[6] or c[4]))
        if rows:
            ctx.inventory["partitions"] = rows
        elsewhere = [line.split("\t") for line in read_text(ctx.p("disk/unread_areas.tsv"), 4 * MiB).split("\n")[1:] if line]
        if elsewhere:
            ctx.inventory["areas outside all file systems"] = ["%s offset %s: %.1f MiB, %s" % (c[0], c[1], int(c[2]) / MiB, c[3]) for c in elsewhere if len(c) >= 4]
        if ctx.mode == "disk" and not ctx.sec("files/list", 4096).strip():
            f.unread = True
        self.raw_hits()
        rec = [line.split("\t") for line in read_text(ctx.p("carved/index.tsv"), 64 * MiB).split("\n")[1:] if line]
        if rec:
            kinds = Counter(c[3] for c in rec if len(c) >= 6)
            ctx.inventory["recovered deleted files"] = "%d (%s), listed in carved/index.tsv" % (len(rec), ", ".join("%d %s" % (v, k) for k, v in kinds.most_common()))
            for n, c in enumerate(rec, 2):
                hit = ctx.iocs.match_hash(c[5]) if len(c) >= 6 else None
                if hit:
                    f.add("RAW-CARVED", ctx.ioc_severity(hit[2]), C_IOC, "Deleted known-bad file recovered: %s" % c[0], "From %s offset %s. Source: %s" % (
                        c[1], c[2], "; ".join(hit[2])), subject=c[0], evidence=[Evidence("carved/index.tsv", n, "\t".join(c))], attack=["T1070.004"])
        for line in read_text(ctx.p("disk/notes.txt"), 1 * MiB).split("\n"):
            status, _, rest = line.partition("\t")
            area, _, detail = rest.partition("\t")
            if status in ("ok", "partial", "missing", "skipped"):
                f.note(area, status, detail)
        layout = [line for line in read_text(ctx.p("disk/boot_areas.tsv"), 1 * MiB).split("\n")[1:] if line]
        if layout:
            ctx.state["boot areas"] = {" ".join(x.split("\t")[:2]): x.split("\t")[-1] for x in layout}

    def raw_hits(self) -> None:
        """Known-bad values anywhere on the disk. Text alone proves little: every Sophos Firewall holds block lists
        and checks for past attacks, with the same values in them. So the text around each one decides."""
        ctx, f = self.ctx, self.f
        names = {v.lower() for kind in ("file_name", "file_path") for v in ctx.iocs.values[kind]}
        hits: Dict[str, Dict[str, List[Evidence]]] = defaultdict(lambda: defaultdict(list))
        for n, line in enumerate(read_text(ctx.p("disk/raw_hits.tsv"), 64 * MiB).split("\n"), 1):
            c = line.split("\t")
            if n > 1 and len(c) >= 5:
                hits[c[2]][raw_context(c[4], c[2], names)].append(Evidence("disk/raw_hits.tsv", n, "%s offset %s, %s: %s" % (c[0], c[1], c[3], c[4])))
        for value, by in sorted(hits.items()):
            refs = self.refs_of(value)
            evs = by["used"] + by["listed"] + by["alone"]
            places = list(dict.fromkeys(e.text.split(", ", 1)[1].split(": ")[0] for e in evs))
            level = ctx.ioc_severity(refs)
            if by["used"]:
                title, why = "Known-bad value in use on the raw disk", "In %d of them a command or a link uses it. Free space holds remains of deleted files" % len(by["used"])
            elif by["listed"]:
                level, title = "INFO", "Known-bad value in a block list or check"
                why = "%d of them are lists or searches meant to find or block it, as Sophos's own updates bring them%s. Nothing here uses it" % (
                    len(by["listed"]), "; %d hold only the value, as the database of such a list does" % len(by["alone"]) if by["alone"] else "")
            else:
                level, title = {"CRITICAL": "HIGH"}.get(level, "MEDIUM"), "Known-bad value found on the raw disk"
                why = "Only the value is there, without a command that uses it: the database of a block list looks like this, and so does a program that contains it. Look at the file"
            f.add("RAW-IOC", level, C_IOC, "%s: %s" % (title, value), "%d place(s): %s%s. %s. Source: %s" % (
                len(evs), ", ".join(places[:4]), " and %d more" % (len(places) - 4) if len(places) > 4 else "", why, "; ".join(refs)),
                subject=value, evidence=evs, attack=["T1070.004"] if by["used"] else [])

    def refs_of(self, value: str) -> List[str]:
        v = value.lower()
        for kind in ("domain", "ip", "url", "file_name", "file_path", "sha256", "sha1", "md5", "email", "process"):
            r = self.ctx.iocs.values[kind].get(v) or self.ctx.iocs.values[kind].get(value)
            if r:
                return r
        return ["indicator list"]

    # ------------------------------------------------------------------ logs
    def logs(self) -> None:
        ctx, f = self.ctx, self.f
        folder = ctx.p("collected/logs")
        if not os.path.isdir(folder):
            return
        year = (ctx.acq_time or dt.datetime.now(dt.timezone.utc)).year
        logins: Counter = Counter()
        fails: Counter = Counter()
        first: Dict[Tuple, Tuple[str, int, str]] = {}
        injected: Dict[Tuple[str, str], List[Evidence]] = defaultdict(list)
        ranges = []
        budget = 512 * MiB
        for path in walk_files(folder):
            rel = os.path.relpath(path, ctx.case)
            if not path.endswith(".log") or budget <= 0:
                continue
            budget -= os.path.getsize(path)
            start = end = None
            for n, line in iter_lines(path):
                low = line.lower()
                if start is None or n % 2000 == 0:
                    t = self.log_time(line, year)
                    start, end = start or t, t or end
                m = re.search(r"Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2(?:: \S+ (SHA256:\S+))?)?", line)
                if m:
                    key = (m.group(2), m.group(3), m.group(1) + (" " + m.group(4) if m.group(4) else ""))
                    logins[key] += 1
                    first.setdefault(key, (rel, n, line))
                    ctx.event(self.log_time(line, year), base(path), "SSH login", "%s from %s" % (m.group(2), m.group(3)), key[2], rel, n)
                    ctx.observe("ip", m.group(3), "SSH login")
                elif "failed password for" in low or "invalid user" in low:
                    m = re.search(r"from (\S+) port", line)
                    if m:
                        fails[m.group(1)] += 1
                if "%" in line or "wget" in low or "curl" in low or "/dev/tcp" in low or "base64" in low:
                    text = re.sub(r"%([0-9A-Fa-f]{2})", lambda h: chr(int(h.group(1), 16)), line).replace("+", " ")
                    for r in kb.commands(text):
                        injected[(rel, r.what)].append(Evidence(rel, n, text[:400]))
                        ctx.event(self.log_time(line, year), base(path), "command in log", r.what, text[:300], rel, n)
            if start:
                ranges.append("%s: %s to %s" % (base(path), start.strftime("%Y-%m-%d"), (end or start).strftime("%Y-%m-%d")))
        for (rel, what), evs in injected.items():
            f.add("LOG-COMMAND", "MEDIUM", C_NET, "Log %s shows a command that %s" % (base(rel), what),
                  "It can be an attack, a blocked attempt, or a support action. Read the lines.", subject=rel, evidence=evs, attack=["T1190"])
        public = {k: v for k, v in logins.items() if P.is_public(k[1])}
        if logins:
            ctx.inventory["SSH logins in the logs"] = ["%dx %s from %s (%s)" % (n, u, ip, how) for (u, ip, how), n in logins.most_common(100)]
        if public:
            f.add("LOG-SSH-PUBLIC", "MEDIUM", C_ACCESS, "SSH logins from internet addresses: %d" % sum(public.values()),
                  "SSH should not be reachable from the internet. Check that every address is yours.",
                  evidence=[Evidence(first[k][0], first[k][1], "%dx %s" % (n, sanitize(first[k][2], 250))) for k, n in Counter(public).most_common(25)],
                  attack=["T1078.003"])
        if fails:
            ctx.inventory["failed SSH logins"] = ["%dx from %s" % (n, ip) for ip, n in fails.most_common(20)]
        if ranges:
            ctx.inventory["logs cover"] = sorted(ranges)

    def log_time(self, line: str, year: int) -> Optional[dt.datetime]:
        m = re.search(r"(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(Z)?", line[:120])
        try:
            if m:
                t = dt.datetime(*(int(x) for x in m.groups()[:6]))
                return t.replace(tzinfo=dt.timezone.utc) if m.group(7) else t
            m = re.search(r"\b([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d)(?: (\d{4}))?\b", line[:120])
            if m:
                t = dt.datetime.strptime("%s %s %s:%s:%s %d" % (m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), int(m.group(6) or year)),
                                         "%b %d %H:%M:%S %Y")
                if not m.group(6) and self.ctx.acq_time and t > self.ctx.acq_time.replace(tzinfo=None) + dt.timedelta(days=2):
                    t = t.replace(year=year - 1)     # no year in the log, and the date would be in the future
                return t
        except ValueError:
            pass
        return None

    # ------------------------------------------------------------------ YARA and ClamAV
    def scanners(self) -> None:
        ctx, f = self.ctx, self.f
        folder = ctx.p("scans")
        names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
        for name in names:
            rel = "scans/" + name
            if name.startswith("yara_") and name.endswith(".txt"):
                hits: Dict[Tuple[str, str], int] = {}
                for n, line in iter_lines(ctx.p(rel)):
                    m = re.match(r"^(\w+) (/?\S.*)$", line)
                    if m:
                        hits.setdefault((m.group(1), m.group(2)), n)
                for (rule, path), n in hits.items():
                    m = re.match(r"^XFA_(CRIT|HIGH|MED|LOW)_(.+)$", rule)
                    sev = {"CRIT": "CRITICAL", "HIGH": "HIGH", "MED": "MEDIUM", "LOW": "LOW"}[m.group(1)] if m else "HIGH"
                    f.add("YARA", sev, C_SCANNER if sev != "CRITICAL" else C_IOC, "YARA rule %s matches %s" % (m.group(2) if m else rule, path),
                          "Rules file: %s" % name[5:-4], subject=path, evidence=[Evidence(rel, n, "%s %s" % (rule, path))], recommendation=PULL_HINT)
                err = read_text(ctx.p(rel[:-4] + ".err"), 65536).strip()
                f.note("YARA %s" % name[5:-4], "partial" if err else "ok", "%d match(es)%s" % (len(hits), "; messages in %s.err" % rel[:-4] if err else ""))
            elif name == "clamav.txt":
                n_hits = 0
                for n, line in iter_lines(ctx.p(rel)):
                    m = re.match(r"^(.*): (.+) FOUND$", line)
                    if m:
                        n_hits += 1
                        f.add("CLAMAV", "HIGH", C_SCANNER, "ClamAV detects %s in %s" % (m.group(2), m.group(1)), "", subject=m.group(1),
                              evidence=[Evidence(rel, n, line)], recommendation=PULL_HINT)
                more = "clamav.err" in names
                f.note("ClamAV", "partial" if more else "ok", "%d detection(s)%s" % (n_hits, "; messages in scans/clamav.err" if more else ""))
        if "clamav.err" in names and "clamav.txt" not in names:
            f.note("ClamAV", "missing", "the scan failed, see scans/clamav.err")
        if not any(x.startswith("yara_") for x in names):
            f.note("YARA", "skipped", "no YARA results in this case")


def baseline_findings(ctx: Context, res: Dict[str, object]) -> None:
    """Differences from an earlier case or a clean firewall that deserve a finding of their own."""
    areas = res["areas"]
    same = res["same_firmware"]
    rules = [("files", "added", "BASE-NEWFILE", "MEDIUM", C_FILES, "%d file(s) in system folders do not exist on the comparison system", "T1105"),
             ("files", "changed", "BASE-FILE", "MEDIUM", C_FILES, "%d file(s) in system folders differ from the comparison system", "T1505.003"),
             ("modules", "added", "BASE-MODULE", "MEDIUM", C_PERSIST, "%d kernel module(s) are not loaded on the comparison system", "T1547.006"),
             ("accounts", "added", "BASE-ACCOUNT", "MEDIUM", C_ACCESS, "%d account(s) do not exist on the comparison system", "T1136.001"),
             ("ssh keys", "added", "BASE-KEY", "MEDIUM", C_ACCESS, "%d SSH key(s) do not exist on the comparison system", "T1098.004"),
             ("scheduled jobs", "added", "BASE-JOB", "MEDIUM", C_PERSIST, "%d scheduled job(s) do not exist on the comparison system", "T1053.003"),
             ("suid", "added", "BASE-SUID", "MEDIUM", C_PERSIST, "%d program(s) with special rights do not exist on the comparison system", "T1548.001"),
             ("ssh libraries", "added", "BASE-SSHLIB", "HIGH", C_HIDDEN, "The SSH server has loaded %d file(s) more than on the comparison system", "T1574.006"),
             ("firmware volumes", "changed", "BASE-FIRMWARE", "HIGH", C_FIRMWARE, "%d part(s) of the UEFI firmware differ from the comparison system", "T1542.001"),
             ("boot areas", "changed", "BASE-BOOT", "MEDIUM", C_FIRMWARE, "%d boot area(s) on the disk differ from the comparison system", "T1542.003")]
    bios = areas.get("hardware: bios")
    for area, kind, rule, sev, cat, title, attack in rules:
        items = (areas.get(area) or {}).get(kind) or []
        if not items:
            continue
        if same is False and area in ("files", "modules", "suid", "ssh libraries", "boot areas"):
            sev = "LOW"
        if area == "firmware volumes" and bios:
            sev = "LOW"     # a different BIOS version explains it
        note = "" if same else " The firmware versions differ, which explains many differences." if same is False else " It is not known whether the versions are the same."
        ctx.f.add(rule, sev, cat, title % len(items), "Hotfixes and different settings can cause this too." + note, subject=area,
                  evidence=[Evidence("analysis/baseline_compare.txt", 0, x) for x in items], attack=[attack])
