#!/usr/bin/env python3
"""Split the recorded output of xgs_collect.sh into one file per section and check every hash.

usage: xgs_unpack.py OUTPUT.txt CASE_FOLDER

xgs_session.py uses the same code while it is connected to a firewall.
"""
import base64
import binascii
import hashlib
import os
import re
import sys

NAME = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?")


class Section:
    """One block of collector output. state: ok, DAMAGED, not hashed, not decoded or incomplete."""

    def __init__(self, name, enc, data, rc, state):
        self.name, self.enc, self.data, self.rc, self.state = name, enc, data, rc, state


def decode(data, enc):
    if enc in ("b64", "ossl"):
        return base64.b64decode(b"".join(data.split()))
    if enc == "uu":
        return base64.b64decode(b"".join(data.split(b"\n")[1:-1]).replace(b"====", b""))
    if enc == "hex":
        return bytes.fromhex(data.decode("ascii"))
    return data


def finish_section(name, enc, raw, want):
    """raw: everything between the BEGIN and END lines, including the @@rc line."""
    data, sep, rc = raw.rpartition(b"\n@@rc=")
    if want is None:        # the line that ends the section did not arrive
        return Section(name, "raw", data if sep else raw, "", "DAMAGED")
    if not sep:
        return Section(name, enc, raw, "", "incomplete")
    algo = {64: hashlib.sha256, 32: hashlib.md5}.get(len(want))
    state = "not hashed" if want == "none" else "DAMAGED"
    if algo and algo(raw).hexdigest() == want:
        state = "ok"
    try:
        data = decode(data, enc)
    except (ValueError, binascii.Error):
        state = "not decoded" if state != "DAMAGED" else state
    return Section(name, enc, data, rc.decode("ascii", "replace"), state)


class Parser:
    """Finds the collector's sections in a stream that is fed in pieces of any size.

    Messages that the system prints into the stream damage a section, or the lines around it. The
    parser then goes on at the next line that carries its marker. It does not do that for the marker
    "local" of a run by hand: a file on the firewall could contain it and pretend to be a section.

    feed() returns a list of events: ("start", version), ("begin", name), ("section", Section),
    ("done", ""), ("ready", "") and ("bye", ""). Anything else in the stream is ignored."""

    def __init__(self, nonce=None):
        self.nonce = nonce.encode() if nonce else None
        self.buf = bytearray()
        self.crlf = False      # a terminal turns every newline into CR LF
        self.held = b""        # a CR at the end of a piece, until it is clear what follows it
        self.current = None    # (name, encoding) of the section being received
        self.pos = 0
        self.started = self.done = False

    def feed(self, chunk):
        if self.crlf:
            chunk = self.held + chunk
            self.held = b""
            if chunk.endswith(b"\r"):
                chunk, self.held = chunk[:-1], b"\r"
            chunk = chunk.replace(b"\r\n", b"\n")
        self.buf += chunk
        events = []
        while self._step(events):
            pass
        return events

    def _step(self, events):
        if not self.started:
            m = re.search(rb"\n@@(" + (re.escape(self.nonce) if self.nonce else rb"\w+") + rb") START (\S+)(\r?)\n", self.buf)
            if not m:
                del self.buf[:max(0, len(self.buf) - 400)]
                return False
            self.nonce, self.started = m.group(1), True
            self.line = re.compile(rb"\n@@" + re.escape(self.nonce) + rb" (BEGIN (\S+) (\w+)|END (\S+) \S+|DONE|READY|BYE)\n")
            events.append(("start", m.group(2).decode("ascii", "replace")))
            rest = bytes(self.buf[m.end():])
            if m.group(3):
                self.crlf = True
                if rest.endswith(b"\r"):
                    rest, self.held = rest[:-1], b"\r"
                rest = rest.replace(b"\r\n", b"\n")
            self.buf = bytearray(b"\n" + rest)
            return True
        if self.current is None:
            m = self.line.search(self.buf)
            if not m:
                del self.buf[:max(0, len(self.buf) - 4096)]
                return False
            word = m.group(1).split()[0].decode().lower()
            if word != "begin":
                self.done = self.done or word in ("done", "ready")
                events.append((word, "") if word != "end" else ("section", Section(m.group(4).decode("ascii", "replace"), "raw", b"", "", "DAMAGED")))
                del self.buf[:m.end() - 1]     # its last newline can start the next marker
                return True
            self.current = (m.group(2).decode("ascii", "replace"), m.group(3).decode())
            events.append(("begin", self.current[0]))
            del self.buf[:m.end()]
            self.pos = 0
            return True
        name, enc = self.current
        mark = b"\n@@" + self.nonce + b" END " + name.encode("ascii", "replace") + b" "
        i = self.buf.find(mark, self.pos)
        if self.nonce != b"local":
            m = self.line.search(self.buf, self.pos, i + 1 if i >= 0 else len(self.buf))
            if m:
                events.append(("section", finish_section(name, enc, bytes(self.buf[:m.start()]), None)))
                del self.buf[:m.start()]
                self.current = None
                return True
        if i < 0:
            self.pos = max(0, len(self.buf) - 400)      # longer than any line with a marker
            return False
        j = self.buf.find(b"\n", i + len(mark))
        if j < 0:
            self.pos = i
            return False
        want = bytes(self.buf[i + len(mark):j]).decode("ascii", "replace")
        events.append(("section", finish_section(name, enc, bytes(self.buf[:i]), want)))
        del self.buf[:j]
        self.current = None
        return True

    def pending(self):
        """What has arrived of a section that never ended (connection lost, collection stopped)."""
        if self.current is None:
            return None
        name, enc = self.current
        self.current = None
        return Section(name, enc if enc == "raw" else "raw", bytes(self.buf), "", "incomplete")


class Store:
    """Writes sections below a folder and keeps the list of what was received."""

    def __init__(self, folder):
        self.folder = folder
        self.rows = []
        self.names = {}

    def save(self, sec, again=False):
        """again: this section was asked for once more, so it takes the place of the first one."""
        if not NAME.fullmatch(sec.name) or ".." in sec.name:
            return None
        row, n = self.names.get(sec.name, (len(self.rows), 0))
        if n and again:
            name = sec.name
            os.unlink(os.path.join(self.folder, self.rows[row][1]))
        else:
            self.names[sec.name] = (row, n + 1)
            name = sec.name if n == 0 else "%s.%d" % (sec.name, n + 1)
            row = len(self.rows)
            self.rows.append(None)
        rel = name if sec.enc != "raw" or "." in name else name + ".txt"
        path = os.path.join(self.folder, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(sec.data)
        self.rows[row] = (hashlib.sha256(sec.data).hexdigest(), rel, len(sec.data), sec.rc, sec.state)
        return path

    def write_index(self):
        with open(os.path.join(self.folder, "SHA256SUMS"), "w") as f:
            f.writelines("%s  %s\n" % (r[0], r[1]) for r in self.rows)
        with open(os.path.join(self.folder, "sections.tsv"), "w") as f:
            f.write("section\tbytes\texit_code\ttransfer\n")
            f.writelines("%s\t%d\t%s\t%s\n" % r[1:] for r in self.rows)

    def count(self, state):
        return sum(r[4] == state for r in self.rows)


def unpack(paths, folder):
    """Split one or more recordings into folder. Returns (store, finished); finished is None if a
    recording holds no collector output."""
    store, finished = Store(folder), True
    for path in paths:
        parser = Parser()
        with open(path, "rb") as f:
            events = parser.feed(b"\n")
            for chunk in iter(lambda: f.read(1 << 20), b""):
                events += parser.feed(chunk)
                for kind, value in events:
                    if kind == "start":
                        os.makedirs(folder, mode=0o700, exist_ok=True)
                    elif kind == "section" and (not parser.done or value.state == "ok" or value.name not in store.names):
                        store.save(value, again=parser.done)
                events = []
        if not parser.started:
            return store, None
        rest = parser.pending()
        if rest:
            store.save(rest)
        finished = finished and parser.done
    store.write_index()
    return store, finished


def main():
    if len(sys.argv) != 3 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    case = sys.argv[2]
    if os.path.exists(case):
        sys.exit("already exists: " + case)
    store, finished = unpack([sys.argv[1]], case)
    if finished is None:
        sys.exit("no collector output found in " + sys.argv[1])
    print("%d sections saved to %s, %d damaged, %d incomplete. Collection %s." % (
        len(store.rows), case, store.count("DAMAGED"), store.count("incomplete"), "finished" if finished else "DID NOT FINISH"))


if __name__ == "__main__":
    main()
