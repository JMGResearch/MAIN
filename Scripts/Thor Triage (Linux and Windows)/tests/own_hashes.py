#!/usr/bin/env python3
"""The scripts contain the patterns that they look for, and so do their tests. To not report copies of these files, each
script has a list of their hashes. Their names would not do, because malware can use those too. After any change, run:

    python3 tests/own_hashes.py                 write the hashes of the files as they are now into the scripts
    python3 tests/own_hashes.py --check         only tell which ones are wrong
    python3 tests/own_hashes.py --release 2.1   also keep the hashes of version 2.1. Do this before the first change after it

A hash is the SHA256 of a file without carriage returns and without blanks at its ends.
"""
import hashlib
import os
import re
import sys

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = ("tests/fake_windows.py", "tests/own_hashes.py", "tests/test_linux_triage.py", "tests/test_windows_disk.py")
# Each script and the files that it knows. The order matters, because the hashes are part of the files.
KNOWN = (("Invoke-ThorTriage.ps1", ("tests/Test-WindowsTriage.ps1",)),
         ("windows-disk.py", ("Invoke-ThorTriage.ps1", "tests/Test-WindowsTriage.ps1")),
         ("linux-triage.py", ("scan-disk.sh", "thor-triage.sh", "windows-disk.py") + TESTS))
LINE = re.compile(r"(?m)^ +(['\"])([0-9a-f]{64})\1,?  # (.+)\n")


def read(name):
    with open(os.path.join(TOP, name), encoding="utf-8") as f:
        return f.read()


def number(name):
    return hashlib.sha256(read(name).strip().encode()).hexdigest()


def update(write=True, release=""):
    """Returns what was wrong."""
    wrong = []
    for script, names in KNOWN:
        body = read(script)
        lines = list(LINE.finditer(body))
        entries = [(m.group(3), m.group(2)) for m in lines]
        present = [(name, number(name)) for name in names]
        wrong += ["%s has a wrong hash for %s" % (script, name) for name, value in present if (name, value) not in entries]
        if write:
            earlier = [e for e in entries if e[0] not in names]
            if release:
                earlier += [("%s %s" % (release, name), number(name)) for name in (script,) + names]
            shape = '    "%s",  # %s\n' if script.endswith(".py") else "    '%s'  # %s\n"
            with open(os.path.join(TOP, script), "w", encoding="utf-8") as f:
                f.write(body[:lines[0].start()] + "".join(shape % (value, name) for name, value in earlier + present) + body[lines[-1].end():])
    return wrong


if __name__ == "__main__":
    problems = update("--check" not in sys.argv, sys.argv[sys.argv.index("--release") + 1] if "--release" in sys.argv else "")
    print("\n".join(problems) or "all hashes are right")
    sys.exit(bool(problems) and "--check" in sys.argv)
