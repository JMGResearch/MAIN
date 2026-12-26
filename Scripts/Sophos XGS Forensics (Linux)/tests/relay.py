#!/usr/bin/env python3
"""Sits between the session driver and the fake firewall and spoils the line on purpose.

  relay.py loss N CMD...     swallow one character after N characters were typed (once)
  relay.py cut N CMD...      hang up after N bytes of output
  relay.py noise N CMD...    print a system message into the output after N bytes and four more times
  relay.py serial PATH CMD.. offer CMD on a pseudo terminal that stands for a serial port; its name
                             is written to PATH
"""
import errno
import os
import pty
import select
import sys
import termios
import tty


def main():
    mode, arg, cmd = sys.argv[1], sys.argv[2], sys.argv[3:]
    pid, fw = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    if mode == "serial":
        near, far = pty.openpty()
        tty.setraw(far)
        with open(arg + ".tmp", "w") as fh:
            fh.write(os.ttyname(far))
        os.rename(arg + ".tmp", arg)
        rd = wr = near
    else:
        limit = int(arg)
        if os.isatty(0):
            tty.setraw(0, termios.TCSANOW)
        rd, wr = 0, 1
    typed = shown = noises = 0
    while True:
        r, _, _ = select.select([rd, fw], [], [])
        if rd in r:
            data = os.read(rd, 1024)
            if not data:
                return
            if mode == "loss" and typed <= limit < typed + len(data):
                i = limit - typed
                typed += len(data)
                data = data[:i] + data[i + 1:]
            else:
                typed += len(data)
            while data:
                data = data[os.write(fw, data):]
        if fw in r:
            try:
                data = os.read(fw, 65536)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                return
            if not data:
                return
            if mode == "noise" and noises < 5 and shown + len(data) > limit:
                i = max(0, limit - shown)
                noises, limit = noises + 1, limit + 17011
                data = data[:i] + b"[  123.456789] made-up system message\r\n" + data[i:]
            shown += len(data)
            if mode == "cut" and shown > limit:
                return
            while data:
                data = data[os.write(wr, data):]


if __name__ == "__main__":
    main()
