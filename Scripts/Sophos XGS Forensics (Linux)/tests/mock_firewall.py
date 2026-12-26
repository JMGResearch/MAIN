#!/usr/bin/env python3
"""A stand-in for the text a Sophos Firewall shows over SSH or on its console: password prompt, the
numbered menus, and "Advanced Shell" (BusyBox ash, or dash). Used by the tests only.

Environment: MOCK_LOG (what was typed at the menus), MOCK_SHELL (command for the shell), MOCK_PROMPT,
MOCK_MENU=other (a menu without the known entries), MOCK_NOISE=1 (system messages land on top of the first
menu and the shell prompt)."""
import os
import signal
import subprocess
import sys
import termios

MAIN = """
Sophos Firewall
===============
Main Menu

    1.  Network  Configuration
    2.  System   Configuration
    3.  Route    Configuration
    4.  Device Console
    5.  Device Management
    6.  VPN Management
    7.  Shutdown/Reboot Device
    0.  Exit

    Select Menu Number [0-7]: """
DEVICE = """
Sophos Firewall
===============
Device Management

    1.  Reset to Factory Defaults
    2.  Show Firmware(s)
    3.  Advanced Shell
    4.  Flush Device Reports
    0.  Exit

    Select Menu Number [0-4]: """


OTHER = MAIN.replace("Device Management", "Appliance Settings").replace("Device Console", "Command Line")


def log(text):
    if os.environ.get("MOCK_LOG"):
        with open(os.environ["MOCK_LOG"], "a") as fh:
            fh.write(text + "\n")


def noise(command):
    if os.environ.get("MOCK_NOISE"):
        subprocess.Popen(["sh", "-c", command], stdin=subprocess.DEVNULL)


def ask(prompt, echo=True):
    old = termios.tcgetattr(0)
    if not echo:
        new = termios.tcgetattr(0)
        new[3] &= ~termios.ECHO
        termios.tcsetattr(0, termios.TCSANOW, new)
    os.write(1, prompt.replace("\n", "\r\n").encode())
    line = b""
    while not line.endswith(b"\n"):
        c = os.read(0, 1)
        if not c:
            sys.exit(0)
        line += c
    termios.tcsetattr(0, termios.TCSANOW, old)
    os.write(1, b"\r\n")
    return line.decode().strip()


def main():
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    if ask("admin@firewall's password: ", echo=False) != "test":
        print("Permission denied")
        sys.exit(255)
    noise("sleep 0.3; echo '[  123.456] made-up kernel message'")
    while True:
        n = ask("\x1b[2J\x1b[H\x1b]0;evil title\x07" + (OTHER if os.environ.get("MOCK_MENU") == "other" else MAIN))
        log("main " + n)
        if n == "0":
            print("bye")
            return
        if n != "5":
            continue
        n = ask(DEVICE)
        log("device " + n)
        if n == "3":
            env = dict(os.environ, PS1=os.environ.get("MOCK_PROMPT", "XGS2100_RL01_SFOS 21.0.0 GA-Build169# "), HISTFILE="/dev/null")
            noise("sleep 1; echo '[  123.789] made-up message of a program'")
            subprocess.call(os.environ.get("MOCK_SHELL", "busybox ash").split(), env=env)
            os.tcsetpgrp(0, os.getpgrp())       # the shell, in a PID namespace of its own, cannot give the terminal back


if __name__ == "__main__":
    main()
