#!/bin/sh
# The one command to check this Linux PC: runs everything, then opens the report.
#
#   thor-triage             all checks, with THOR Lite if it is installed (can take hours)
#   thor-triage quick       the same without THOR Lite
#   thor-triage --accept    the last report is reviewed, later ones only count what is new
#
# Any other options go to linux-triage.py as they are. How to install it is in README.md.
here=$(dirname "$(readlink -f "$0")")
newest() { ls -t "$here"/triage-linux/run-*/report.html 2>/dev/null | head -n 1; }

if [ "$1" = quick ]; then
    shift
elif [ $# -eq 0 ] && [ -f "$here/thor-linux/thor-lite-linux-64" ]; then
    set -- --thor
fi
before=$(newest)
sudo python3 -I "$here/linux-triage.py" "$@"
code=$?
report=$(newest)
# Browsers refuse to run as root, and without a desktop there is none.
if [ "$report" != "$before" ] && [ "$(id -u)" -ne 0 ] && [ -n "$DISPLAY$WAYLAND_DISPLAY" ]; then
    xdg-open "$report"
fi
exit $code
