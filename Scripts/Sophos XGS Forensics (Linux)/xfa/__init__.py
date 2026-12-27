"""xfa - XGS firewall analyzer.

Offline, standard-library-only analysis of a case folder written by xgs_forensic.sh. Everything
read from a case is treated as untrusted data from a possibly hostile firewall: it is parsed, never
executed, and every size is bounded.
"""

VERSION = "1.1.0"
