"""mfa - mobile forensic analyzer.

Offline, standard-library-only analysis of a case folder written by android_forensic.sh or
ios_forensic.sh. Everything read from a case is treated as untrusted data from a possibly
hostile device: it is parsed, never executed, and every size is bounded.
"""

VERSION = "2.0.0"
