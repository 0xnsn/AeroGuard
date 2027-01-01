"""Shared severity classification for AeroGuard.

A security alert (critical/high) needs analyst attention; every other
severity is an operational event. score.py and report.py use this one
definition so their counts always agree.
"""
SECURITY_SEVERITIES = frozenset({"critical", "high"})


def is_security(severity):
    """True for a security alert, False for an operational event."""
    return severity in SECURITY_SEVERITIES
