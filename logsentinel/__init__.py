"""LogSentinel - a small, dependency-free detector for Linux auth logs.

Reads ``auth.log`` (classic syslog or rsyslog ISO timestamps), turns lines
into typed events, runs a battery of intrusion detectors over them, and
reports risk-scored findings with the exact evidence lines - console,
markdown, JSON and SARIF. Ships a synthetic "night of the attack" generator
so every number in the README is reproducible offline, and a loopback
dashboard that re-scans the log as you look at it.

Honest scope: single host, auth logs only, heuristic detectors - not a SIEM.
"""

__version__ = "1.1.0"

__all__ = ["__version__"]
