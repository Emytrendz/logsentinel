"""Parse Linux auth logs into typed events.

Two timestamp shapes are supported, and both are auto-detected per line:

- classic syslog:        ``Dec 24 02:11:03 web01 sshd[4321]: Failed password ...``
- rsyslog ISO:           ``2026-12-24T02:11:03.123456+00:00 web01 sshd[4321]: ...``

Classic timestamps carry no year; callers pass ``year=`` to pin one (CI and
tests pass the generator's year, otherwise the current year is assumed).

An event is a plain dict so reports and detectors stay dependency-free:

``{ts, host, app, pid, kind, user, src_ip, method, invalid_user, raw}``
"""

from __future__ import annotations

import datetime as _dt
import re

# Event kinds
AUTH_FAIL = "auth_fail"
AUTH_SUCCESS = "auth_success"
INVALID_USER = "invalid_user"
SUDO_FAIL = "sudo_fail"
SUDO_CMD = "sudo_cmd"
SESSION_OPEN = "session_open"
SESSION_CLOSE = "session_close"
OTHER = "other"

_MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}

_CLASSIC = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s(.*)$")
_ISO = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s(.*)$")

# sshd message shapes
_RE_FAILED = re.compile(
    r"Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)")
_RE_INVALID = re.compile(r"Invalid user (\S+) from (\S+)(?: port (\d+))?")
_RE_ACCEPTED = re.compile(
    r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")
_RE_SESSION_OPEN = re.compile(
    r"session opened for user (\S+)(?: by \(uid=\d+\))?")
_RE_SESSION_CLOSE = re.compile(r"session closed for user (\S+)")
# sudo / su
_RE_SUDO_FAIL = re.compile(
    r"pam_unix\((sudo|su(?:\S*)?):auth\): authentication failure.*?(?:user=(\S+)|ruser=(\S+))")
_RE_SUDO_CMD = re.compile(
    r"(?:USER=(\S+))?\s*[; ]\s*(?:USER=(\S+)\s*;)?\s*COMMAND=(.*)$")
_RE_SUDO_USER = re.compile(r"^\s*(\S+)\s*:\s.*?USER=(\S+)\s*;.*?COMMAND=(.*)$")


def _timestamp_classic(mon: str, day: str, hh: str, mm: str, ss: str, year: int) -> _dt.datetime:
    return _dt.datetime(year, _MONTHS[mon], int(day), int(hh), int(mm), int(ss))


def _timestamp_iso(stamp: str) -> _dt.datetime:
    stamp = stamp.replace("Z", "+00:00")
    if len(stamp) == 25 and stamp[19] == ".":  # +02:00 style already handled by fromisoformat
        pass
    text = stamp
    if len(text) > 6 and (text[-6] in "+-") and text[-3] != ":":
        text = text[:-2] + ":" + text[-2:]  # +0000 -> +00:00
    try:
        return _dt.datetime.fromisoformat(text)
    except ValueError:
        return _dt.datetime.fromisoformat(text.split(".")[0])


def parse_line(line: str, year: int | None = None) -> dict | None:
    """One log line -> one event dict, or None when the line is not auth traffic."""
    line = line.rstrip("\n")
    if not line.strip():
        return None

    year = year or _dt.datetime.now().year
    m = _CLASSIC.match(line)
    if m:
        mon, day, hh, mm, ss, host, app, pid, msg = m.groups()
        ts = _timestamp_classic(mon, day, hh, mm, ss, year)
    else:
        m = _ISO.match(line)
        if not m:
            return None
        stamp, host, app, pid, msg = m.groups()
        ts = _timestamp_iso(stamp)

    pid = int(pid) if pid else None
    event = {
        "ts": ts,
        "host": host,
        "app": app.split("-")[0] if app.startswith("sshd-") else app,
        "pid": pid,
        "kind": OTHER,
        "user": None,
        "src_ip": None,
        "method": None,
        "invalid_user": False,
        "raw": line,
    }

    if app.startswith("sshd"):
        fm = _RE_FAILED.search(msg)
        if fm:
            method, invalid, user, ip, _port = fm.groups()
            event.update(kind=INVALID_USER if invalid else AUTH_FAIL, user=user,
                         src_ip=ip, method=method, invalid_user=bool(invalid))
            return event
        im = _RE_INVALID.search(msg)
        if im:
            user, ip, _port = im.groups()
            event.update(kind=INVALID_USER, user=user, src_ip=ip, invalid_user=True)
            return event
        am = _RE_ACCEPTED.search(msg)
        if am:
            method, user, ip, _port = am.groups()
            event.update(kind=AUTH_SUCCESS, user=user, src_ip=ip, method=method)
            return event
        sm = _RE_SESSION_OPEN.search(msg)
        if sm:
            event.update(kind=SESSION_OPEN, user=sm.group(1))
            return event
        cm = _RE_SESSION_CLOSE.search(msg)
        if cm:
            event.update(kind=SESSION_CLOSE, user=cm.group(1))
            return event
        event["kind"] = OTHER
        return event

    if app in ("sudo", "su"):
        if "authentication failure" in msg:
            fm = _RE_SUDO_FAIL.search(msg)
            user = (fm.group(2) or fm.group(3)) if fm else None
            if not user:
                um = re.search(r"^\s*(\S+)\s*:\s", msg)
                user = um.group(1) if um else None
            event.update(kind=SUDO_FAIL, user=user)
            return event
        if "COMMAND=" in msg:
            um = _RE_SUDO_USER.match(msg)
            if um:
                caller, target_user, command = um.groups()
            else:
                caller, target_user, command = None, None, msg.split("COMMAND=", 1)[1]
                cu = re.search(r"USER=(\S+)", msg)
                if cu:
                    target_user = cu.group(1)
            event.update(kind=SUDO_CMD, user=caller, details={
                "target_user": target_user, "command": (command or "").strip()})
            return event

    event["kind"] = OTHER
    return event


def parse_file(path, year: int | None = None) -> list[dict]:
    """Parse a whole auth log; unparseable lines are skipped, not fatal."""
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            event = parse_line(line, year=year)
            if event:
                events.append(event)
    events.sort(key=lambda e: e["ts"])
    return events
