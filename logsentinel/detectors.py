"""Intrusion detectors over parsed auth events.

Every detector takes the event list plus an options dict and returns findings:

``{id, detector, severity, title, key, count, first_seen, last_seen, details, evidence}``

Design rules, learned the hard way from the red-team harness:

- **Evidence is mandatory.** A finding without the raw lines is a number
  without a source; a human must be able to disagree with the detector.
- **Thresholds are guesses, and are configured.** Defaults live in
  ``DEFAULTS`` so a quiet homelab and a busy bastion can tune separately.
- **A detector that fires on normal traffic is worse than a blind one** -
  severity stays low when the explanation is boring.
"""

from __future__ import annotations

import datetime as _dt

from .parsers import AUTH_FAIL, AUTH_SUCCESS, INVALID_USER, SUDO_CMD, SUDO_FAIL

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

DEFAULTS = {
    "window_min": 10,       # sliding window for bursts
    "fail_threshold": 8,    # auth failures from one IP inside the window
    "enum_threshold": 10,   # invalid-user probes from one IP (whole log)
    "success_after": 3,     # prior failures that make a success a compromise
    "sudo_fail_threshold": 3,
    "odd_start": 0,         # odd-hours window [start, end) in local hours
    "odd_end": 5,
    "spray_window_min": 30,  # a spray is slower than a single-IP burst
    "spray_min_failures": 20,
    "spray_min_ips": 4,      # below this many sources it is a burst, not a spray
    "day_window_hours": 24,  # the patient-source window
    "day_min_failures": 60,  # one source, one day - above a 2-per-hour retry loop
    "patient_window_min": 180,  # the same spray, slowed down
    "patient_min_failures": 20,
    "patient_min_ips": 6,    # slower evidence needs more sources to be worth a line
}

_EVIDENCE_CAP = 10


def _finding(fid, detector, severity, title, key, events, details=None) -> dict:
    return {
        "id": fid,
        "detector": detector,
        "severity": severity,
        "title": title,
        "key": key,
        "count": len(events),
        "first_seen": events[0]["ts"].isoformat(timespec="seconds"),
        "last_seen": events[-1]["ts"].isoformat(timespec="seconds"),
        "details": details or {},
        "evidence": [e["raw"] for e in events[-_EVIDENCE_CAP:]],
    }


def _by_ip(events, kind):
    out: dict[str, list[dict]] = {}
    for e in events:
        if e["kind"] == kind and e["src_ip"]:
            out.setdefault(e["src_ip"], []).append(e)
    return out


def _widest_run(events, limit: _dt.timedelta) -> list[dict]:
    """The longest run of events that fits inside ``limit`` (assumes sorted input)."""
    best: list[dict] = []
    for i, first in enumerate(events):
        run = [e for e in events[i:] if e["ts"] - first["ts"] <= limit]
        if len(run) > len(best):
            best = run
    return best


def _burst(events, window_min: int, threshold: int) -> list[dict] | None:
    """Longest run of events inside a sliding window; None under threshold."""
    best = []
    for i, first in enumerate(events):
        run = [first]
        limit = _dt.timedelta(minutes=window_min)
        for e in events[i + 1:]:
            if e["ts"] - first["ts"] <= limit:
                run.append(e)
            else:
                break
        if len(run) > len(best):
            best = run
    return best if len(best) >= threshold else None


def detect_brute_force(events, opts) -> list[dict]:
    """One IP hammering password auth inside a sliding window."""
    findings = []
    for ip, fails in _by_ip(events, AUTH_FAIL).items():
        burst = _burst(fails, opts["window_min"], opts["fail_threshold"])
        if not burst:
            continue
        severity = "critical" if len(burst) >= opts["fail_threshold"] * 2 else "high"
        findings.append(_finding(
            f"bruteforce-{ip}", "brute_force", severity,
            f"{len(burst)} failed passwords from {ip} in {opts['window_min']} min",
            ip, burst,
            {"window_min": opts["window_min"], "burst_size": len(burst),
             "users_tried": sorted({f["user"] for f in burst if f["user"]})[:8]}))
    return findings


def detect_user_enumeration(events, opts) -> list[dict]:
    """One IP fishing for usernames - cheap to run, loud to ignore."""
    findings = []
    for ip, probes in _by_ip(events, INVALID_USER).items():
        if len(probes) < opts["enum_threshold"]:
            continue
        findings.append(_finding(
            f"enum-{ip}", "user_enumeration", "medium",
            f"{len(probes)} invalid-user probes from {ip} - username fishing",
            ip, probes, {"users_tried": sorted({p["user"] for p in probes if p["user"]})[:10]}))
    return findings


def detect_success_after_failures(events, opts) -> list[dict]:
    """The signature of a cracked account: the IP that failed, then got in."""
    findings = []
    by_ip: dict[str, list[dict]] = {}
    for e in events:
        if e["kind"] in (AUTH_FAIL, AUTH_SUCCESS, INVALID_USER) and e["src_ip"]:
            by_ip.setdefault(e["src_ip"], []).append(e)

    needed = opts["success_after"]
    for ip, seq in by_ip.items():
        for i, e in enumerate(seq):
            if e["kind"] != AUTH_SUCCESS:
                continue
            prior = [x for x in seq[:i] if x["kind"] in (AUTH_FAIL, INVALID_USER)
                     and (e["ts"] - x["ts"]).total_seconds()
                     <= opts["window_min"] * 60 * 3]
            if len(prior) >= needed:
                findings.append(_finding(
                    f"compromise-{ip}-{e['user']}", "success_after_failures", "critical",
                    f"{e['user']} logged in from {ip} after {len(prior)} failures from the same IP",
                    f"{ip}/{e['user']}", prior[-3:] + [e],
                    {"prior_failures": len(prior), "method": e["method"]}))
                break
    return findings


def detect_root_login(events, opts) -> list[dict]:
    """Direct SSH as root - refused by every hardened config, attempted by everyone."""
    hits = [e for e in events
            if e["kind"] in (AUTH_FAIL, AUTH_SUCCESS, INVALID_USER) and e["user"] == "root"]
    if not hits:
        return []
    accepted = [e for e in hits if e["kind"] == AUTH_SUCCESS]
    severity = "critical" if accepted else "high"
    by_ip = sorted({e["src_ip"] for e in hits if e["src_ip"]})
    findings = [_finding(
        "root-ssh", "root_login", severity,
        f"root over SSH: {len(hits)} attempts ({len(accepted)} accepted) from {', '.join(by_ip[:4])}",
        "root", hits, {"accepted": len(accepted), "source_ips": by_ip[:8]})]
    return findings


def detect_odd_hours(events, opts) -> list[dict]:
    """Successful logins in the hours nobody logs in - weak signal, cheap to read.

    Medium only when the user is *entirely* new (first sighting of the log is
    itself at an odd hour); a known user logging in late is just someone
    working late, and that is severity low.
    """
    findings = []
    start, end = opts["odd_start"], opts["odd_end"]
    seen_users: set[str] = set()
    for e in events:
        if e["kind"] != AUTH_SUCCESS:
            continue
        first_time = e["user"] not in seen_users
        seen_users.add(e["user"])
        hour = e["ts"].hour
        in_window = (hour >= start and hour < end) if start <= end else (hour >= start or hour < end)
        if not in_window:
            continue
        severity = "medium" if first_time else "low"
        findings.append(_finding(
            f"oddhours-{e['user']}-{e['ts'].strftime('%Y%m%d%H%M')}", "odd_hours_login", severity,
            f"{e['user']} logged in at {e['ts'].strftime('%H:%M')} from {e['src_ip']}",
            e["user"], [e], {"first_seen_user": first_time, "method": e["method"]}))
    return findings


def detect_sudo_failures(events, opts) -> list[dict]:
    """A user fat-fingering sudo three times is human; nine times is someone else."""
    by_user: dict[str, list[dict]] = {}
    for e in events:
        if e["kind"] == SUDO_FAIL and e["user"]:
            by_user.setdefault(e["user"], []).append(e)
    findings = []
    for user, fails in by_user.items():
        if len(fails) < opts["sudo_fail_threshold"]:
            continue
        findings.append(_finding(
            f"sudo-fail-{user}", "sudo_failures", "medium",
            f"{len(fails)} failed sudo/su authentications for {user}",
            user, fails))
    return findings


def detect_escalation(events, opts) -> list[dict]:
    """Sudo/su to root - normal for admins, still worth one line per outsider."""
    findings = []
    by_user: dict[str, list[dict]] = {}
    for e in events:
        if e["kind"] != SUDO_CMD:
            continue
        target = (e.get("details") or {}).get("target_user")
        command = (e.get("details") or {}).get("command") or ""
        if target == "root" or command.startswith(("su ", "sudo -i", "/bin/su")):
            by_user.setdefault(e["user"] or "?", []).append(e)
    for user, cmds in by_user.items():
        findings.append(_finding(
            f"escalation-{user}", "escalation_to_root", "low",
            f"{user} ran {len(cmds)} root-level command(s) via sudo/su",
            user, cmds, {"commands": [ (c.get("details") or {}).get("command", "")[:80] for c in cmds[:5]]}))
    return findings


def detect_new_ip(events, opts) -> list[dict]:
    """A user appearing from a source they never used before in this log."""
    findings = []
    seen: dict[str, set[str]] = {}
    for e in events:
        if e["kind"] != AUTH_SUCCESS or not e["user"] or not e["src_ip"]:
            continue
        ips = seen.setdefault(e["user"], set())
        if e["src_ip"] not in ips and ips:
            findings.append(_finding(
                f"newip-{e['user']}-{e['src_ip']}", "new_source_ip", "low",
                f"{e['user']} logged in from {e['src_ip']} - first appearance for this user",
                f"{e['user']}/{e['src_ip']}", [e], {"known_ips": sorted(ips)[:6]}))
        ips.add(e["src_ip"])
    return findings


def detect_distributed_failures(events, opts) -> list[dict]:
    """Credential stuffing: many failures, many IPs, one account.

    The per-IP detectors are structurally blind to this - three failures from
    each of ten addresses never trips a burst. So aggregate the other way: group
    failures by *account*, and flag a window where the failures are both numerous
    and spread across sources, provided no single source is large enough to have
    been caught on its own (that case belongs to ``brute_force``).

    Thresholds are deliberately different from a burst: a spray is slower and
    shallower per source, which is exactly why it works.
    """
    window = opts["spray_window_min"]
    min_failures = opts["spray_min_failures"]
    min_ips = opts["spray_min_ips"]
    per_ip_cap = opts["fail_threshold"]

    by_user: dict[str, list[dict]] = {}
    for e in events:
        if e["kind"] in (AUTH_FAIL, INVALID_USER) and e["user"] and e["src_ip"]:
            by_user.setdefault(e["user"], []).append(e)

    findings = []
    limit = _dt.timedelta(minutes=window)
    for user, fails in by_user.items():
        best = _widest_run(fails, limit)
        if len(best) < min_failures:
            continue

        by_source: dict[str, list[dict]] = {}
        for e in best:
            by_source.setdefault(e["src_ip"], []).append(e)
        per_source = {ip: len(evs) for ip, evs in by_source.items()}
        if len(per_source) < min_ips:
            continue
        # Yield only when a source *actually bursts* inside the burst window -
        # that case is brute_force's. A source that merely accumulated more
        # than fail_threshold failures across the whole spray window is not a
        # burst: nine tries spread over 24 minutes trips neither window, so
        # checking the total here would leave the account uncovered.
        if any(_burst(evs, opts["window_min"], per_ip_cap) for evs in by_source.values()):
            continue

        severity = "critical" if len(best) >= min_failures * 2 else "high"
        findings.append(_finding(
            f"spray-{user}", "distributed_failures", severity,
            f"{len(best)} failed passwords for {user} from {len(per_source)} IPs "
            f"in {window} min - credential stuffing",
            user, best,
            {"distinct_ips": len(per_source), "max_per_ip": max(per_source.values()),
             "top_sources": sorted(per_source.items(), key=lambda kv: -kv[1])[:5]}))
    return findings


def detect_patient_spray(events, opts) -> list[dict]:
    """The same spray, run slower: many sources, one account, hours instead of minutes.

    ``distributed_failures`` counts inside half an hour because a stuffing run is
    fast. Slow it down and the shape survives while every window empties: ten
    sources, one attempt each every 45 minutes, is 30 failures against `admin` in
    90 minutes - not something a person does by accident, and invisible to a
    30-minute count, a per-source burst, and a per-source day.

    Slower evidence is weaker evidence, so this horizon asks for more of it: more
    failures and more distinct sources than the fast one, and severity tops out at
    high. Two stand-downs keep it honest - skip the account when the fast horizon
    already fired (one story, one finding), and skip when a source actually bursts
    (that is ``brute_force``'s).
    """
    window = opts["patient_window_min"]
    min_failures = opts["patient_min_failures"]
    min_ips = opts["patient_min_ips"]
    fast_limit = _dt.timedelta(minutes=opts["spray_window_min"])
    limit = _dt.timedelta(minutes=window)

    by_user: dict[str, list[dict]] = {}
    for e in events:
        if e["kind"] in (AUTH_FAIL, INVALID_USER) and e["user"] and e["src_ip"]:
            by_user.setdefault(e["user"], []).append(e)

    findings = []
    for user, fails in by_user.items():
        best = _widest_run(fails, limit)
        if len(best) < min_failures:
            continue
        by_source: dict[str, list[dict]] = {}
        for e in best:
            by_source.setdefault(e["src_ip"], []).append(e)
        if len(by_source) < min_ips:
            continue
        fast = _widest_run(fails, fast_limit)
        if len(fast) >= opts["spray_min_failures"] and \
                len({e["src_ip"] for e in fast}) >= opts["spray_min_ips"]:
            continue  # the fast horizon owns this account; do not say it twice
        if any(_burst(evs, opts["window_min"], opts["fail_threshold"])
               for evs in by_source.values()):
            continue
        # 1.5x, same as the patient source: a slow horizon escalates one step
        # sooner than a burst's 2x, because "clearly not an accident" is as far as
        # this evidence can honestly go.
        severity = "high" if len(best) >= min_failures * 1.5 else "medium"
        span = (best[-1]["ts"] - best[0]["ts"]).total_seconds() / 3600
        findings.append(_finding(
            f"slowspray-{user}", "patient_spray", severity,
            f"{len(best)} failed passwords for {user} from {len(by_source)} IPs "
            f"spread over {span:.1f}h - slowed-down credential stuffing",
            user, best,
            {"window_min": window, "failures": len(best),
             "distinct_ips": len(by_source), "span_hours": round(span, 1),
             "max_per_ip": max(len(v) for v in by_source.values()),
             "top_sources": sorted(((k, len(v)) for k, v in by_source.items()),
                                   key=lambda kv: -kv[1])[:5]}))
    return findings


def detect_slow_spray(events, opts) -> list[dict]:
    """The patient source: one address, steady guessing, no window ever fills.

    Every other burst detector here counts inside minutes, which is a deliberate
    blind spot: one attempt every fifteen minutes is 96 failures a day from a
    single address and trips nothing. This one zooms out - failures per source
    over a rolling day - and yields to ``brute_force`` when a real burst is
    present, because that case is already reported and duplicated findings are
    just noise.

    The default sits above what a retrying cron job produces (two failures an
    hour is 48 a day) on purpose: the honest answer to "why not lower it" is
    that below that line the finding stops meaning anything.
    """
    hours = opts["day_window_hours"]
    min_failures = opts["day_min_failures"]
    limit = _dt.timedelta(hours=hours)
    findings = []
    for ip, fails in _by_ip(events, AUTH_FAIL).items():
        best: list[dict] = []
        for i, first in enumerate(fails):
            run = [e for e in fails[i:] if e["ts"] - first["ts"] <= limit]
            if len(run) > len(best):
                best = run
        if len(best) < min_failures:
            continue
        if _burst(best, opts["window_min"], opts["fail_threshold"]):
            continue  # a real burst is brute_force's story, not a second one
        # Softer escalation than brute_force's 2x: a day-long window cannot tell
        # a determined source from a very broken job as sharply as a burst can,
        # and 1.5x is where "worth one line" stops being an honest description.
        severity = "high" if len(best) >= min_failures * 1.5 else "medium"
        span = best[-1]["ts"] - best[0]["ts"]
        findings.append(_finding(
            f"slowfail-{ip}", "slow_spray", severity,
            f"{len(best)} failed passwords from {ip} over {span.total_seconds() / 3600:.1f}h "
            f"- patient guessing, never a burst",
            ip, best,
            {"window_hours": hours, "failures": len(best),
             "per_hour": round(len(best) / max(span.total_seconds() / 3600, 0.1), 1),
             "users_tried": sorted({e["user"] for e in best if e["user"]})[:8]}))
    return findings


DETECTORS = [
    ("brute_force", detect_brute_force,
     "N failed passwords from one IP inside a sliding window"),
    ("distributed_failures", detect_distributed_failures,
     "many failures across many IPs against one account - credential stuffing"),
    ("patient_spray", detect_patient_spray,
     "many failures across many IPs against one account, spread over hours"),
    ("slow_spray", detect_slow_spray,
     "one source, steady failures across a whole day - patient guessing"),
    ("user_enumeration", detect_user_enumeration,
     "many invalid-user probes from one IP - username fishing"),
    ("success_after_failures", detect_success_after_failures,
     "a successful login from an IP that just failed repeatedly - the compromise signature"),
    ("root_login", detect_root_login,
     "direct SSH attempts as root, refused or accepted"),
    ("odd_hours_login", detect_odd_hours,
     "successful logins inside the configured odd-hours window"),
    ("sudo_failures", detect_sudo_failures,
     "repeated failed sudo/su authentications per user"),
    ("escalation_to_root", detect_escalation,
     "sudo/su commands that reach root"),
    ("new_source_ip", detect_new_ip,
     "a successful login from a source IP the user never used before"),
]


def run_all(events, options: dict | None = None) -> list[dict]:
    """Run every detector; findings sorted worst-first."""
    opts = dict(DEFAULTS)
    opts.update(options or {})
    findings: list[dict] = []
    for _name, fn, _desc in DETECTORS:
        findings.extend(fn(events, opts))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["last_seen"]))
    return findings
