"""Command line entry point: ``python -m logsentinel scan --authlog /var/log/auth.log``."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .baseline import annotate, load_ids, save
from .detectors import DETECTORS, DEFAULTS, run_all
from .lab import generate
from .parsers import parse_file
from .report import build_meta, render_console, write_reports
from .scoring import summarize


def say(text: str = "") -> None:
    try:
        print(text)
    except BrokenPipeError:
        pass


def cmd_scan(args) -> int:
    options = {
        "window_min": args.window_min,
        "fail_threshold": args.fail_threshold,
        "enum_threshold": args.enum_threshold,
        "success_after": args.success_after,
        "sudo_fail_threshold": args.sudo_fail_threshold,
        "odd_start": args.odd_start,
        "odd_end": args.odd_end,
        "spray_window_min": args.spray_window_min,
        "spray_min_failures": args.spray_min_failures,
        "spray_min_ips": args.spray_min_ips,
        "patient_window_min": args.patient_window_min,
        "patient_min_failures": args.patient_min_failures,
        "patient_min_ips": args.patient_min_ips,
        "day_window_hours": args.day_window_hours,
        "day_min_failures": args.day_min_failures,
    }
    events = parse_file(args.authlog, year=args.year)
    if not events:
        print(f"error: no auth events parsed from {args.authlog}", file=sys.stderr)
        return 2
    findings = run_all(events, options)
    known = load_ids(args.baseline) if args.baseline else set()
    new_count = annotate(findings, known)
    summary = summarize(events, findings)
    summary["new"] = new_count
    meta = build_meta(args.authlog, {**options, "year": args.year,
                                     "baseline": args.baseline})

    say(render_console(events, findings, summary, meta))
    paths = write_reports(events, findings, summary, meta, args.out,
                          {f.strip() for f in args.formats.split(",") if f.strip()})
    for kind, path in paths.items():
        say(f"  {kind:<7} -> {path}")
    if args.write_baseline:
        saved = save(args.write_baseline, findings)
        say(f"  baseline -> {saved}  ({len({f['id'] for f in findings})} id(s))")
    say("")

    if args.min_score is not None and summary["score"] < args.min_score:
        print(f"\n  gate failed: score {summary['score']} < --min-score {args.min_score} "
              "(a log this quiet should not be flagged)", file=sys.stderr)
        return 1
    if args.max_score is not None and summary["score"] > args.max_score:
        print(f"\n  gate failed: score {summary['score']} > --max-score {args.max_score} "
              "(detections missed? thresholds too loose?)", file=sys.stderr)
        return 1
    if args.max_new is not None and new_count > args.max_new:
        print(f"\n  gate failed: {new_count} new finding(s) > --max-new {args.max_new}",
              file=sys.stderr)
        return 1
    return 0


def cmd_list(args) -> int:
    say(f"\n{len(DETECTORS)} detectors (thresholds in brackets are the defaults):\n")
    for name, _fn, desc in DETECTORS:
        say(f"  {name:<24} {desc}")
    say("")
    say("  knobs: " + " | ".join(f"{flag} {DEFAULTS[key]}" for flag, key in [
        ("--window-min", "window_min"),
        ("--fail-threshold", "fail_threshold"),
        ("--enum-threshold", "enum_threshold"),
        ("--success-after", "success_after"),
        ("--sudo-fail-threshold", "sudo_fail_threshold"),
        ("--odd-start", "odd_start"),
        ("--odd-end", "odd_end"),
        ("--spray-window-min", "spray_window_min"),
        ("--spray-min-failures", "spray_min_failures"),
        ("--spray-min-ips", "spray_min_ips"),
        ("--patient-window-min", "patient_window_min"),
        ("--patient-min-failures", "patient_min_failures"),
        ("--patient-min-ips", "patient_min_ips"),
        ("--day-window-hours", "day_window_hours"),
        ("--day-min-failures", "day_min_failures"),
    ]))
    say("")
    return 0


def cmd_lab(args) -> int:
    path = generate(args.out, seed=args.seed, year=args.year)
    say(f"  wrote {path}  ({path.stat().st_size} bytes, seed {args.seed})")
    say(f"  scan it: python -m logsentinel scan --authlog {path} --out reports --formats md,json")
    say("")
    return 0


def cmd_serve(args) -> int:
    from .serve import serve

    options = {
        "window_min": args.window_min,
        "fail_threshold": args.fail_threshold,
        "enum_threshold": args.enum_threshold,
        "success_after": args.success_after,
        "sudo_fail_threshold": args.sudo_fail_threshold,
        "odd_start": args.odd_start,
        "odd_end": args.odd_end,
        "spray_window_min": args.spray_window_min,
        "spray_min_failures": args.spray_min_failures,
        "spray_min_ips": args.spray_min_ips,
        "patient_window_min": args.patient_window_min,
        "patient_min_failures": args.patient_min_failures,
        "patient_min_ips": args.patient_min_ips,
        "day_window_hours": args.day_window_hours,
        "day_min_failures": args.day_min_failures,
    }
    events = parse_file(args.authlog, year=args.year)
    if not events:
        print(f"error: no auth events parsed from {args.authlog}", file=sys.stderr)
        return 2
    findings = run_all(events, options)
    summary = summarize(events, findings)
    if args.baseline:
        summary["new"] = annotate(findings, load_ids(args.baseline))

    def ready(url: str, _server) -> None:
        say(f"  logsentinel {__version__}  |  {args.authlog}")
        line = (f"  serving  {url}  ({summary['score']}/100 grade {summary['grade']}, "
                f"{summary['findings']} finding(s)")
        if args.baseline:
            line += f", {summary.get('new', 0)} new since baseline"
        say(line + ")")
        say(f"  re-scans the log every {args.refresh}s - refresh the page to see new lines")
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            say(f"  warning: bound to {args.host} - this serves the contents of an auth log")
        say("  ctrl-c to stop")
        say("")

    if args.open:
        import threading
        import webbrowser

        threading.Timer(0.6, lambda: webbrowser.open(f"http://{args.host}:{args.port}")).start()

    serve(args.authlog, args.host, args.port, options, args.year, args.refresh, ready,
          baseline=args.baseline)
    say("")
    return 0


def _add_scan_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--year", type=int, help="year for classic syslog stamps (no year in them)")
    p.add_argument("--window-min", type=int, default=DEFAULTS["window_min"],
                   help=f"burst window in minutes (default {DEFAULTS['window_min']})")
    p.add_argument("--fail-threshold", type=int, default=DEFAULTS["fail_threshold"],
                   help=f"failed passwords from one IP that count as brute force "
                        f"(default {DEFAULTS['fail_threshold']})")
    p.add_argument("--enum-threshold", type=int, default=DEFAULTS["enum_threshold"],
                   help=f"invalid-user probes from one IP (default {DEFAULTS['enum_threshold']})")
    p.add_argument("--success-after", type=int, default=DEFAULTS["success_after"],
                   help=f"prior failures that turn a success into a compromise "
                        f"(default {DEFAULTS['success_after']})")
    p.add_argument("--sudo-fail-threshold", type=int, default=DEFAULTS["sudo_fail_threshold"],
                   help=f"failed sudo/su per user (default {DEFAULTS['sudo_fail_threshold']})")
    p.add_argument("--odd-start", type=int, default=DEFAULTS["odd_start"],
                   help="odd-hours window start hour (default 0)")
    p.add_argument("--odd-end", type=int, default=DEFAULTS["odd_end"],
                   help="odd-hours window end hour, exclusive (default 5)")
    p.add_argument("--spray-window-min", type=int, default=DEFAULTS["spray_window_min"],
                   help=f"window for distributed failures (default {DEFAULTS['spray_window_min']})")
    p.add_argument("--spray-min-failures", type=int, default=DEFAULTS["spray_min_failures"],
                   help=f"failures across sources that count as a spray "
                        f"(default {DEFAULTS['spray_min_failures']})")
    p.add_argument("--spray-min-ips", type=int, default=DEFAULTS["spray_min_ips"],
                   help=f"distinct source IPs a spray needs (default {DEFAULTS['spray_min_ips']})")
    p.add_argument("--patient-window-min", type=int, default=DEFAULTS["patient_window_min"],
                   help=f"window for the slowed-down spray (default {DEFAULTS['patient_window_min']})")
    p.add_argument("--patient-min-failures", type=int,
                   default=DEFAULTS["patient_min_failures"],
                   help=f"failures across sources over that window "
                        f"(default {DEFAULTS['patient_min_failures']})")
    p.add_argument("--patient-min-ips", type=int, default=DEFAULTS["patient_min_ips"],
                   help=f"distinct sources the slow spray needs "
                        f"(default {DEFAULTS['patient_min_ips']})")
    p.add_argument("--day-window-hours", type=int, default=DEFAULTS["day_window_hours"],
                   help=f"window for the patient-source detector "
                        f"(default {DEFAULTS['day_window_hours']})")
    p.add_argument("--day-min-failures", type=int, default=DEFAULTS["day_min_failures"],
                   help=f"failures from one source inside that window before it counts "
                        f"(default {DEFAULTS['day_min_failures']})")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="logsentinel",
        description="Detect attackers in Linux auth logs: brute force, compromises, escalation.",
    )
    ap.add_argument("--version", action="version", version=f"logsentinel {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="parse an auth log and run every detector")
    s.add_argument("--authlog", required=True, help="path to auth.log (classic or ISO syslog)")
    _add_scan_options(s)
    s.add_argument("--out", default="reports", help="output directory")
    s.add_argument("--formats", default="console,md,json", help="console,md,json,sarif")
    s.add_argument("--min-score", type=int, help="exit 1 if score is below this "
                   "(gate a log that should be quiet)")
    s.add_argument("--max-score", type=int, help="exit 1 if score is above this "
                   "(assert detections fire on a known-attack log)")
    s.add_argument("--baseline", help="findings from a previous run; current ones get "
                   "marked new or known")
    s.add_argument("--write-baseline", help="write this run's finding ids as a baseline")
    s.add_argument("--max-new", type=int, help="exit 1 if more than this many findings "
                   "are new since --baseline (recurring scans, without the noise)")
    s.set_defaults(func=cmd_scan)

    l = sub.add_parser("list", help="list the detectors")
    l.set_defaults(func=cmd_list)

    d = sub.add_parser("serve", help="live dashboard for one auth log (loopback only)")
    d.add_argument("--authlog", required=True, help="path to the log to watch")
    _add_scan_options(d)
    d.add_argument("--host", default="127.0.0.1",
                   help="bind address (default 127.0.0.1 - do not expose an auth log)")
    d.add_argument("--port", type=int, default=8800, help="port (default 8800, 0 picks one)")
    d.add_argument("--refresh", type=int, default=5,
                   help="seconds between log re-scans (default 5)")
    d.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    d.add_argument("--baseline", help="mark findings already in this baseline as known, "
                   "so the page highlights what changed")
    d.set_defaults(func=cmd_serve)

    g = sub.add_parser("lab", help="generate the synthetic attack-night log")
    g.add_argument("--out", default="attack-night.log", help="where to write it")
    g.add_argument("--year", type=int, default=2026, help="year stamped in the log")
    g.add_argument("--seed", type=int, default=1337, help="reserved; output is deterministic")
    g.set_defaults(func=cmd_lab)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
