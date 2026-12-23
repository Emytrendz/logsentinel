"""Command line entry point: ``python -m logsentinel scan --authlog /var/log/auth.log``."""

from __future__ import annotations

import argparse
import sys

from . import __version__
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
    }
    events = parse_file(args.authlog, year=args.year)
    if not events:
        print(f"error: no auth events parsed from {args.authlog}", file=sys.stderr)
        return 2
    findings = run_all(events, options)
    summary = summarize(events, findings)
    meta = build_meta(args.authlog, {**options, "year": args.year})

    say(render_console(events, findings, summary, meta))
    paths = write_reports(events, findings, summary, meta, args.out,
                          {f.strip() for f in args.formats.split(",") if f.strip()})
    for kind, path in paths.items():
        say(f"  {kind:<7} -> {path}")
    say("")

    if args.min_score is not None and summary["score"] < args.min_score:
        print(f"\n  gate failed: score {summary['score']} < --min-score {args.min_score} "
              "(a log this quiet should not be flagged)", file=sys.stderr)
        return 1
    if args.max_score is not None and summary["score"] > args.max_score:
        print(f"\n  gate failed: score {summary['score']} > --max-score {args.max_score} "
              "(detections missed? thresholds too loose?)", file=sys.stderr)
        return 1
    return 0


def cmd_list(args) -> int:
    say(f"\n{len(DETECTORS)} detectors (thresholds in brackets are the defaults):\n")
    for name, _fn, desc in DETECTORS:
        say(f"  {name:<24} {desc}")
    say("")
    say("  knobs: --window-min 10 | --fail-threshold 8 | --enum-threshold 10 | "
        "--success-after 3 | --sudo-fail-threshold 3 | --odd-start 0 --odd-end 5")
    say("")
    return 0


def cmd_lab(args) -> int:
    path = generate(args.out, seed=args.seed, year=args.year)
    say(f"  wrote {path}  ({path.stat().st_size} bytes, seed {args.seed})")
    say(f"  scan it: python -m logsentinel scan --authlog {path} --out reports --formats md,json")
    say("")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="logsentinel",
        description="Detect attackers in Linux auth logs: brute force, compromises, escalation.",
    )
    ap.add_argument("--version", action="version", version=f"logsentinel {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="parse an auth log and run every detector")
    s.add_argument("--authlog", required=True, help="path to auth.log (classic or ISO syslog)")
    s.add_argument("--year", type=int, help="year for classic syslog stamps (no year in them)")
    s.add_argument("--window-min", type=int, default=DEFAULTS["window_min"],
                   help=f"burst window in minutes (default {DEFAULTS['window_min']})")
    s.add_argument("--fail-threshold", type=int, default=DEFAULTS["fail_threshold"],
                   help=f"failed passwords from one IP that count as brute force "
                        f"(default {DEFAULTS['fail_threshold']})")
    s.add_argument("--enum-threshold", type=int, default=DEFAULTS["enum_threshold"],
                   help=f"invalid-user probes from one IP (default {DEFAULTS['enum_threshold']})")
    s.add_argument("--success-after", type=int, default=DEFAULTS["success_after"],
                   help=f"prior failures that turn a success into a compromise "
                        f"(default {DEFAULTS['success_after']})")
    s.add_argument("--sudo-fail-threshold", type=int, default=DEFAULTS["sudo_fail_threshold"],
                   help=f"failed sudo/su per user (default {DEFAULTS['sudo_fail_threshold']})")
    s.add_argument("--odd-start", type=int, default=DEFAULTS["odd_start"],
                   help="odd-hours window start hour (default 0)")
    s.add_argument("--odd-end", type=int, default=DEFAULTS["odd_end"],
                   help="odd-hours window end hour, exclusive (default 5)")
    s.add_argument("--out", default="reports", help="output directory")
    s.add_argument("--formats", default="console,md,json", help="console,md,json,sarif")
    s.add_argument("--min-score", type=int, help="exit 1 if score is below this "
                   "(gate a log that should be quiet)")
    s.add_argument("--max-score", type=int, help="exit 1 if score is above this "
                   "(assert detections fire on a known-attack log)")
    s.set_defaults(func=cmd_scan)

    l = sub.add_parser("list", help="list the detectors")
    l.set_defaults(func=cmd_list)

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
