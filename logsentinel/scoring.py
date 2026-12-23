"""Risk scoring for findings.

Not a probability - a triage number. Every finding deducts by severity,
the remaining score is how quiet the log was:

    critical -25 | high -15 | medium -8 | low -3      (floor 0)
"""

from __future__ import annotations

SEVERITY_DEDUCTIONS = {"critical": 25, "high": 15, "medium": 8, "low": 3}

GRADE_BANDS = (
    (90, "A", "quiet - nothing anomalous"),
    (75, "B", "minor anomalies - skim the lows"),
    (60, "C", "suspicious activity present"),
    (40, "D", "likely intrusion activity"),
    (0, "F", "under active attack"),
)


def summarize(events: list[dict], findings: list[dict]) -> dict:
    deductions = sum(SEVERITY_DEDUCTIONS.get(f["severity"], 3) for f in findings)
    score = max(0, 100 - deductions)
    for band, grade, verdict in GRADE_BANDS:
        if score >= band:
            break

    by_severity: dict[str, int] = {}
    by_detector: dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_detector[f["detector"]] = by_detector.get(f["detector"], 0) + 1

    kinds: dict[str, int] = {}
    for e in events:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1

    return {
        "total_events": len(events),
        "events_by_kind": kinds,
        "findings": len(findings),
        "by_severity": by_severity,
        "by_detector": by_detector,
        "score": score,
        "grade": grade,
        "verdict": verdict,
    }
