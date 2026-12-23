"""Baselines: what was already true last run, so a report can say what is new.

Without one, every scan re-reports the same six findings and a human learns to
ignore the output - the alert-fatigue failure mode. With one, findings get a
stable id, and the question becomes "what appeared since I last looked?", which
is the only question a recurring scan can answer honestly.

The file is deliberately dull JSON so it can live in a repo and be reviewed in a
diff:

    {"tool": "logsentinel", "version": "1.2.0", "ids": ["bruteforce-1.2.3.4", ...]}
"""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__


def load_ids(path) -> set[str]:
    """Read a baseline. A missing file is an empty baseline, not an error:
    the first run of a new job should report everything, not fail."""
    p = Path(path)
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"baseline {path} is not valid JSON: {exc}") from exc
    ids = data.get("ids") if isinstance(data, dict) else data
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise SystemExit(f"baseline {path} must contain a list of finding ids "
                         '({"ids": [...]})')
    return set(ids)


def annotate(findings: list[dict], known: set[str]) -> int:
    """Mark each finding new/not-new in place; return how many are new."""
    new = 0
    for f in findings:
        f["new"] = f["id"] not in known
        if f["new"]:
            new += 1
    return new


def save(path, findings: list[dict]) -> Path:
    """Write the current finding ids as the next baseline."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": "logsentinel",
        "version": __version__,
        "ids": sorted({f["id"] for f in findings}),
    }
    p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return p
