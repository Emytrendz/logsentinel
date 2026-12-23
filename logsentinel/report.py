"""Report rendering: console, markdown, JSON and SARIF.

Same contract as the red-team harness: every finding carries its evidence
lines, so a human can disagree with the detector instead of trusting it.
"""

from __future__ import annotations

import datetime as _dt
import json
from html import escape as _esc

from .detectors import SEVERITY_ORDER
from . import __version__

SEV_MARK = {"critical": "CRITICAL", "high": "HIGH    ", "medium": "MEDIUM  ", "low": "LOW     "}


def render_console(events: list[dict], findings: list[dict], summary: dict, meta: dict) -> str:
    baseline = meta.get("baseline")
    lines = ["", "  LogSentinel  |  "
             f"{summary['total_events']} auth events  ->  {summary['findings']} finding(s)  "
             f"|  score {summary['score']}/100 ({summary['grade']})"]
    for sev, n in sorted(summary["by_severity"].items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)):
        lines.append(f"    {SEV_MARK.get(sev, sev):<9} {n}")
    if baseline:
        lines.append(f"    against {baseline}: {summary.get('new', 0)} new, "
                     f"{summary['findings'] - summary.get('new', 0)} known")
    if not findings:
        lines.append("    nothing anomalous - the log is boring, which is the good outcome")
    lines.append(f"    verdict: {summary['verdict']}")
    lines.append("")

    for f in findings:
        mark = "NEW  " if baseline and f.get("new") else ""
        lines.append(f"  [{f['severity'].upper():<8}] {mark}{f['title']}")
        lines.append(f"      id {f['id']}  |  {f['first_seen']} -> {f['last_seen']}  |  "
                     f"{f['count']} event(s)")
        for key, value in f["details"].items():
            if value:
                lines.append(f"      {key}: {value}")
        lines.append("")

    lines.append(f"  {meta['source']}  |  tool {meta['tool_version']}  |  "
                 f"{meta['generated_at']}")
    lines.append("")
    return "\n".join(lines)


def render_markdown(events: list[dict], findings: list[dict], summary: dict, meta: dict) -> str:
    out = ["# LogSentinel report", "",
           f"**Score {summary['score']}/100 ({summary['grade']}) - {summary['verdict']}**",
           "",
           f"{summary['total_events']} auth events parsed, "
           f"{summary['findings']} finding(s): "
           + ", ".join(f"{n} {sev}" for sev, n in
                       sorted(summary["by_severity"].items(),
                              key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)))
           + ".", "",
           f"Source: `{meta['source']}`  |  tool {meta['tool_version']}  |  "
           f"{meta['generated_at']}", ""]

    baseline = meta.get("baseline")
    if baseline:
        out += [f"Baseline `{baseline}`: **{summary.get('new', 0)} new**, "
                f"{summary['findings'] - summary.get('new', 0)} known.", ""]

    if findings:
        header = "| New | Severity | Finding | First seen | Last seen | Events |" if baseline \
            else "| Severity | Finding | First seen | Last seen | Events |"
        rule = "| --- | --- | --- | --- | --- | --- |" if baseline \
            else "| --- | --- | --- | --- | --- |"
        out += [header, rule]
        for f in findings:
            cell = ("yes" if f.get("new") else "no") + " | " if baseline else ""
            out.append(f"| {cell}{f['severity']} | {f['title']} | {f['first_seen']} | "
                       f"{f['last_seen']} | {f['count']} |")
        out.append("")

    for f in findings:
        mark = "NEW - " if baseline and f.get("new") else ""
        out += [f"## {mark}{f['severity'].upper()}: {f['title']}", "",
                f"`{f['id']}`  |  detector `{f['detector']}`  |  {f['count']} event(s)  |  "
                f"{f['first_seen']} -> {f['last_seen']}", ""]
        for key, value in f["details"].items():
            if value:
                out.append(f"- **{key}**: {value}")
        if f["details"]:
            out.append("")
        out += ["```", *f["evidence"], "```", ""]

    if not findings:
        out += ["Nothing anomalous. The log is boring - that is the good outcome.", ""]

    return "\n".join(out)


def render_json(events: list[dict], findings: list[dict], summary: dict, meta: dict) -> str:
    return json.dumps({"summary": summary, "meta": meta, "findings": findings}, indent=2,
                      default=str)


def render_sarif(events: list[dict], findings: list[dict], summary: dict, meta: dict) -> str:
    """Minimal valid SARIF 2.1.0 so findings land in GitHub code scanning."""
    sev_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = []
    results = []
    seen_rules = set()
    for f in findings:
        if f["detector"] not in seen_rules:
            seen_rules.add(f["detector"])
            rules.append({
                "id": f["detector"],
                "name": f["detector"],
                "shortDescription": {"text": f["detector"].replace("_", " ")},
                "defaultConfiguration": {"level": sev_map.get(f["severity"], "note")},
            })
        results.append({
            "ruleId": f["detector"],
            "level": sev_map.get(f["severity"], "note"),
            "message": {"text": f"{f['title']} ({f['count']} events, "
                                f"{f['first_seen']} -> {f['last_seen']})"},
            "properties": {"findingId": f["id"], "severity": f["severity"],
                           "evidence": f["evidence"][:3]},
        })
    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "LogSentinel", "version": __version__,
                                "informationUri": "https://github.com/Emytrendz/logsentinel"}},
            "results": results,
        }],
    }
    if rules:
        doc["runs"][0]["tool"]["driver"]["rules"] = rules
    return json.dumps(doc, indent=2)


RENDERERS = {
    "console": render_console,
    "md": render_markdown,
    "markdown": render_markdown,
    "json": render_json,
    "sarif": render_sarif,
}


def write_reports(events, findings, summary, meta, out_dir: str, formats: set[str]) -> dict:
    from pathlib import Path

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = "logsentinel-" + Path(meta["source"]).name.replace(".log", "").replace(" ", "-")
    paths = {}
    for fmt in formats - {"console"}:
        renderer = RENDERERS.get(fmt)
        if not renderer:
            raise SystemExit(f"unknown format: {fmt} (known: console, md, json, sarif)")
        path = out / f"{stem}.{ 'md' if fmt == 'markdown' else fmt }"
        path.write_text(renderer(events, findings, summary, meta), encoding="utf-8")
        paths[fmt] = str(path)
    return paths


def build_meta(source: str, options: dict) -> dict:
    meta = {
        "source": source,
        "tool_version": __version__,
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "options": {k: v for k, v in options.items() if v is not None},
    }
    if options.get("baseline"):
        meta["baseline"] = options["baseline"]
    return meta
