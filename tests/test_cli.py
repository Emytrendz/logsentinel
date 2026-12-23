"""Scoring, report rendering and the CLI end-to-end on the synthetic attack night."""

from __future__ import annotations

import json
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from logsentinel.cli import build_parser, main
from logsentinel.detectors import run_all
from logsentinel.lab import generate
from logsentinel.parsers import parse_file
from logsentinel.report import RENDERERS, write_reports
from logsentinel.scoring import summarize

ATTACK = None  # module-level fixture built once


def setUpModule():
    global ATTACK
    with tempfile.TemporaryDirectory() as tmp:
        pass  # TemporaryDirectory deleted; build below with our own path


class TestScoring(unittest.TestCase):
    def _summary(self, severities):
        events = [{"kind": "auth_fail", "ts": None}]
        findings = [{"severity": s, "detector": "x", "id": "x"} for s in severities]
        return summarize(events, findings)

    def test_clean_log_is_100_a(self):
        s = self._summary([])
        self.assertEqual(s["score"], 100)
        self.assertEqual(s["grade"], "A")
        self.assertEqual(s["verdict"], "quiet - nothing anomalous")

    def test_single_critical_puts_it_below_80(self):
        s = self._summary(["critical"])
        self.assertEqual(s["score"], 75)
        self.assertEqual(s["grade"], "B")

    def test_full_attack_is_f(self):
        s = self._summary(["critical", "critical", "high", "medium", "medium",
                           "low", "low", "low", "low", "low"])
        self.assertEqual(s["score"], 4)
        self.assertEqual(s["grade"], "F")
        self.assertEqual(s["verdict"], "under active attack")

    def test_floor_at_zero(self):
        s = self._summary(["critical"] * 5)
        self.assertEqual(s["score"], 0)

    def test_counts(self):
        s = self._summary(["critical", "low"])
        self.assertEqual(s["by_severity"], {"critical": 1, "low": 1})


class TestReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log = Path(tempfile.mkdtemp()) / "attack-night.log"
        generate(cls.log)
        cls.events = parse_file(cls.log)
        cls.findings = run_all(cls.events, {})
        cls.summary = summarize(cls.events, cls.findings)

    def test_every_detector_fires_on_the_attack_night(self):
        detectors = {f["detector"] for f in self.findings}
        self.assertTrue({"brute_force", "success_after_failures", "root_login",
                         "user_enumeration", "odd_hours_login", "sudo_failures",
                         "escalation_to_root", "new_source_ip"} <= detectors)

    def test_json_round_trip(self):
        meta = {"source": "x", "tool_version": "1.0.0", "generated_at": "2026-12-23T18:00:00"}
        doc = json.loads(RENDERERS["json"](self.events, self.findings, self.summary, meta))
        self.assertEqual(doc["summary"]["grade"], "F")
        self.assertTrue(all(f["evidence"] for f in doc["findings"]))

    def test_markdown_carries_evidence(self):
        meta = {"source": "x", "tool_version": "1.0.0", "generated_at": "2026-12-23T18:00:00"}
        md = RENDERERS["md"](self.events, self.findings, self.summary, meta)
        self.assertIn("Score", md)
        self.assertIn("45.155.205.233", md)
        self.assertIn("```", md)  # evidence blocks

    def test_sarif_is_valid_shape(self):
        doc = json.loads(RENDERERS["sarif"](self.events, self.findings, self.summary,
                                            {"source": "x"}))
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "LogSentinel")
        self.assertEqual(len(run["results"]), len(self.findings))
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {f["detector"] for f in self.findings})

    def test_write_reports_creates_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta = {"source": str(self.log), "tool_version": "1.0.0",
                    "generated_at": "2026-12-23T18:00:00"}
            paths = write_reports(self.events, self.findings, self.summary, meta, tmp,
                                  {"md", "json", "sarif"})
            for fmt, path in paths.items():
                self.assertTrue(Path(path).exists(), path)
                self.assertGreater(Path(path).stat().st_size, 200)

    def test_write_reports_rejects_unknown_format(self):
        meta = {"source": "x", "tool_version": "1"}
        with self.assertRaises(SystemExit):
            write_reports(self.events, self.findings, self.summary, meta, tempfile.mkdtemp(),
                          {"pdf"})


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.log = str(Path(cls.dir) / "attack-night.log")
        generate(cls.log)

    def test_scan_exit_zero_and_reports(self):
        out = str(Path(self.dir) / "reports")
        code = main(["scan", "--authlog", self.log, "--out", out,
                     "--formats", "md,json", "--max-score", "90"])
        self.assertEqual(code, 0)  # attack night detected: score 4 <= 90
        self.assertTrue(Path(out, "logsentinel-attack-night.md").exists())
        self.assertTrue(Path(out, "logsentinel-attack-night.json").exists())

    def test_max_score_gate_catches_missed_detections(self):
        code = main(["scan", "--authlog", self.log, "--out", self.dir,
                     "--formats", "console", "--max-score", "2"])
        self.assertEqual(code, 1)  # score 4 > 2: thresholds tightened past reality

    def test_min_score_gate_fires_on_noisy_log(self):
        code = main(["scan", "--authlog", self.log, "--out", self.dir,
                     "--formats", "console", "--min-score", "99"])
        self.assertEqual(code, 1)  # attack night scores 4, cannot pass a quiet gate

    def test_quiet_log_stays_risk_100(self):
        quiet = str(Path(self.dir) / "quiet.log")
        Path(quiet).write_text(
            "2026-12-24T09:15:02.000000+00:00 web01 sshd[5001]: Accepted publickey for deploy "
            "from 203.0.113.5 port 51422 ssh2\n"
            "2026-12-24T09:15:03.000000+00:00 web01 sshd[5001]: session opened for user deploy "
            "by (uid=0)\n"
            "2026-12-24T17:03:22.000000+00:00 web01 sshd[5001]: session closed for user deploy\n",
            encoding="utf-8")
        with tempfile.TemporaryDirectory() as out:
            code = main(["scan", "--authlog", quiet, "--out", out, "--formats", "console"])
        self.assertEqual(code, 0)

    def test_no_auth_events_is_an_error(self):
        empty = str(Path(self.dir) / "empty.log")
        Path(empty).write_text("nothing here\n", encoding="utf-8")
        with tempfile.TemporaryDirectory() as out:
            code = main(["scan", "--authlog", empty, "--out", out, "--formats", "console"])
        self.assertEqual(code, 2)

    def test_write_baseline_then_second_run_is_quiet(self):
        """The recurring-scan story: first run writes the baseline, the next run
        on the same log reports zero new findings and passes --max-new 0."""
        base = str(Path(self.dir) / "base.json")
        out = str(Path(self.dir) / "reports")
        first = main(["scan", "--authlog", self.log, "--out", out,
                      "--formats", "json", "--write-baseline", base])
        self.assertEqual(first, 0)
        self.assertTrue(Path(base).exists())

        second = main(["scan", "--authlog", self.log, "--out", out, "--formats", "json",
                       "--baseline", base, "--max-new", "0"])
        self.assertEqual(second, 0)

        payload = json.loads(Path(out, "logsentinel-attack-night.json").read_text())
        self.assertEqual(payload["summary"]["new"], 0)
        self.assertFalse(any(f["new"] for f in payload["findings"]))

    def test_max_new_gate_catches_a_new_finding(self):
        """A baseline from a quiet host must not excuse the attack night."""
        quiet = str(Path(self.dir) / "quiet-base.log")
        Path(quiet).write_text(
            "2026-12-24T09:15:02.000000+00:00 web01 sshd[5001]: Accepted publickey for deploy "
            "from 203.0.113.5 port 51422 ssh2\n", encoding="utf-8")
        base = str(Path(self.dir) / "quiet-base.json")
        with tempfile.TemporaryDirectory() as out:
            main(["scan", "--authlog", quiet, "--out", out, "--formats", "console",
                  "--write-baseline", base])
            code = main(["scan", "--authlog", self.log, "--out", out, "--formats", "console",
                         "--baseline", base, "--max-new", "0"])
        self.assertEqual(code, 1)

    def test_baseline_flags_are_shared_with_serve(self):
        for sub in ("scan", "serve"):
            args = build_parser().parse_args(
                [sub, "--authlog", "x.log", "--spray-min-ips", "5"])
            self.assertEqual(args.spray_min_ips, 5)

    def test_lab_is_deterministic(self):
        a, b = Path(self.dir) / "a.log", Path(self.dir) / "b.log"
        generate(a, seed=1337)
        generate(b, seed=1337)
        self.assertEqual(a.read_bytes(), b.read_bytes())

    def test_list_and_help(self):
        self.assertEqual(main(["list"]), 0)
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["scan"])  # --authlog is required

    def test_classic_syslog_year_flag(self):
        classic = str(Path(self.dir) / "classic.log")
        Path(classic).write_text(
            "Dec 24 02:11:03 web01 sshd[9]: Failed password for deploy from 1.2.3.4 port 9 ssh2\n"
            "Dec 24 02:11:33 web01 sshd[9]: Failed password for deploy from 1.2.3.4 port 9 ssh2\n"
            "Dec 24 02:12:03 web01 sshd[9]: Failed password for deploy from 1.2.3.4 port 9 ssh2\n"
            "Dec 24 02:12:33 web01 sshd[9]: Failed password for deploy from 1.2.3.4 port 9 ssh2\n",
            encoding="utf-8")
        with tempfile.TemporaryDirectory() as out:
            code = main(["scan", "--authlog", classic, "--year", "2026", "--out", out,
                         "--formats", "console"])
        self.assertEqual(code, 0)


class KnobsLineMatchesDefaults(unittest.TestCase):
    """`list` prints the defaults, so a tuned default must not drift from the help."""

    def test_every_default_is_advertised(self):
        from logsentinel import cli
        from logsentinel.detectors import DEFAULTS
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.cmd_list(None)
        printed = buf.getvalue()
        for flag, key in [("--patient-min-failures", "patient_min_failures"),
                          ("--patient-window-min", "patient_window_min"),
                          ("--day-min-failures", "day_min_failures"),
                          ("--fail-threshold", "fail_threshold")]:
            self.assertIn(f"{flag} {DEFAULTS[key]}", printed)
        self.assertNotIn("--patient-min-failures 24", printed)  # the old, stale value


if __name__ == "__main__":
    unittest.main()
