"""The dashboard: endpoints, live re-scans, and the loopback-by-default stance."""

from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from logsentinel.cli import build_parser
from logsentinel.lab import generate
from logsentinel.serve import build_page, make_server, scan_log, serve_in_thread

QUIET = (
    "2026-12-24T09:15:02.000000+00:00 web01 sshd[5001]: Accepted publickey for deploy "
    "from 203.0.113.5 port 51422 ssh2\n"
    "2026-12-24T17:03:22.000000+00:00 web01 sshd[5001]: session closed for user deploy\n"
)


def get(url: str):
    with urllib.request.urlopen(url, timeout=10) as res:
        return res.status, res.headers.get("Content-Type", ""), res.read()


class TestScanLog(unittest.TestCase):
    def test_attack_night_shapes_for_the_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "attack-night.log"
            generate(log)
            payload = scan_log(str(log))

        self.assertEqual(payload["summary"]["grade"], "F")
        self.assertEqual(payload["summary"]["score"], 4)
        self.assertGreaterEqual(len(payload["findings"]), 10)
        for finding in payload["findings"]:
            self.assertTrue(finding["evidence"])
            self.assertIn(finding["severity"], ("critical", "high", "medium", "low"))
        self.assertEqual(payload["meta"]["tool_version"], "1.2.0")
        json.dumps(payload, default=str)  # the API must be JSON-serialisable

    def test_options_reach_the_detectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "attack-night.log"
            generate(log)
            strict = scan_log(str(log), {"fail_threshold": 2, "window_min": 60})
            loose = scan_log(str(log), {"fail_threshold": 999, "window_min": 1})
        self.assertLess(strict["summary"]["score"], loose["summary"]["score"])

    def test_missing_log_raises_oserror(self):
        with self.assertRaises(OSError):
            scan_log("/nonexistent/auth.log")

    def test_baseline_marks_findings_known(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "attack-night.log"
            generate(log)
            first = scan_log(str(log))
            base = Path(tmp) / "base.json"
            base.write_text(json.dumps({"ids": [f["id"] for f in first["findings"]]}))
            second = scan_log(str(log), baseline=str(base))
        self.assertEqual(second["summary"]["new"], 0)
        self.assertFalse(any(f["new"] for f in second["findings"]))
        self.assertEqual(second["meta"]["baseline"], str(base))

    def test_baseline_is_reread_per_request(self):
        """Editing the baseline file changes the answer without a restart."""
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "attack-night.log"
            generate(log)
            base = Path(tmp) / "base.json"
            base.write_text(json.dumps({"ids": []}))
            log_path, base_path = str(log), str(base)
            server, url = serve_in_thread(log_path, port=0, baseline=base_path)
            try:
                _, _, body = get(url + "/api/report")
                self.assertGreater(json.loads(body)["summary"]["new"], 0)
                ids = [f["id"] for f in scan_log(log_path)["findings"]]
                base.write_text(json.dumps({"ids": ids}))
                _, _, body = get(url + "/api/report")
                self.assertEqual(json.loads(body)["summary"]["new"], 0)
            finally:
                server.shutdown()
                server.server_close()


class TestPage(unittest.TestCase):
    def test_page_embeds_source_and_refresh(self):
        page = build_page("/var/log/auth.log", 7)
        self.assertIn("logsentinel", page)
        self.assertIn("/var/log/auth.log", page)
        self.assertIn("setInterval(refresh, 7000)", page)
        self.assertIn("1.2.0", page)
        self.assertNotIn("__REFRESH_MS__", page)

    def test_source_is_html_escaped(self):
        page = build_page("/tmp/<script>alert(1)</script>.log", 5)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_refresh_floor(self):
        self.assertIn("setInterval(refresh, 1000)", build_page("x", 0))


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.log = Path(cls.dir.name) / "attack-night.log"
        generate(cls.log)
        cls.server, cls.url = serve_in_thread(str(cls.log), port=0, refresh=5)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.dir.cleanup()

    def test_root_serves_html(self):
        status, ctype, body = get(self.url + "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn(b"/api/report", body)

    def test_api_returns_findings_with_evidence(self):
        status, ctype, body = get(self.url + "/api/report")
        self.assertEqual(status, 200)
        self.assertIn("application/json", ctype)
        payload = json.loads(body)
        self.assertEqual(payload["summary"]["grade"], "F")
        self.assertTrue(payload["findings"][0]["evidence"])

    def test_rescan_sees_new_lines(self):
        """The dashboard is live: the same URL reflects the file it now holds."""
        live = Path(self.dir.name) / "live.log"
        live.write_text(QUIET, encoding="utf-8")
        server, url = serve_in_thread(str(live), port=0)
        try:
            first = json.loads(get(url + "/api/report")[2])
            self.assertEqual(first["summary"]["grade"], "A")
            live.write_text(QUIET + (
                "2026-12-24T02:11:03.000000+00:00 web01 sshd[6001]: Failed password for deploy "
                "from 45.155.205.233 port 41358 ssh2\n"), encoding="utf-8")
            second = json.loads(get(url + "/api/report")[2])
            self.assertEqual(second["summary"]["total_events"],
                             first["summary"]["total_events"] + 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_unknown_path_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            get(self.url + "/../etc/passwd")
        self.assertEqual(ctx.exception.code, 404)

    def test_head_is_allowed(self):
        req = urllib.request.Request(self.url + "/api/report", method="HEAD")
        with urllib.request.urlopen(req, timeout=10) as res:
            self.assertEqual(res.status, 200)
            self.assertEqual(res.read(), b"")

    def test_defaults_bind_loopback(self):
        server = make_server(str(self.log), port=0)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
        finally:
            server.server_close()


class TestCliWiring(unittest.TestCase):
    def test_serve_parser_defaults(self):
        args = build_parser().parse_args(["serve", "--authlog", "auth.log"])
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 8800)
        self.assertEqual(args.refresh, 5)
        self.assertFalse(args.open)
        self.assertEqual(args.func.__name__, "cmd_serve")

    def test_serve_shares_threshold_flags_with_scan(self):
        args = build_parser().parse_args(
            ["serve", "--authlog", "a.log", "--fail-threshold", "3", "--odd-start", "1"])
        self.assertEqual(args.fail_threshold, 3)
        self.assertEqual(args.odd_start, 1)

    def test_serve_rejects_log_with_no_auth_events(self):
        from logsentinel.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.log"
            empty.write_text("nothing here\n", encoding="utf-8")
            self.assertEqual(main(["serve", "--authlog", str(empty)]), 2)


if __name__ == "__main__":
    unittest.main()
