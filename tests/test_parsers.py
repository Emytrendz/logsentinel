"""Tests for the parsers: both timestamp shapes, every message kind."""

from __future__ import annotations

import datetime as dt
import unittest

from logsentinel.parsers import (
    AUTH_FAIL,
    AUTH_SUCCESS,
    INVALID_USER,
    OTHER,
    SESSION_CLOSE,
    SESSION_OPEN,
    SUDO_CMD,
    SUDO_FAIL,
    parse_file,
    parse_line,
)

YEAR = 2026


class TestClassic(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("Dec 24 02:11:03 web01 sshd[4321]: Failed password for deploy "
                       "from 45.155.205.233 port 41358 ssh2", year=YEAR)
        self.assertEqual(e["kind"], AUTH_FAIL)
        self.assertEqual(e["user"], "deploy")
        self.assertEqual(e["src_ip"], "45.155.205.233")
        self.assertEqual(e["method"], "password")
        self.assertFalse(e["invalid_user"])
        self.assertEqual(e["ts"], dt.datetime(2026, 12, 24, 2, 11, 3))
        self.assertEqual(e["host"], "web01")
        self.assertEqual(e["pid"], 4321)

    def test_failed_password_invalid_user(self):
        e = parse_line("Dec 24 02:11:03 web01 sshd[4321]: Failed password for invalid user admin "
                       "from 45.155.205.233 port 41358 ssh2", year=YEAR)
        self.assertEqual(e["kind"], INVALID_USER)
        self.assertTrue(e["invalid_user"])
        self.assertEqual(e["user"], "admin")

    def test_invalid_user_line(self):
        e = parse_line("Dec 24 03:12:00 web01 sshd[5001]: Invalid user guest from 185.220.101.34 port 43200",
                       year=YEAR)
        self.assertEqual(e["kind"], INVALID_USER)
        self.assertEqual(e["src_ip"], "185.220.101.34")

    def test_accepted_publickey(self):
        e = parse_line("Dec 23 08:59:12 web01 sshd[4001]: Accepted publickey for deploy "
                       "from 203.0.113.5 port 51422 ssh2", year=YEAR)
        self.assertEqual(e["kind"], AUTH_SUCCESS)
        self.assertEqual(e["method"], "publickey")

    def test_sessions(self):
        opened = parse_line("Dec 23 08:59:13 web01 sshd[4001]: session opened for user deploy by (uid=0)",
                            year=YEAR)
        closed = parse_line("Dec 23 18:05:27 web01 sshd[4001]: session closed for user deploy", year=YEAR)
        self.assertEqual(opened["kind"], SESSION_OPEN)
        self.assertEqual(closed["kind"], SESSION_CLOSE)
        self.assertEqual(opened["user"], "deploy")

    def test_sudo_command(self):
        e = parse_line("Dec 23 09:14:40 web01 sudo[4110]: deploy : TTY=pts/0 ; PWD=/home/deploy ; "
                       "USER=root ; COMMAND=/usr/bin/systemctl restart nginx", year=YEAR)
        self.assertEqual(e["kind"], SUDO_CMD)
        self.assertEqual(e["user"], "deploy")
        self.assertEqual(e["details"]["target_user"], "root")
        self.assertEqual(e["details"]["command"], "/usr/bin/systemctl restart nginx")

    def test_sudo_auth_failure(self):
        e = parse_line("Dec 24 02:23:30 web01 sudo[4820]: pam_unix(sudo:auth): authentication failure; "
                       "log= tty=pts/0 ruser= deploy rhost=  user=deploy", year=YEAR)
        self.assertEqual(e["kind"], SUDO_FAIL)
        self.assertEqual(e["user"], "deploy")


class TestIso(unittest.TestCase):
    def test_iso_line(self):
        e = parse_line("2026-12-24T02:11:03.123456+00:00 web01 sshd[4321]: Failed password for deploy "
                       "from 45.155.205.233 port 41358 ssh2")
        self.assertEqual(e["kind"], AUTH_FAIL)
        self.assertEqual(e["ts"].year, 2026)
        self.assertEqual(e["ts"].hour, 2)

    def test_z_suffix(self):
        e = parse_line("2026-12-24T02:11:03Z web01 sshd[4321]: Accepted password for deploy "
                       "from 45.155.205.233 port 51234 ssh2")
        self.assertEqual(e["kind"], AUTH_SUCCESS)

    def test_non_auth_lines_are_other(self):
        for line in ("2026-12-24T02:11:03+00:00 web01 CRON[99]: (root) CMD (run-parts)",
                     "2026-12-24T02:11:03+00:00 web01 systemd[1]: Started Daily apt upgrade.",
                     "this is not syslog at all", "", "   "):
            e = parse_line(line)
            if e is not None:
                self.assertEqual(e["kind"], OTHER)
        self.assertIsNone(parse_line("this is not syslog at all"))
        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("   "))


class TestFile(unittest.TestCase):
    def test_parse_file_sorts_and_skips(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "auth.log"
            p.write_text(
                "2026-12-24T02:20:07+00:00 web01 sshd[1]: Accepted password for deploy "
                "from 45.155.205.233 port 1 ssh2\n"
                "garbage line\n"
                "2026-12-24T02:11:03+00:00 web01 sshd[2]: Failed password for deploy "
                "from 45.155.205.233 port 2 ssh2\n", encoding="utf-8")
            events = parse_file(p)
        self.assertEqual(len(events), 2)
        self.assertLess(events[0]["ts"], events[1]["ts"])  # sorted despite file order


if __name__ == "__main__":
    unittest.main()
