"""Detector behaviour: each one fires on its attack and stays silent on its non-attack."""

from __future__ import annotations

import datetime as dt
import unittest

from logsentinel.detectors import DEFAULTS, run_all
from logsentinel.parsers import AUTH_FAIL, AUTH_SUCCESS, INVALID_USER, SUDO_CMD, SUDO_FAIL

T0 = dt.datetime(2026, 12, 24, 2, 11, 3)


def ev(kind, ts, *, user="deploy", ip="45.155.205.233", method="password", raw="raw", details=None):
    return {"ts": ts, "host": "web01", "app": "sshd", "pid": 1, "kind": kind, "user": user,
            "src_ip": ip, "method": method, "invalid_user": kind == INVALID_USER,
            "raw": raw, "details": details or {}}


def burst(n, start=T0, step_seconds=29, user="deploy"):
    return [ev(AUTH_FAIL, start + dt.timedelta(seconds=i * step_seconds), user=user)
            for i in range(n)]


class TestBruteForce(unittest.TestCase):
    def test_burst_fires(self):
        findings = run_all(burst(17), {})
        bf = [f for f in findings if f["detector"] == "brute_force"]
        self.assertEqual(len(bf), 1)
        self.assertEqual(bf[0]["severity"], "critical")  # 17 >= threshold*2
        self.assertEqual(bf[0]["count"], 17)

    def test_below_threshold_is_silent(self):
        findings = run_all(burst(7), {})  # default threshold 8
        self.assertFalse([f for f in findings if f["detector"] == "brute_force"])

    def test_spread_beyond_window_is_silent(self):
        # 20 failures but one per hour: nobody brute-forces once per hour
        spread = [ev(AUTH_FAIL, T0 + dt.timedelta(hours=i)) for i in range(20)]
        self.assertFalse([f for f in run_all(spread, {})
                          if f["detector"] == "brute_force"])

    def test_moderate_burst_is_high(self):
        bf = run_all(burst(9), {})
        self.assertEqual(bf[0]["severity"], "high")


class TestSuccessAfterFailures(unittest.TestCase):
    def test_compromise_signature(self):
        events = burst(5) + [ev(AUTH_SUCCESS, T0 + dt.timedelta(minutes=9))]
        findings = run_all(events, {})
        comp = [f for f in findings if f["detector"] == "success_after_failures"]
        self.assertEqual(len(comp), 1)
        self.assertEqual(comp[0]["severity"], "critical")
        self.assertEqual(comp[0]["details"]["prior_failures"], 5)

    def test_one_fail_then_success_is_normal_life(self):
        events = burst(1) + [ev(AUTH_SUCCESS, T0 + dt.timedelta(minutes=1))]
        self.assertFalse([f for f in run_all(events, {})
                          if f["detector"] == "success_after_failures"])

    def test_success_from_a_different_ip_is_not_flagged(self):
        events = burst(5) + [ev(AUTH_SUCCESS, T0 + dt.timedelta(minutes=9), ip="203.0.113.5")]
        self.assertFalse([f for f in run_all(events, {})
                          if f["detector"] == "success_after_failures"])


class TestUserEnumeration(unittest.TestCase):
    def test_enumeration_fires(self):
        probes = [ev(INVALID_USER, T0 + dt.timedelta(seconds=i * 60), user=f"u{i}")
                  for i in range(11)]
        enum = [f for f in run_all(probes, {}) if f["detector"] == "user_enumeration"]
        self.assertEqual(len(enum), 1)
        self.assertEqual(enum[0]["severity"], "medium")
        self.assertEqual(enum[0]["count"], 11)
        self.assertIn("u3", enum[0]["details"]["users_tried"])

    def test_three_probes_are_noise(self):
        probes = [ev(INVALID_USER, T0 + dt.timedelta(seconds=i * 60), user=f"u{i}")
                  for i in range(3)]
        self.assertFalse([f for f in run_all(probes, {}) if f["detector"] == "user_enumeration"])


class TestRootLogin(unittest.TestCase):
    def test_refused_root_probes_are_high(self):
        events = [ev(AUTH_FAIL, T0, user="root"), ev(AUTH_FAIL, T0 + dt.timedelta(seconds=40), user="root")]
        root = [f for f in run_all(events, {}) if f["detector"] == "root_login"]
        self.assertEqual(len(root), 1)
        self.assertEqual(root[0]["severity"], "high")

    def test_accepted_root_is_critical(self):
        events = [ev(AUTH_SUCCESS, T0, user="root")]
        root = [f for f in run_all(events, {}) if f["detector"] == "root_login"]
        self.assertEqual(root[0]["severity"], "critical")


class TestSudo(unittest.TestCase):
    def test_repeated_sudo_failures(self):
        fails = [ev(SUDO_FAIL, T0 + dt.timedelta(minutes=i), user="deploy") for i in range(3)]
        sudo = [f for f in run_all(fails, {}) if f["detector"] == "sudo_failures"]
        self.assertEqual(len(sudo), 1)
        self.assertEqual(sudo[0]["severity"], "medium")

    def test_escalation_collects_root_commands(self):
        cmds = [ev(SUDO_CMD, T0 + dt.timedelta(minutes=i), user="deploy",
                   details={"target_user": "root", "command": "/bin/su"}) for i in range(2)]
        esc = [f for f in run_all(cmds, {}) if f["detector"] == "escalation_to_root"]
        self.assertEqual(len(esc), 1)
        self.assertEqual(esc[0]["severity"], "low")
        self.assertEqual(esc[0]["details"]["commands"], ["/bin/su", "/bin/su"])


class TestOddHoursAndNewIp(unittest.TestCase):
    def test_known_user_at_odd_hours_is_low(self):
        events = [ev(AUTH_SUCCESS, dt.datetime(2026, 12, 23, 9, 0), ip="203.0.113.5"),
                  ev(AUTH_SUCCESS, dt.datetime(2026, 12, 24, 1, 14), ip="203.0.113.5")]
        odd = [f for f in run_all(events, {}) if f["detector"] == "odd_hours_login"]
        self.assertEqual(len(odd), 1)
        self.assertEqual(odd[0]["severity"], "low")

    def test_brand_new_user_at_odd_hours_is_medium(self):
        events = [ev(AUTH_SUCCESS, dt.datetime(2026, 12, 24, 3, 30), user="ghost")]
        odd = [f for f in run_all(events, {}) if f["detector"] == "odd_hours_login"]
        self.assertEqual(odd[0]["severity"], "medium")

    def test_new_source_ip_flagged(self):
        events = [ev(AUTH_SUCCESS, dt.datetime(2026, 12, 23, 9, 0), ip="203.0.113.5"),
                  ev(AUTH_SUCCESS, dt.datetime(2026, 12, 24, 10, 0), ip="198.51.100.7")]
        newip = [f for f in run_all(events, {}) if f["detector"] == "new_source_ip"]
        self.assertEqual(len(newip), 1)
        self.assertEqual(newip[0]["details"]["known_ips"], ["203.0.113.5"])

    def test_first_ever_login_is_not_new_ip(self):
        events = [ev(AUTH_SUCCESS, dt.datetime(2026, 12, 23, 9, 0), ip="203.0.113.5")]
        self.assertFalse([f for f in run_all(events, {}) if f["detector"] == "new_source_ip"])


class TestOptionsAndOrder(unittest.TestCase):
    def test_thresholds_are_configurable(self):
        opts = dict(DEFAULTS, fail_threshold=3, window_min=5)
        findings = run_all(burst(3), opts)
        self.assertTrue([f for f in findings if f["detector"] == "brute_force"])

    def test_findings_sorted_worst_first(self):
        events = burst(17) + [ev(SUDO_FAIL, T0 + dt.timedelta(minutes=1), user="deploy"),
                              ev(SUDO_CMD, T0 + dt.timedelta(minutes=2), user="deploy",
                                 details={"target_user": "root", "command": "/bin/su"})]
        findings = run_all(events, {})
        severities = [f["severity"] for f in findings]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        self.assertEqual(severities, sorted(severities, key=lambda s: rank[s]))


if __name__ == "__main__":
    unittest.main()
