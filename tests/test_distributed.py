"""Distributed failures: the case per-IP detection cannot see.

The rule this file defends: a spray is *many* failures from *many* sources
against *one* account, with no single source big enough to be a burst. Every
test that fires is paired with one that shape-matches but must stay quiet.
"""

import unittest
from datetime import datetime, timedelta, timezone

from logsentinel.detectors import DEFAULTS, detect_distributed_failures, run_all
from logsentinel.parsers import AUTH_FAIL


def opts(**over):
    merged = dict(DEFAULTS)
    merged.update(over)
    return merged


BASE = datetime(2026, 12, 24, 3, 0, tzinfo=timezone.utc)


def fail(user, ip, minute):
    return {"ts": BASE + timedelta(minutes=minute), "host": "mail-relay", "app": "sshd",
            "pid": 1, "kind": AUTH_FAIL, "user": user, "src_ip": ip, "method": "password",
            "invalid_user": False,
            "raw": f"Dec 24 03:{minute % 60:02d}:00 mail-relay sshd[{minute}]: "
                   f"Failed password for {user} from {ip} port 5100{minute % 10} ssh2",
            "details": {}}


def spray(user="admin", per_ip=3, ips=10, gap=1):
    """Evenly spread failures: no source bursts, the total is loud (30 in 29 min)."""
    events = []
    minute = 0
    for i in range(per_ip):
        for j in range(ips):
            ip = f"45.155.{j}.{10 + j}"
            events.append(fail(user, ip, minute))
            minute += gap
    return events


class DistributedFires(unittest.TestCase):
    def test_spread_failures_flag(self):
        found = detect_distributed_failures(spray(), opts())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["detector"], "distributed_failures")
        self.assertEqual(found[0]["severity"], "high")
        self.assertIn("10 IPs", found[0]["title"])

    def test_details_carry_the_spread(self):
        f = detect_distributed_failures(spray(), opts())[0]
        self.assertEqual(f["details"]["distinct_ips"], 10)
        self.assertEqual(f["details"]["max_per_ip"], 3)

    def test_double_the_volume_escalates(self):
        found = detect_distributed_failures(spray(per_ip=7, ips=10, gap=0), opts())
        self.assertEqual(found[0]["severity"], "critical")

    def test_evidence_is_raw_lines(self):
        f = detect_distributed_failures(spray(), opts())[0]
        self.assertTrue(f["evidence"])
        self.assertTrue(all(line.strip() for line in f["evidence"]))

    def test_end_to_end_through_run_all(self):
        findings = run_all(spray(), opts())
        self.assertIn("distributed_failures", {f["detector"] for f in findings})


class DistributedStaysQuiet(unittest.TestCase):
    def test_one_source_bursting_is_brute_force_not_spray(self):
        """20 failures from one IP is a burst; the spray detector must yield."""
        events = [fail("admin", "45.155.0.10", m) for m in range(0, 40, 2)]
        self.assertEqual(detect_distributed_failures(events, opts()), [])

    def test_few_sources_are_not_a_spray(self):
        """20 failures but only 2 addresses is a burst from a botnet, not a spray."""
        events = [fail("admin", f"45.155.0.{10 + (i % 2)}", i) for i in range(20)]
        self.assertEqual(detect_distributed_failures(events, opts()), [])

    def test_typo_storm_from_one_human(self):
        events = [fail("alice", "198.51.100.7", m) for m in range(0, 30, 3)]
        self.assertEqual(detect_distributed_failures(events, opts()), [])

    def test_volume_below_threshold(self):
        events = [fail("admin", f"45.155.0.{10 + i}", i) for i in range(10)]
        self.assertEqual(detect_distributed_failures(events, opts()), [])

    def test_failures_spread_over_hours_are_not_one_spray(self):
        events = spray(gap=30)  # 30 failures over 15 hours
        self.assertEqual(detect_distributed_failures(events, opts()), [])

    def test_different_accounts_do_not_add_up(self):
        events = []
        for user in ("alice", "bob", "carol"):
            for i in range(4):
                events.append(fail(user, f"45.155.1.{10 + i}", i))
        self.assertEqual(detect_distributed_failures(events, opts()), [])

    def test_clean_log(self):
        self.assertEqual(detect_distributed_failures([], opts()), [])


class DistributedThresholdsAreTunable(unittest.TestCase):
    def test_loosening_the_ip_requirement_flags_two_sources(self):
        events = [fail("admin", f"45.155.0.{10 + (i % 2)}", i) for i in range(12)]
        self.assertEqual(detect_distributed_failures(events, opts()), [])
        found = detect_distributed_failures(
            events, opts(spray_min_ips=2, spray_min_failures=12))
        self.assertEqual(len(found), 1)

    def test_tightening_the_volume_requirement_silences(self):
        self.assertEqual(
            detect_distributed_failures(spray(), opts(spray_min_failures=99)), [])


class DistributedYieldsToBruteForceOnlyOnARealBurst(unittest.TestCase):
    """A source's *total* is not a burst; a burst inside the burst window is.

    Found by the fifty-place simulation (`gray-zone`): ten sources with nine
    failures each, spread over 24 minutes, scored 100/A - `distributed_failures`
    declined because 9 >= fail_threshold, and `brute_force` declined because no
    ten-minute window ever held eight. Yielding on the total left that account
    covered by nobody.
    """

    def test_nine_per_source_over_24_minutes_is_still_a_spray(self):
        events = []
        for round_no in range(3):
            for j in range(10):
                for n in range(3):
                    events.append(fail("admin", f"45.155.{j}.{10 + j}",
                                       round_no * 9 + n))
        found = detect_distributed_failures(events, opts())
        self.assertEqual(len(found), 1, "the total per source is 9, but no burst exists")
        self.assertEqual(found[0]["severity"], "critical")
        self.assertEqual(found[0]["details"]["max_per_ip"], 9)

    def test_a_real_burst_from_one_source_is_left_to_brute_force(self):
        events = [fail("admin", f"45.155.{j}.{10 + j}", j * 2) for j in range(4)]
        for i in range(12):  # one source, twelve tries inside ten minutes
            events.append(fail("admin", "91.240.118.172", i))
        self.assertEqual(detect_distributed_failures(events, opts()), [],
                         "brute_force owns a bursting source")
        fired = {f["detector"] for f in run_all(events, {})}
        self.assertIn("brute_force", fired)


if __name__ == "__main__":
    unittest.main()
