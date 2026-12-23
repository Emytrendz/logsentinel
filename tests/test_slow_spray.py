"""The patient source: many failures from one address, spread too thin for a burst.

Every other burst detector counts inside minutes, which is a deliberate narrow
view - and therefore a gap: 96 failures a day, one every fifteen minutes, trips
none of them. This detector zooms out to a rolling day and yields when a real
burst exists, because brute_force already tells that story.

The rule has two edges and both are tested here: it must fire on sustained
guessing, and it must stay silent for the boring things that also accumulate
failures all day - a retrying cron job above all.
"""

import unittest
from datetime import datetime, timedelta, timezone

from logsentinel.detectors import DEFAULTS, detect_slow_spray, run_all
from logsentinel.parsers import AUTH_FAIL

BASE = datetime(2026, 12, 24, 0, 0, tzinfo=timezone.utc)


def opts(**over):
    merged = dict(DEFAULTS)
    merged.update(over)
    return merged


def fail(ip, minute, user="admin"):
    return {"ts": BASE + timedelta(minutes=minute), "host": "ssh-gw", "app": "sshd",
            "pid": 1, "kind": AUTH_FAIL, "user": user, "src_ip": ip,
            "method": "password", "invalid_user": False,
            "raw": f"2026-12-24T{minute // 60:02d}:{minute % 60:02d}:00+00:00 ssh-gw "
                   f"sshd[1]: Failed password for {user} from {ip} port 5101 ssh2",
            "details": {}}


def drip(ip="45.155.205.233", n=96, every_min=15, user="admin"):
    return [fail(ip, i * every_min, user) for i in range(n)]


class SlowSprayFires(unittest.TestCase):
    def test_one_attempt_every_15_minutes_all_day(self):
        found = detect_slow_spray(drip(), opts())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["detector"], "slow_spray")
        self.assertEqual(found[0]["severity"], "high")
        self.assertEqual(found[0]["details"]["failures"], 96)
        self.assertEqual(found[0]["details"]["per_hour"], 4.0)
        self.assertTrue(found[0]["evidence"])

    def test_just_over_the_bar_stays_medium(self):
        # 66 attempts a day: over the line, not yet 1.5x.
        found = detect_slow_spray([fail("45.155.205.233", i * 21) for i in range(66)], opts())
        self.assertEqual(found[0]["severity"], "medium")

    def test_doubling_the_threshold_escalates(self):
        # 130 attempts ten minutes apart: 120+ inside one rolling day, so 2x.
        found = detect_slow_spray(drip(n=130, every_min=10), opts())
        self.assertEqual(found[0]["severity"], "high")

    def test_it_appears_in_run_all(self):
        fired = {f["detector"] for f in run_all(drip(), {})}
        self.assertIn("slow_spray", fired)


class SlowSprayStaysQuiet(unittest.TestCase):
    def test_a_retrying_cron_job_stays_under_the_default(self):
        # two failures an hour is 48 a day: boring, and below 60.
        events = [fail("10.0.4.9", i * 30, "backup") for i in range(48)]
        self.assertEqual(detect_slow_spray(events, opts()), [])

    def test_a_few_typos_are_not_a_day_of_guessing(self):
        self.assertEqual(detect_slow_spray([fail("203.0.113.5", i * 5) for i in range(6)],
                                           opts()), [])

    def test_a_real_burst_is_left_to_brute_force(self):
        events = [fail("45.155.205.233", i, "ops") for i in range(70)]
        self.assertEqual(detect_slow_spray(events, opts()), [],
                         "70 failures in 70 minutes is a burst; brute_force reports it")
        fired = {f["detector"] for f in run_all(events, {})}
        self.assertIn("brute_force", fired)

    def test_failures_beyond_the_day_window_do_not_accumulate(self):
        events = [fail("45.155.205.233", i * 30) for i in range(60)]  # 30 hours
        self.assertEqual(detect_slow_spray(events, opts()), [])

    def test_two_sources_are_counted_separately(self):
        events = drip(n=30) + drip(ip="91.240.118.172", n=30)
        self.assertEqual(detect_slow_spray(events, opts()), [])

    def test_clean_log(self):
        self.assertEqual(detect_slow_spray([], opts()), [])


class SlowSprayThresholdsAreTunable(unittest.TestCase):
    def test_a_busier_host_can_lower_the_bar(self):
        events = [fail("10.0.4.9", i * 30, "backup") for i in range(48)]
        self.assertEqual(detect_slow_spray(events, opts()), [])
        found = detect_slow_spray(events, opts(day_min_failures=24))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "high")

    def test_a_shorter_window_makes_it_stricter(self):
        events = drip(n=40)  # 40 in 10 hours
        self.assertEqual(len(detect_slow_spray(events, opts(day_min_failures=30))), 1)
        self.assertEqual(detect_slow_spray(events, opts(day_min_failures=30,
                                                        day_window_hours=6)), [])


if __name__ == "__main__":
    unittest.main()
