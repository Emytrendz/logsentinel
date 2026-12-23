"""The same spray, run slower: many sources, one account, hours instead of minutes.

`distributed_failures` counts inside thirty minutes because credential stuffing
is fast. Slow the same campaign down - ten sources, one attempt each every 45
minutes - and every window empties while the account is still plainly under
attack. That is the case this detector exists for.

Both edges are tested: it must fire on a slowed spray, it must stand down when
the fast horizon already owns the account (one story, one finding), and it must
stay quiet for the slow accumulation a real fleet produces.
"""

import unittest
from datetime import datetime, timedelta, timezone

from logsentinel.detectors import DEFAULTS, detect_patient_spray, run_all
from logsentinel.parsers import AUTH_FAIL, AUTH_SUCCESS

BASE = datetime(2026, 12, 24, 0, 0, tzinfo=timezone.utc)
SPRAY_IPS = [f"45.155.{i}.{10 + i}" for i in range(10)]


def opts(**over):
    merged = dict(DEFAULTS)
    merged.update(over)
    return merged


def fail(ip, minute, user="admin"):
    ts = BASE + timedelta(minutes=minute)
    return {"ts": ts, "host": "ssh-gw", "app": "sshd", "pid": 1, "kind": AUTH_FAIL,
            "user": user, "src_ip": ip, "method": "password", "invalid_user": False,
            "raw": f"{ts.isoformat()} ssh-gw sshd[1]: Failed password for {user} "
                   f"from {ip} port 5101 ssh2",
            "details": {}}


def ok(ip, minute, user="admin"):
    ts = BASE + timedelta(minutes=minute)
    return {"ts": ts, "host": "ssh-gw", "app": "sshd", "pid": 1, "kind": AUTH_SUCCESS,
            "user": user, "src_ip": ip, "method": "password", "invalid_user": False,
            "raw": f"{ts.isoformat()} ssh-gw sshd[1]: Accepted password for {user} "
                   f"from {ip} port 5102 ssh2",
            "details": {}}


def campaign(rounds=3, every_min=45, per_round_ips=None, user="admin", start=0):
    """One attempt per source per round - the shape that beats every short window."""
    ips = per_round_ips or SPRAY_IPS
    out = []
    for r in range(rounds):
        for ip in ips:
            out.append(fail(ip, start + r * every_min, user))
    return sorted(out, key=lambda e: e["ts"])


class PatientSprayFires(unittest.TestCase):
    def test_ten_sources_thirty_failures_over_90_minutes(self):
        found = detect_patient_spray(campaign(), opts())
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f["detector"], "patient_spray")
        self.assertEqual(f["severity"], "high")  # 30 >= 20 * 1.5
        self.assertEqual(f["details"]["failures"], 30)
        self.assertEqual(f["details"]["distinct_ips"], 10)
        self.assertEqual(f["details"]["max_per_ip"], 3)
        self.assertEqual(f["details"]["span_hours"], 1.5)
        self.assertTrue(f["evidence"])
        self.assertEqual(f["id"], "slowspray-admin")

    def test_just_over_the_line_stays_medium(self):
        # 21 failures from six sources in an hour: over 20, short of 30.
        ips = SPRAY_IPS[:6]
        evs = [fail(ips[i % 6], i * 3) for i in range(21)]
        found = detect_patient_spray(evs, opts())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "medium")

    def test_four_hour_campaign_still_lands_in_one_window(self):
        # 40 failures, ten sources, one round every 45 min for 4.5 hours: the
        # window does not have to hold the whole campaign, only enough of it.
        found = detect_patient_spray(campaign(rounds=6), opts())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["details"]["window_min"], 180)


class PatientSprayStandsDown(unittest.TestCase):
    def test_fast_horizon_already_fired(self):
        # 30 failures across ten sources inside 25 minutes: distributed_failures
        # owns this one, so this detector must not repeat it.
        evs = [fail(ip, i) for i, ip in enumerate(SPRAY_IPS) for _ in range(3)]
        evs = sorted([fail(ip, 2 * i + n) for i, ip in enumerate(SPRAY_IPS)
                      for n in range(3)], key=lambda e: e["ts"])
        self.assertEqual(detect_patient_spray(evs, opts()), [])
        names = [f["detector"] for f in run_all(evs, opts())]
        self.assertIn("distributed_failures", names)
        self.assertNotIn("patient_spray", names)

    def test_a_hopper_that_really_bursts(self):
        # One source does eight failures in five minutes; that is brute_force's.
        evs = campaign() + [fail(SPRAY_IPS[0], 100 + i) for i in range(8)]
        evs = sorted(evs, key=lambda e: e["ts"])
        self.assertEqual(detect_patient_spray(evs, opts()), [])

    def test_too_few_sources(self):
        # 25 failures from two addresses is a burst with extra steps, not a spray.
        evs = [fail(SPRAY_IPS[i % 2], i * 6) for i in range(25)]
        self.assertEqual(detect_patient_spray(evs, opts()), [])

    def test_too_few_failures(self):
        evs = [fail(ip, i * 6) for i, ip in enumerate(SPRAY_IPS)]
        self.assertEqual(detect_patient_spray(evs, opts()), [])

    def test_a_quiet_fleet(self):
        # Two typos from three jump hosts: boring, and must stay boring.
        evs = []
        for i, ip in enumerate(SPRAY_IPS[:3]):
            evs.append(fail(ip, 30 + i, user="deploy"))
            evs.append(fail(ip, 34 + i, user="deploy"))
            evs.append(ok(ip, 40 + i, user="deploy"))
        self.assertEqual(detect_patient_spray(sorted(evs, key=lambda e: e["ts"]), opts()), [])

    def test_one_phrase_per_account(self):
        # Two accounts, each a slow campaign: two findings, one per account.
        evs = campaign(user="admin") + campaign(user="root")
        found = detect_patient_spray(sorted(evs, key=lambda e: e["ts"]), opts())
        self.assertEqual(sorted(f["id"] for f in found), ["slowspray-admin", "slowspray-root"])


class PatientSprayIsTunable(unittest.TestCase):
    def test_longer_window_catches_a_genuinely_patient_campaign(self):
        # One round every 200 minutes: no 180-minute window holds two rounds, so
        # the default sees ten failures; a wider window sees all thirty.
        evs = campaign(rounds=3, every_min=200)
        self.assertEqual(detect_patient_spray(evs, opts()), [])
        found = detect_patient_spray(evs, opts(patient_window_min=420))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["details"]["window_min"], 420)
        self.assertEqual(found[0]["details"]["failures"], 30)

    def test_thresholds_are_overridable(self):
        evs = [fail(ip, i * 10) for i, ip in enumerate(SPRAY_IPS[:4]) for _ in range(4)]
        evs = sorted([fail(ip, 10 * (i * 4 + n)) for i, ip in enumerate(SPRAY_IPS[:4])
                      for n in range(4)], key=lambda e: e["ts"])
        self.assertEqual(detect_patient_spray(evs, opts()), [])
        found = detect_patient_spray(evs, opts(patient_min_failures=12, patient_min_ips=4))
        self.assertEqual(len(found), 1)

    def test_detector_is_registered(self):
        names = [name for name, _, _ in __import__(
            "logsentinel.detectors", fromlist=["DETECTORS"]).DETECTORS]
        self.assertIn("patient_spray", names)
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
