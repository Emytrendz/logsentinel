"""Simulate LogSentinel across fifty hosts, with ground truth, then score it.

The ten-place run answered "what does it look like on ten machines". This one
answers a sharper question: *is it right?* Every host here carries a label that
was fixed before the scan ran:

- ``truth="benign"``   - nothing bad happened on this host
- ``truth="incident"`` - something bad did, and ``expect`` names the detector
  that ought to see it (``expect=None`` means "deliberately built to slip
  through" - a candidacy for the blind-spot list)

Two failure modes get counted separately: a benign host producing a high or
critical finding is a false alarm, and an incident host whose expected detector
stayed silent is a miss. Everything is synthetic, deterministic, and uses
RFC 5737 / RFC 1918 addresses only.
"""

from __future__ import annotations

import csv
import json
import statistics
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from logsentinel import __version__ as _VERSION
from logsentinel.detectors import DETECTORS, run_all  # noqa: E402
from logsentinel.parsers import parse_file  # noqa: E402
from logsentinel.scoring import summarize  # noqa: E402

OUT = ROOT / "simulations" / "results"
TZ = "+00:00"
D = datetime(2026, 12, 24)      # the day things happen
WORK = datetime(2026, 12, 23)   # the boring day before
HOME = "203.0.113.5"


class LogBuilder:
    def __init__(self, host: str):
        self.host = host
        self.lines: list[str] = []
        self.pid = 3000

    def _next_pid(self) -> int:
        self.pid += 1
        return self.pid

    def sshd(self, ts: datetime, msg: str) -> None:
        self.lines.append(f"{ts.strftime('%Y-%m-%dT%H:%M:%S.%f')}{TZ} "
                          f"{self.host} sshd[{self._next_pid()}]: {msg}")

    def sudo(self, ts: datetime, msg: str) -> None:
        self.lines.append(f"{ts.strftime('%Y-%m-%dT%H:%M:%S.%f')}{TZ} "
                          f"{self.host} sudo[{self._next_pid()}]: {msg}")

    def accepted(self, ts, user, ip, method="publickey") -> None:
        self.sshd(ts, f"Accepted {method} for {user} from {ip} port 51422 ssh2")
        self.sshd(ts + timedelta(seconds=1), f"session opened for user {user} by (uid=0)")

    def failed(self, ts, user, ip, method="password", invalid=False) -> None:
        lead = "invalid user " if invalid else ""
        self.sshd(ts, f"Failed {method} for {lead}{user} from {ip} port 41358 ssh2")

    def probe(self, ts, user, ip) -> None:
        self.sshd(ts, f"Invalid user {user} from {ip} port 43200")

    def sudo_cmd(self, ts, user, command, target="root") -> None:
        self.sudo(ts, f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER={target} ; "
                      f"COMMAND={command}")

    def sudo_fail(self, ts, user) -> None:
        self.sudo(ts, "pam_unix(sudo:auth): authentication failure; log= tty=pts/0 "
                      f"ruser= {user} rhost=  user={user}")

    def close(self, ts, user) -> None:
        self.sshd(ts, f"session closed for user {user}")

    def write(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")
        return path


def at(day: datetime, hour: int, minute: int = 0, second: int = 0) -> datetime:
    return day.replace(hour=hour, minute=minute, second=second)


def start_of(p: dict, default=0):
    """`start` is an hour when the family only needs one, an (hour, minute) pair otherwise."""
    s = p.get("start", default)
    if isinstance(s, int):
        return at(D, s)
    return at(D, *s)


def warmup(b: LogBuilder, p: dict) -> None:
    """One ordinary login the day before - gives `new_source_ip` a baseline."""
    if not p.get("warm", True):
        return
    user = p.get("user") or (p.get("users") or ["deploy"])[0]
    ip = p.get("home", HOME)
    t = at(WORK, 9, 12)
    b.accepted(t, user, ip)
    b.close(t + timedelta(hours=8), user)


# --- families -------------------------------------------------------------
# Each family writes one host's traffic. Params come from the SPEC table below,
# so the *shape* of each attack lives in code and the *label* lives in data.

def keys(b, p):
    users = p.get("users", ["deploy"])
    ip = p.get("home", HOME)
    hour = p.get("start", 8)
    for d in p.get("days", [WORK, D]):
        for i, user in enumerate(users):
            t = at(d, hour + 2 * i, 14 + i * 7)
            b.accepted(t, user, ip)
            b.close(t + timedelta(hours=7, minutes=3), user)


def cron(b, p):
    """A stale key retrying forever - the noise floor of a real fleet."""
    per_hour = p.get("fails_per_hour", 1)
    for hour in range(24):
        for n in range(per_hour):
            b.failed(at(D, hour, 7 + n * 2), p["user"], p.get("ip", "10.0.4.9"))
    b.accepted(at(D, 2, 1), "monitoring", "10.0.4.20")
    b.close(at(D, 2, 3), "monitoring")


def burst(b, p):
    """One source, many password failures, optionally landing."""
    warmup(b, p)
    start = start_of(p, (2, 11))
    gap = p.get("gap_s", 26)
    for i in range(p["n"]):
        b.failed(start + timedelta(seconds=i * gap), p["user"], p["ip"],
                 method=p.get("method", "password"))
    if p.get("success"):
        b.accepted(start + timedelta(seconds=p["n"] * gap + 40), p["user"], p["ip"],
                   method="password")
        b.close(start + timedelta(minutes=9), p["user"])


def spray(b, p):
    """Many sources, shallow each: the credential-stuffing shape."""
    warmup(b, p)
    start = start_of(p, (6, 2))
    for round_no in range(p.get("rounds", 1)):
        for i, ip in enumerate(p["ips"]):
            for n in range(p["per_ip"]):
                b.failed(start + timedelta(minutes=round_no * p.get("round_gap", 0),
                                           seconds=i * p.get("gap_s", 41) + n),
                         p["user"], ip)


def patient_spray(b, p):
    """Same failures, spread far wider than the 30-minute spray window."""
    warmup(b, p)
    start = start_of(p, (1, 0))
    for i in range(p["rounds"]):
        for ip in p["ips"]:
            b.failed(start + timedelta(minutes=i * p.get("every_min", 9)), p["user"], ip)


def slow_drip(b, p):
    """One source, one attempt every 15 minutes: no burst window ever fills."""
    warmup(b, p)
    start = start_of(p, (0, 0))
    for i in range(p["n"]):
        b.failed(start + timedelta(minutes=i * p.get("every_min", 15)), p["user"], p["ip"])


def rotate_all(b, p):
    """Fresh source and fresh username every attempt - nothing repeats."""
    start = start_of(p, (3, 0))
    for i in range(p["n"]):
        b.failed(start + timedelta(seconds=i * 40), f"svc{i:02d}",
                 f"198.51.100.{10 + i}")


def enum(b, p):
    warmup(b, p)
    start = start_of(p, (3, 2))
    for i, user in enumerate(p["users"]):
        b.probe(start + timedelta(seconds=i * p.get("gap_s", 47)), user, p["ip"])


def enum_spread(b, p):
    """Username fishing across many addresses - never ten from one."""
    start = start_of(p, (4, 0))
    names = p["users"]
    for round_no in range(p.get("per_ip", 4)):
        for i, ip in enumerate(p["ips"]):
            b.probe(start + timedelta(seconds=round_no * 60 + i * 7),
                    names[(round_no * len(p["ips"]) + i) % len(names)], ip)


def root(b, p):
    warmup(b, p)
    start = start_of(p, (2, 25))
    for i in range(p["n"]):
        b.failed(start + timedelta(seconds=i * 41), "root", p["ip"])
    if p.get("success"):
        b.accepted(start + timedelta(seconds=p["n"] * 41 + 30), "root", p["ip"],
                   method="password")


def typo(b, p):
    """A human fat-fingering their own password, then getting in."""
    start = start_of(p, (9, 4))
    for i in range(p["fails"]):
        b.failed(start + timedelta(seconds=i * 18), p["user"], p.get("home", HOME))
    if p.get("success", True):
        b.accepted(start + timedelta(seconds=p["fails"] * 18 + 20), p["user"],
                   p.get("home", HOME), method="password")
        b.close(start + timedelta(hours=8), p["user"])


def sudo_stale(b, p):
    """Password expired mid-session: sudo keeps failing for a real human."""
    warmup(b, p)
    start = start_of(p, (14, 2))
    for i in range(p["n"]):
        b.sudo_fail(start + timedelta(minutes=i * 12), p["user"])


def sudo_cmds(b, p):
    warmup(b, p)
    start = start_of(p, (10, 11))
    for i, cmd in enumerate(p["cmds"]):
        b.sudo_cmd(start + timedelta(minutes=i * 4), p["user"], cmd)


def travel(b, p):
    warmup(b, p)
    start = start_of(p, (13, 22))
    b.accepted(start, p["user"], p["away"])
    b.close(start + timedelta(minutes=33), p["user"])


def night(b, p):
    if p.get("known"):
        b.accepted(at(WORK, 23, 40), p["user"], p.get("home", "192.0.2.44"))
        b.close(at(WORK, 23, 58), p["user"])
    t = at(D, p.get("hour", 1), p.get("minute", 20))
    b.failed(t - timedelta(seconds=48), p["user"], p.get("home", "192.0.2.44"))
    b.accepted(t, p["user"], p.get("home", "192.0.2.44"))
    b.close(t + timedelta(minutes=24), p["user"])


def stolen_key(b, p):
    """No failures at all: a valid key used from somewhere it never was."""
    warmup(b, p)
    b.accepted(start_of(p, (11, 5)), p["user"], p["away"], method="publickey")
    b.close(at(D, 11, 28), p["user"])


def key_brute(b, p):
    """Public-key attempts, not passwords - does the parser count them?"""
    warmup(b, p)
    start = start_of(p, (5, 0))
    for i in range(p["n"]):
        b.failed(start + timedelta(seconds=i * 20), p["user"], p["ip"], method="publickey")


FAMILIES = {
    "keys": keys, "cron": cron, "burst": burst, "spray": spray,
    "patient_spray": patient_spray, "slow_drip": slow_drip, "rotate_all": rotate_all,
    "enum": enum, "enum_spread": enum_spread, "root": root, "typo": typo,
    "sudo_stale": sudo_stale, "sudo_cmds": sudo_cmds, "travel": travel, "night": night,
    "stolen_key": stolen_key, "key_brute": key_brute,
}

STAFF = ["deploy", "alice", "sam", "bob", "carol"]
TEN_SPRAY_IPS = ["45.155.205.233", "91.240.118.172", "185.220.101.34", "103.75.190.11",
                 "141.98.10.62", "5.188.206.14", "212.83.160.9", "80.94.95.226",
                 "45.141.215.90", "194.26.29.113"]
FOUR_IPS = TEN_SPRAY_IPS[:4]
SIX_IPS = TEN_SPRAY_IPS[:6]

# --- the fifty places -----------------------------------------------------
# truth/expect is the ground truth written *before* the scan: benign hosts have
# no incident, incident hosts name the detector that should catch them, and
# expect=None marks a case built to slip past every threshold on purpose.

SPECS = [
    # ---- benign, quiet (the fleet on a good week) ----
    dict(host="web01", blurb="public frontend, three engineers, key-only",
         truth="benign", family="keys", users=["deploy", "alice", "sam"]),
    dict(host="api-edge", blurb="API edge, five engineers, key-only",
         truth="benign", family="keys", users=STAFF, start=7),
    dict(host="static-web", blurb="one deploy login a day",
         truth="benign", family="keys", users=["deploy"], start=6),
    dict(host="git-01", blurb="git server, key auth, four devs",
         truth="benign", family="keys", users=["alice", "bob", "carol", "sam"], start=9),
    dict(host="vault-01", blurb="secrets box, key-only, one operator",
         truth="benign", family="keys", users=["ops"], start=10),
    dict(host="proxy-01", blurb="egress proxy, key-only",
         truth="benign", family="keys", users=["netops"], start=8),
    dict(host="db-replica", blurb="replica, dba checks it daily",
         truth="benign", family="keys", users=["dba"], start=11),
    dict(host="app-02", blurb="app node, two engineers",
         truth="benign", family="keys", users=["deploy", "alice"], start=8),
    dict(host="redis-01", blurb="cache node, key-only, nobody types",
         truth="benign", family="keys", users=["deploy"], start=7),
    dict(host="lb-01", blurb="load balancer, key-only",
         truth="benign", family="keys", users=["netops"], start=9),
    dict(host="mail-gw", blurb="mail gateway, postfix account daily",
         truth="benign", family="keys", users=["postfix"], start=7),

    # ---- benign, noisy (findings that are true but not incidents) ----
    dict(host="k8s-node", blurb="broken cron: one failed login every hour",
         truth="benign", family="cron", user="backup", fails_per_hour=1),
    dict(host="cron-retry", blurb="retry loop: two failures an hour, all day",
         truth="benign", family="cron", user="backup", fails_per_hour=2),
    dict(host="ci-runner", blurb="build agent whose sudo password went stale",
         truth="benign", family="sudo_stale", user="runner", n=4),
    dict(host="jumpbox", blurb="admin doing admin things via sudo, as usual",
         truth="benign", family="sudo_cmds", user="ops",
         cmds=["/usr/bin/systemctl restart sshd", "/usr/bin/apt-get update",
               "/usr/sbin/useradd temp"]),
    dict(host="dev-vm", blurb="developer logging in from a hotel abroad",
         truth="benign", family="travel", user="emmanuel", away="198.51.100.7"),
    dict(host="homelab-nas", blurb="one human awake at 01:20, logging in at 01:20",
         truth="benign", family="night", user="owner", known=True),
    dict(host="backup-01", blurb="nightly backup job at 03:40 - odd hours, real job",
         truth="benign", family="night", user="backup", known=True, hour=3, minute=40),
    dict(host="newhire-laptop", blurb="new starter's first login, 04:30, her only one",
         truth="benign", family="night", user="dana", known=False, hour=4, minute=30),
    dict(host="helpdesk", blurb="two fat-fingered passwords, then in",
         truth="benign", family="typo", user="helpdesk", fails=2),
    dict(host="mon-01", blurb="monitoring agent, key auth every few hours",
         truth="benign", family="keys", users=["monitoring"], start=0),
    dict(host="dns-resolver", blurb="recursive resolver, sudo commands only",
         truth="benign", family="sudo_cmds", user="netops",
         cmds=["/usr/bin/rndc reload"], start=6),

    dict(host="cron-burst", blurb="deploy script retrying 8 times in 8 minutes",
         truth="benign", family="burst", user="deploy", ip="10.0.7.31", n=8, gap_s=60,
         start=(4, 0)),
    dict(host="typo-storm", blurb="human typed five wrong passwords, then the right one",
         truth="benign", family="typo", user="alice", fails=5),

    # ---- incidents, the shapes the tool is built for ----
    dict(host="bastion01", blurb="brute force on the front door, then a login that lands",
         truth="incident", expect="success_after_failures", family="burst",
         user="ops", ip="45.155.205.233", n=22, success=True, start=(2, 11)),
    dict(host="bastion02", blurb="40 failed passwords from one address, no success",
         truth="incident", expect="brute_force", family="burst",
         user="ops", ip="45.141.215.90", n=40, gap_s=12, start=(1, 40)),
    dict(host="jenkins", blurb="twelve failed passwords from one address in ten minutes",
         truth="incident", expect="brute_force", family="burst",
         user="jenkins", ip="5.188.206.14", n=12, gap_s=20, start=(3, 5)),
    dict(host="ssh-gw", blurb="12 failures in ten minutes from one host",
         truth="incident", expect="brute_force", family="burst",
         user="admin", ip="212.83.160.9", n=12, gap_s=45, start=(22, 10)),
    dict(host="web02", blurb="six misses, then the password that worked",
         truth="incident", expect="success_after_failures", family="burst",
         user="deploy", ip="91.240.118.172", n=6, success=True, start=(4, 41)),
    dict(host="postgres", blurb="five misses then a hit on the database host",
         truth="incident", expect="success_after_failures", family="burst",
         user="postgres", ip="103.75.190.11", n=5, success=True, start=(5, 12)),
    dict(host="mail-relay", blurb="credential stuffing: 30 failures, 10 IPs, 3 each",
         truth="incident", expect="distributed_failures", family="spray",
         user="admin", ips=TEN_SPRAY_IPS, per_ip=1, rounds=3, round_gap=9, start=(6, 2)),
    dict(host="gray-zone", blurb="credential stuffing where each source is >8 tries but no burst",
         truth="incident", expect="distributed_failures", family="spray",
         user="admin", ips=TEN_SPRAY_IPS, per_ip=3, rounds=3, round_gap=9, start=(6, 2)),
    dict(host="file-server", blurb="24 failures across four addresses, six each",
         truth="incident", expect="distributed_failures", family="spray",
         user="ftp", ips=FOUR_IPS, per_ip=6, rounds=1, start=(7, 30)),
    dict(host="sso-proxy", blurb="30 failures across six addresses against one account",
         truth="incident", expect="distributed_failures", family="spray",
         user="svc-sso", ips=SIX_IPS, per_ip=5, rounds=1, start=(23, 15)),
    dict(host="db-primary", blurb="username fishing, then root probes",
         truth="incident", expect="user_enumeration", family="enum", ip="185.220.101.34",
         users=["admin", "oracle", "postgres", "root", "ubuntu", "test", "gitlab",
                "jenkins", "backup", "mysql", "ansible", "kube", "deployer", "www"],
         start=(3, 2)),
    dict(host="ftp-old", blurb="22 invalid usernames from one address",
         truth="incident", expect="user_enumeration", family="enum", ip="141.98.10.62",
         users=[f"user{i}" for i in range(22)], start=(2, 0)),
    dict(host="legacy-app", blurb="six root login attempts, all refused",
         truth="incident", expect="root_login", family="root", ip="80.94.95.226", n=6),
    dict(host="wiki-02", blurb="root logged in at 04:10 - and it worked",
         truth="incident", expect="root_login", family="root", ip="194.26.29.113", n=2,
         success=True, start=(4, 10)),
    dict(host="build-box-2", blurb="nine failed sudo authentications for one user",
         truth="incident", expect="sudo_failures", family="sudo_stale", user="builder",
         n=9, start=(11, 0)),
    dict(host="jump-host", blurb="the insider: known user, known IP, four root commands",
         truth="incident", expect="escalation_to_root", family="sudo_cmds", user="bob",
         cmds=["/bin/cat /etc/shadow", "/usr/bin/rsync /home/bob/ /mnt/backup",
               "/usr/bin/scp /home/bob/notes.txt", "/usr/bin/tar czf /tmp/out.tgz /etc"]),
    dict(host="laptop-02", blurb="three misses then a successful password login at 04:00",
         truth="incident", expect="success_after_failures", family="burst",
         user="emmanuel", ip="91.240.118.172", n=3, success=True, start=(4, 2)),
    dict(host="cache-02", blurb="20 failures across four addresses at 02:00",
         truth="incident", expect="distributed_failures", family="spray",
         user="cache", ips=FOUR_IPS, per_ip=5, start=(2, 0)),
    dict(host="nas-02", blurb="first-ever login for a user, at 02:15",
         truth="incident", expect="odd_hours_login", family="night", user="guest",
         known=False, hour=2, minute=15),

    # ---- incidents built to slip through (candidates for the blind-spot list) ----
    dict(host="slow-drip", blurb="patient single source: 96 failures, one every 15 min",
         truth="incident", expect=None, family="slow_drip", user="admin",
         ip="45.155.205.233", n=96, every_min=15, start=(0, 0)),
    dict(host="rotate-all", blurb="40 attempts, 40 addresses, 40 usernames, one each",
         truth="incident", expect=None, family="rotate_all", n=40),
    dict(host="enum-spread", blurb="40 invalid usernames across ten addresses, four each",
         truth="incident", expect=None, family="enum_spread", ips=TEN_SPRAY_IPS,
         per_ip=4, users=[f"svc{i:02d}" for i in range(40)]),
    dict(host="patient-spray", blurb="30 failures, ten addresses, spread over 90 minutes",
         truth="incident", expect=None, family="patient_spray", user="admin",
         ips=TEN_SPRAY_IPS, rounds=3, every_min=45, start=(1, 0)),
    dict(host="two-then-in", blurb="only two failures before the password landed",
         truth="incident", expect=None, family="burst", user="deploy",
         ip="45.155.205.233", n=2, success=True, start=(8, 30)),
    dict(host="stolen-key", blurb="no failures at all: a valid key used from a new address",
         truth="incident", expect=None, family="stolen_key", user="alice",
         away="198.51.100.9", start=(11, 5)),
    dict(host="key-brute", blurb="30 failed public-key attempts from one address",
         truth="incident", expect="brute_force", family="key_brute",
         user="git", ip="45.155.205.233", n=30, start=(5, 0)),
]


def build(spec: dict) -> LogBuilder:
    b = LogBuilder(spec["host"])
    params = {k: v for k, v in spec.items() if k not in ("host", "blurb", "truth", "expect", "family")}
    options = dict(params)
    FAMILIES[spec["family"]](b, options)
    return b


def run() -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "logs").mkdir(exist_ok=True)
    rows = []

    for spec in SPECS:
        log_path = build(spec).write(OUT / "logs" / f"{spec['host']}.log")
        events = parse_file(log_path)
        findings = run_all(events, {})
        summary = summarize(events, findings)
        fired = sorted({f["detector"] for f in findings})
        expect = spec.get("expect")
        rows.append({
            "host": spec["host"],
            "blurb": spec["blurb"],
            "truth": spec["truth"],
            "expect": expect or "-",
            "events": summary["total_events"],
            "bytes": log_path.stat().st_size,
            "findings": summary["findings"],
            "critical": summary["by_severity"].get("critical", 0),
            "high": summary["by_severity"].get("high", 0),
            "medium": summary["by_severity"].get("medium", 0),
            "low": summary["by_severity"].get("low", 0),
            "score": summary["score"],
            "grade": summary["grade"],
            "verdict": summary["verdict"],
            "detectors": fired,
            "caught": bool(expect and expect in fired),
            "false_alarm": spec["truth"] == "benign"
            and (summary["by_severity"].get("critical", 0) + summary["by_severity"].get("high", 0)) > 0,
            "top": [f"{f['severity']}: {f['title']}" for f in findings[:3]],
        })

    payload = {
        "tool": f"logsentinel {_VERSION}",
        "generated": datetime.now().isoformat(timespec="seconds"),
        "places": rows,
    }
    (OUT / "fifty-places.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    with (OUT / "fifty-places.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["host", "truth", "expect", "events", "findings", "critical", "high",
                  "medium", "low", "score", "grade", "caught", "false_alarm", "verdict"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row[k] for k in fields})
    return payload


def metrics(rows: list[dict]) -> dict:
    incidents = [r for r in rows if r["truth"] == "incident"]
    benign = [r for r in rows if r["truth"] == "benign"]
    caught = [r for r in incidents if r["caught"]]
    missed = [r for r in incidents if not r["caught"]]
    false_alarms = [r for r in benign if r["false_alarm"]]
    clean = [r for r in benign if not r["findings"]]
    noisy = [r for r in benign if r["findings"] and not r["false_alarm"]]
    grade_count: dict[str, int] = {}
    for r in rows:
        grade_count[r["grade"]] = grade_count.get(r["grade"], 0) + 1
    return {
        "incidents": incidents, "benign": benign, "caught": caught, "missed": missed,
        "false_alarms": false_alarms, "clean": clean, "noisy": noisy,
        "grades": grade_count,
        "mean_incident": statistics.mean([r["score"] for r in incidents]),
        "mean_benign": statistics.mean([r["score"] for r in benign]),
    }


def render_markdown(payload: dict) -> str:
    rows = payload["places"]
    m = metrics(rows)
    out = [
        "# LogSentinel across fifty places",
        "",
        "Fifty synthetic hosts, one detector with one set of defaults, no per-host tuning.",
        "Every host carries a label fixed **before** the scan: what really happened there,",
        "and which detector ought to see it. That turns a demo into a scorecard - it can",
        "now be wrong, and the ways it is wrong are the interesting part.",
        "",
        f"- Hosts: {len(rows)} ({len(m['incidents'])} with a real incident, "
        f"{len(m['benign'])} benign)",
        f"- Incidents caught by their expected detector: "
        f"**{len(m['caught'])}/{len(m['incidents'])}**",
        f"- Benign hosts raising a high or critical finding: "
        f"**{len(m['false_alarms'])}/{len(m['benign'])}**",
        f"- Benign hosts with no finding at all: {len(m['clean'])}/{len(m['benign'])}",
        f"- Mean score: {m['mean_benign']:.0f} on benign, {m['mean_incident']:.0f} on incident hosts",
        "",
        "## The bug this corpus found",
        "",
        "`gray-zone` is credential stuffing exactly like `mail-relay` - 90 failures, ten",
        "addresses, one account - except each address tries nine times instead of three,",
        "spread over 24 minutes. On the v1.2.0 code it scored **100/100, grade A, zero",
        "findings**: `distributed_failures` declined because one source had more than",
        "`fail_threshold` failures *in total*, and `brute_force` declined because no",
        "ten-minute window ever held eight. The yield condition compared a whole-window total",
        "against a per-window threshold, so each detector stepped aside for the other.",
        "",
        "The fix asks a sharper question: yield to `brute_force` only when a source actually",
        "bursts *inside the burst window*. After it, `gray-zone` scores **75/B with a",
        "critical**, caught goes 19/26 -> 20/26, and two tests pin both directions -",
        "nine-per-source-over-24-minutes must fire, one bursting source stays `brute_force`'s.",
        "Second time a simulation found a hole that reading the code did not; that is the",
        "whole argument for labelling the corpus before scanning it.",
        "",
        "| Host | Events | Findings | C/H/M/L | Score | Grade | Truth | Expected | Caught |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        counts = f"{r['critical']}/{r['high']}/{r['medium']}/{r['low']}"
        caught = "yes" if r["caught"] else ("MISS" if r["truth"] == "incident" else "-")
        out.append(f"| `{r['host']}` | {r['events']} | {r['findings']} | {counts} | "
                   f"**{r['score']}** | {r['grade']} | {r['truth']} | `{r['expect']}` | {caught} |")

    out += ["", "C/H/M/L = critical/high/medium/low findings. Score = 100 minus deductions "
            "(critical -25, high -15, medium -8, low -3).", "",
            "## Grade distribution", ""]
    for grade in "ABCDF":
        if m["grades"].get(grade):
            out.append(f"- **{grade}**: {m['grades'][grade]} host(s)")
    out += ["", "## Where it was wrong", ""]

    if m["false_alarms"]:
        out.append(f"**{len(m['false_alarms'])} benign host(s) produced a high or critical "
                   "finding.** That is the expensive failure: a page at 3am for a typo.")
        out.append("")
        for r in m["false_alarms"]:
            out.append(f"- `{r['host']}` - {r['blurb']}. Fired: "
                       + ", ".join(f"`{d}`" for d in r["detectors"])
                       + f" (score {r['score']}).")
        out.append("")
    if m["missed"]:
        out.append(f"**{len(m['missed'])} incident host(s) were missed or under-called.**")
        out.append("")
        for r in m["missed"]:
            seen = (", ".join(f"`{d}`" for d in r["detectors"])
                    if r["detectors"] else "nothing")
            out.append(f"- `{r['host']}` - {r['blurb']}. Findings: {seen} "
                       f"(score {r['score']}, grade {r['grade']}).")
        out.append("")
    if m["noisy"]:
        out.append(f"**{len(m['noisy'])} benign host(s) produced only low/medium noise** - "
                   "correct observations that are not incidents:")
        out.append("")
        for r in m["noisy"]:
            out.append(f"- `{r['host']}` - {r['blurb']}. "
                       + ", ".join(f"`{d}`" for d in r["detectors"])
                       + f" (score {r['score']}).")
        out.append("")

    out += ["## Per-detector tally", "",
            "| Detector | Findings | Hosts |", "| --- | --- | --- |"]
    for name, _fn, _desc in DETECTORS:
        hosts = [r["host"] for r in rows if name in r["detectors"]]
        total = sum(sum(1 for d in r["detectors"] if d == name) for r in rows)
        out.append(f"| `{name}` | {len(hosts)} | {', '.join(hosts) if hosts else '-'} |")

    out += ["", "## What fifty places taught that ten did not", "",
            "The ten-host run found one blind spot (`mail-relay`) because the hosts were "
            "written one at a time, each from a story. Fifty forces the other method: label "
            "the outcome first, then look for the delta. Three classes showed up that a "
            "ten-host narrative would have missed.", "",
            "1. **A patient source needs a different window, not a smaller one.** `slow-drip` "
            "sends 96 failures all day from one address; no ten-minute window ever holds eight "
            "and no 30-minute spray window holds twenty, so on v1.3.0 it scored 100/A. The fix "
            "is not a lower threshold - that turns `cron-retry` (two failures an hour, 48 a "
            "day) into a page - it is a *day*-long window: v1.4.0's `slow_spray` fires at 60 "
            "failures from one source per rolling day, so `slow-drip` now reads 85/B while "
            "`cron-retry` and `k8s-node` stay quiet. Its label here stays `expect=None` on "
            "purpose: the corpus records what was blind when it was written, and the closing "
            "section tracks what got fixed since.",
            "2. **A slow spray is a window problem, not a per-source problem.** "
            "`patient-spray` (ten sources, one attempt each every 45 minutes) keeps the exact "
            "shape of credential stuffing while every 30-minute window holds only one round - "
            "ten failures, half of what `distributed_failures` wants. v1.5.0 widens the same "
            "question to three hours and asks for more evidence in exchange: 20 failures across "
            "6+ sources, high at 1.5x (85/B here). Slower evidence is weaker evidence, which is "
            "why the long horizon needs *more* of it, not less.",
            "3. **Rotating source *and* username defeats aggregation and enumeration at once.** "
            "`rotate-all` (40 addresses, 40 names, one try each) trips nothing, and "
            "`enum-spread` (40 invalid names over ten addresses) trips nothing either, because "
            "`user_enumeration` still counts per address. Grouping by account was the v1.2.0 "
            "fix; grouping by *campaign* is the next one, and it needs data this file does not "
            "have.",
            "4. **A stolen key is quiet by construction.** `stolen-key` logs in successfully "
            "from a new address with zero failures: the only trace is a low `new_source_ip`, "
            "which is also what a hotel produces (`dev-vm`). Two hosts, one finding, opposite "
            "meanings - which is exactly why the evidence lines exist and the score does not "
            "claim to resolve it.",
            "",
            "And one good surprise: `key-brute` - thirty failed *public-key* attempts, no "
            "passwords at all - is caught by `brute_force`. The parser treats `Failed publickey` "
            "as an auth failure, so the SSH key path is not the hole it looks like.",
            "",
            "## Blind spots: open and closed", "",
            "The six hosts built to slip through are the honest measure of what this tool is "
            "not. Their status, by version - two are now closed, four are still open:", "",
            "| Host | Blind spot | Status |", "| --- | --- | --- |",
            "| `slow-drip` | one source, steady failures across a day | **closed in 1.4.0** - "
            "`slow_spray` (85/B, high) |",
            "| `patient-spray` | a spray slower than the 30-minute window | **closed in 1.5.0** - "
            "`patient_spray` (85/B, high) |",
            "| `rotate-all` | address *and* username rotate every attempt | open - needs "
            "campaign grouping across keys |",
            "| `enum-spread` | invalid usernames spread over many addresses | open - "
            "`user_enumeration` is still per address |",
            "| `two-then-in` | two failures then a hit | open - a threshold of 3, and lowering "
            "it is how typos become incidents |",
            "| `stolen-key` | valid key from a new address, zero failures | open - "
            "indistinguishable here from a hotel, by design |",
            "",
            "Being explicit about this list is the point: a detector that claims to see "
            "everything is a detector nobody can calibrate.",
            "",
            "## Reproduce", "",
            "```bash",
            "python simulations/fifty_places.py",
            'python -m logsentinel scan --authlog simulations/results/logs/mail-relay.log',
            "```", ""]
    return "\n".join(out)


if __name__ == "__main__":
    payload = run()
    md = render_markdown(payload)
    (OUT / "fifty-places.md").write_text(md, encoding="utf-8")
    print(md)
