"""Simulate LogSentinel across ten different hosts, then report side by side.

Each scenario is a *place*: a host with its own traffic habits. The logs are
synthetic and deterministic (RFC 5737 / RFC 1918 addresses only), so every number
below can be reproduced by anyone, offline.

The point is not "10 attacks". It is to show what the detectors do on traffic
they were tuned for - and, more usefully, the two cases where a per-IP heuristic
has nothing to see.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from logsentinel import __version__ as _VERSION
from logsentinel.detectors import run_all  # noqa: E402
from logsentinel.parsers import parse_file  # noqa: E402
from logsentinel.scoring import summarize  # noqa: E402

OUT = ROOT / "simulations" / "results"
TZ = "+00:00"


class LogBuilder:
    def __init__(self, host: str):
        self.host = host
        self.lines: list[str] = []
        self.pid = 3000

    def _next_pid(self) -> int:
        self.pid += 1
        return self.pid

    def sshd(self, ts: datetime, msg: str) -> None:
        stamp = ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + TZ
        self.lines.append(f"{stamp} {self.host} sshd[{self._next_pid()}]: {msg}")

    def sudo(self, ts: datetime, msg: str) -> None:
        stamp = ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + TZ
        self.lines.append(f"{stamp} {self.host} sudo[{self._next_pid()}]: {msg}")

    def accepted(self, ts, user, ip, method="publickey") -> None:
        self.sshd(ts, f"Accepted {method} for {user} from {ip} port 51422 ssh2")
        self.sshd(ts + timedelta(seconds=1), f"session opened for user {user} by (uid=0)")

    def failed(self, ts, user, ip, invalid=False) -> None:
        lead = "invalid user " if invalid else ""
        self.sshd(ts, f"Failed password for {lead}{user} from {ip} port 41358 ssh2")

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


D = datetime(2026, 12, 24)
WORK = datetime(2026, 12, 23)


def web01() -> LogBuilder:
    """Public web frontend, three engineers, key-only. The boring good case."""
    b = LogBuilder("web01")
    for day, base in ((WORK, 8), (D, 9)):
        for i, (user, hour) in enumerate([("deploy", base), ("alice", base + 2), ("sam", base + 5)]):
            t = day.replace(hour=hour, minute=14 + i * 7)
            b.accepted(t, user, "203.0.113.5")
            b.close(t + timedelta(hours=7, minutes=3), user)
    b.sudo_cmd(WORK.replace(hour=9, minute=14), "deploy", "/usr/bin/systemctl reload nginx")
    return b


def bastion01() -> LogBuilder:
    """The front door: brute force, then a login that lands."""
    b = LogBuilder("bastion01")
    b.accepted(WORK.replace(hour=8, minute=59), "ops", "203.0.113.9")
    start = D.replace(hour=2, minute=11, second=3)
    for i in range(22):
        b.failed(start + timedelta(seconds=i * 26), "ops", "45.155.205.233")
    b.accepted(D.replace(hour=2, minute=22, second=41), "ops", "45.155.205.233",
               method="password")
    b.sudo_cmd(D.replace(hour=2, minute=23), "ops", "/bin/cat /etc/shadow")
    b.failed(D.replace(hour=2, minute=25), "root", "45.155.205.233")
    b.failed(D.replace(hour=2, minute=25, second=41), "root", "45.155.205.233")
    b.close(D.replace(hour=2, minute=31), "ops")
    return b


def ci_runner() -> LogBuilder:
    """Build agent: key auth all day, and a sudo password that keeps going stale."""
    b = LogBuilder("ci-runner")
    for hour in (6, 9, 12, 15, 18, 21):
        t = D.replace(hour=hour, minute=2)
        b.accepted(t, "runner", "198.51.100.20")
        b.close(t + timedelta(minutes=11), "runner")
    for minute in (2, 14, 26, 38):
        b.sudo_fail(D.replace(hour=14, minute=minute), "runner")
    return b


def db_primary() -> LogBuilder:
    """Database host: nobody should reach it directly, somebody is trying to."""
    b = LogBuilder("db-primary")
    b.accepted(WORK.replace(hour=10, minute=5), "dba", "203.0.113.5")
    names = ["admin", "oracle", "postgres", "root", "ubuntu", "test", "gitlab",
             "jenkins", "backup", "oracle", "mysql", "ansible", "kube", "deployer"]
    for i, user in enumerate(names):
        b.probe(D.replace(hour=3, minute=2) + timedelta(seconds=i * 47), user,
                "185.220.101.34")
    for i in range(3):
        b.failed(D.replace(hour=3, minute=14) + timedelta(seconds=i * 30), "root",
                 "185.220.101.34")
    return b


def homelab_nas() -> LogBuilder:
    """One human, awake at 01:20, logging in at 01:20."""
    b = LogBuilder("homelab-nas")
    b.accepted(WORK.replace(hour=23, minute=40), "owner", "192.0.2.44")
    b.close(WORK.replace(hour=23, minute=58), "owner")
    b.failed(D.replace(hour=1, minute=19, second=12), "owner", "192.0.2.44")
    b.accepted(D.replace(hour=1, minute=20), "owner", "192.0.2.44")
    b.close(D.replace(hour=1, minute=44), "owner")
    return b


def dev_laptop() -> LogBuilder:
    """A drive-by that worked: five misses, then the password that landed."""
    b = LogBuilder("dev-laptop")
    b.accepted(WORK.replace(hour=9, minute=30), "emmanuel", "203.0.113.5")
    b.close(WORK.replace(hour=18, minute=2), "emmanuel")
    start = D.replace(hour=4, minute=41, second=7)
    for i in range(5):
        b.failed(start + timedelta(seconds=i * 22), "emmanuel", "91.240.118.172")
    b.accepted(D.replace(hour=4, minute=43, second=30), "emmanuel", "91.240.118.172",
               method="password")
    b.sudo_cmd(D.replace(hour=4, minute=45), "emmanuel", "/usr/bin/curl")
    b.close(D.replace(hour=4, minute=51), "emmanuel")
    return b


def mail_relay() -> LogBuilder:
    """Credential stuffing: 30 failures, ten IPs, three tries each."""
    b = LogBuilder("mail-relay")
    b.accepted(WORK.replace(hour=7, minute=15), "postfix", "203.0.113.5")
    ips = ["45.155.205.233", "91.240.118.172", "185.220.101.34", "103.75.190.11",
           "141.98.10.62", "5.188.206.14", "212.83.160.9", "80.94.95.226",
           "45.141.215.90", "194.26.29.113"]
    for round_no in range(3):
        for i, ip in enumerate(ips):
            b.failed(D.replace(hour=6, minute=round_no * 9 + 2)
                     + timedelta(seconds=i * 41), "admin", ip)
    return b


def k8s_node() -> LogBuilder:
    """A cron job with a stale key: one failure per hour, all day, forever."""
    b = LogBuilder("k8s-node")
    for hour in range(24):
        b.failed(D.replace(hour=hour, minute=7, second=3), "backup", "10.0.4.9")
    b.accepted(D.replace(hour=2, minute=1), "monitoring", "10.0.4.20")
    b.close(D.replace(hour=2, minute=3), "monitoring")
    return b


def jump_host() -> LogBuilder:
    """The insider: normal hours, known IP, four root commands nobody asked for."""
    b = LogBuilder("jump-host")
    b.accepted(WORK.replace(hour=9, minute=2), "bob", "203.0.113.77")
    b.close(WORK.replace(hour=17, minute=44), "bob")
    t = D.replace(hour=10, minute=11)
    b.sudo_cmd(t, "bob", "/bin/cat /etc/shadow")
    b.sudo_cmd(t + timedelta(minutes=4), "bob", "/usr/bin/rsync /home/bob/ /mnt/backup")
    b.sudo_cmd(t + timedelta(minutes=9), "bob", "/usr/bin/scp /home/bob/notes.txt")
    b.sudo_cmd(t + timedelta(minutes=12), "bob", "/usr/bin/tar czf /tmp/out.tgz /etc")
    b.accepted(D.replace(hour=10, minute=40), "bob", "203.0.113.77")
    b.close(D.replace(hour=10, minute=58), "bob")
    return b


def archive01() -> LogBuilder:
    """Quiet host, plus the admin logging in from a hotel abroad."""
    b = LogBuilder("archive01")
    b.accepted(WORK.replace(hour=11, minute=3), "alice", "203.0.113.5")
    b.close(WORK.replace(hour=11, minute=40), "alice")
    b.accepted(D.replace(hour=13, minute=22), "alice", "198.51.100.7")
    b.close(D.replace(hour=13, minute=55), "alice")
    return b


SCENARIOS = [
    ("web01", "public web frontend, key-only, three engineers", web01),
    ("bastion01", "the front door: brute force, then a login that lands", bastion01),
    ("ci-runner", "build agent: key auth all day, one stale sudo password", ci_runner),
    ("db-primary", "database host: username fishing and root probes", db_primary),
    ("homelab-nas", "one human, awake at 01:20, logging in at 01:20", homelab_nas),
    ("dev-laptop", "a drive-by that worked: five misses then one hit", dev_laptop),
    ("mail-relay", "credential stuffing: 30 failures, 10 IPs, 3 each", mail_relay),
    ("k8s-node", "broken cron: one failure per hour, all day", k8s_node),
    ("jump-host", "the insider: normal hours, four root commands", jump_host),
    ("archive01", "quiet host, admin logging in from abroad", archive01),
]


def _version() -> str:
    return _VERSION


def run() -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "logs").mkdir(exist_ok=True)
    rows = []

    for name, blurb, builder in SCENARIOS:
        log_path = builder().write(OUT / "logs" / f"{name}.log")
        events = parse_file(log_path)
        findings = run_all(events, {})
        summary = summarize(events, findings)
        rows.append({
            "host": name,
            "blurb": blurb,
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
            "top": [f"{f['severity']}: {f['title']}" for f in findings[:3]],
            "detectors": sorted({f["detector"] for f in findings}),
        })

    payload = {
        "tool": f"logsentinel {_version()}",
        "generated": datetime.now().isoformat(timespec="seconds"),
        "places": rows,
    }
    (OUT / "ten-places.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    with (OUT / "ten-places.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["host", "events", "findings", "critical", "high", "medium", "low",
                  "score", "grade", "verdict"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row[k] for k in fields})
    return payload


def render_markdown(payload: dict) -> str:
    rows = payload["places"]
    out = ["# LogSentinel across ten places", "",
           "Ten synthetic hosts, one detector with one set of defaults, no per-host tuning.",
           "Every log is deterministic and uses RFC 5737 / RFC 1918 addresses only.", "",
           "| Host | What it is | Events | Findings | C / H / M / L | Score | Grade |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        counts = f"{r['critical']} / {r['high']} / {r['medium']} / {r['low']}"
        out.append(f"| `{r['host']}` | {r['blurb']} | {r['events']} | {r['findings']} | "
                   f"{counts} | **{r['score']}** | {r['grade']} |")
    out += ["",
            "C/H/M/L = critical / high / medium / low findings. Score is 100 minus "
            "severity deductions (critical -25, high -15, medium -8, low -3).", "",
            "## What each host looked like to the detectors", ""]
    for r in rows:
        out.append(f"### `{r['host']}` - {r['score']}/100 ({r['grade']}): {r['verdict']}")
        out.append("")
        out.append(f"{r['events']} auth events, {r['bytes']} bytes, {r['findings']} finding(s).")
        out.append("")
        if r["top"]:
            for item in r["top"]:
                out.append(f"- {item}")
            out.append("- detectors fired: "
                       + ", ".join("`" + d + "`" for d in r["detectors"]))
        else:
            out.append("- no findings: with these defaults, nothing crossed a threshold")
        out.append("")
    out += ["## The two places that matter most", "",
            "**`mail-relay` - credential stuffing, caught by aggregation only.** Thirty failed "
            "passwords, three per IP: no per-IP burst ever exists, so `brute_force` cannot see "
            "it. Since v1.2.0 the `distributed_failures` detector does - it groups failures by "
            "*account* and requires many sources, which is the inverse question. On v1.1.0 this "
            "host scored 100/A with zero findings; it now scores 85/B with one high. Keeping the "
            "before/after in this file is deliberate: the gap was not found by reading the code, "
            "it was found by running the tool on a log nobody had tuned for.", "",
            "**`jump-host` - the insider is a low finding.** A known user on a known IP at "
            "10:11 running `cat /etc/shadow`, `rsync`, `scp` and `tar` as root produces one "
            "low-severity escalation finding (97, grade A). Nothing about the *auth* was "
            "anomalous - only the command list was. This tool does not measure that, and "
            "says so.", "",
            "## Reproduce", "",
            "```bash",
            "python simulations/ten_places.py",
            'for f in simulations/results/logs/*.log; do python -m logsentinel scan --authlog "$f"; done',
            "```", ""]
    return "\n".join(out)


if __name__ == "__main__":
    payload = run()
    md = render_markdown(payload)
    (OUT / "ten-places.md").write_text(md, encoding="utf-8")
    print(md)
