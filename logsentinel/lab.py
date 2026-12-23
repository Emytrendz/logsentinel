"""Synthetic "night of the attack" generator - the reproducible demo.

One deterministic auth.log (same seed -> byte-identical file) that tells a
complete intrusion story inside otherwise boring traffic:

- a normal working day (deploy deploying, admin-ish sudo use)
- 02:11  a burst of failed passwords from 45.155.205.233
- 02:20  the same IP logs in as deploy - the compromise
- 02:21  the attacker reaches for root via sudo
- 02:23  sudo brute-force, then direct root probes
- 03:00  a second IP fishing for usernames
- 01:14  one odd-hours login from a first-time source (the red herring)

Every detector in the package fires on this file, so CI can assert the
whole pipeline end to end without a real server.
"""

from __future__ import annotations

from pathlib import Path

BASE = "2026-12-24T"  # ISO stamps; the day traffic is logged on the 23rd
HOST = "web01"


def _line(ts: str, app: str, pid: int, msg: str) -> str:
    return f"{ts} {HOST} {app}[{pid}]: {msg}"


def generate(path, seed: int = 1337, year: int = 2026) -> Path:
    path = Path(path)
    lines: list[str] = []
    pid = 4000

    def nxt() -> int:
        nonlocal pid
        pid += 1
        return pid

    # ---- the boring working day (Dec 23) -------------------------------
    lines.append(_line(f"{year}-12-23T08:59:12.310000+00:00", "sshd", nxt(),
                       "Accepted publickey for deploy from 203.0.113.5 port 51422 ssh2"))
    lines.append(_line(f"{year}-12-23T08:59:13.104000+00:00", "sshd", nxt(),
                       "session opened for user deploy by (uid=0)"))
    lines.append(_line(f"{year}-12-23T09:14:40.882000+00:00", "sudo", nxt(),
                       "deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
                       "COMMAND=/usr/bin/systemctl restart nginx"))
    lines.append(_line(f"{year}-12-23T12:02:51.020000+00:00", "sshd", nxt(),
                       "Accepted publickey for alice from 203.0.113.5 port 51540 ssh2"))
    lines.append(_line(f"{year}-12-23T17:44:19.733000+00:00", "sshd", nxt(),
                       "session closed for user alice"))
    lines.append(_line(f"{year}-12-23T18:05:27.411000+00:00", "sshd", nxt(),
                       "session closed for user deploy"))

    # ---- 01:14 the red herring: odd-hours login, first-time source -----
    lines.append(_line(f"{BASE}01:14:55.640000+00:00", "sshd", nxt(),
                       "Accepted publickey for alice from 198.51.100.7 port 44892 ssh2"))
    lines.append(_line(f"{BASE}01:15:00.201000+00:00", "sshd", nxt(),
                       "session opened for user alice by (uid=0)"))
    lines.append(_line(f"{BASE}01:38:11.905000+00:00", "sshd", nxt(),
                       "session closed for user alice"))

    # ---- 02:11 the brute force -----------------------------------------
    t = 2 * 3600 + 11 * 60 + 3
    users = ["deploy"] * 17
    for i, user in enumerate(users):
        secs = t + i * 29  # 17 tries across ~8 minutes
        hh, mm, ss = secs // 3600, (secs % 3600) // 60, secs % 60
        lines.append(_line(f"{BASE}{hh:02d}:{mm:02d}:{ss:02d}.{i % 9}00000+00:00",
                           "sshd", nxt(),
                           f"Failed password for {user} from 45.155.205.233 "
                           f"port {41000 + i * 7} ssh2"))

    # ---- 02:20 the compromise ------------------------------------------
    lines.append(_line(f"{BASE}02:20:07.512000+00:00", "sshd", nxt(),
                       "Accepted password for deploy from 45.155.205.233 port 51234 ssh2"))
    lines.append(_line(f"{BASE}02:20:09.003000+00:00", "sshd", nxt(),
                       "session opened for user deploy by (uid=0)"))

    # ---- 02:21 the attacker reaches for root ---------------------------
    lines.append(_line(f"{BASE}02:21:44.280000+00:00", "sudo", nxt(),
                       "deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
                       "COMMAND=/bin/cat /var/log/auth.log"))
    lines.append(_line(f"{BASE}02:22:03.774000+00:00", "sudo", nxt(),
                       "deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/su"))

    # ---- 02:23 sudo brute-force, then direct root probes ----------------
    for secs in (2 * 3600 + 23 * 60 + 30, 2 * 3600 + 23 * 60 + 41, 2 * 3600 + 24 * 60 + 2):
        hh, mm, ss = secs // 3600, (secs % 3600) // 60, secs % 60
        lines.append(_line(f"{BASE}{hh:02d}:{mm:02d}:{ss:02d}.110000+00:00", "sudo", nxt(),
                           "pam_unix(sudo:auth): authentication failure; "
                           "log= cookie? tty=pts/0 ruser= deploy rhost=  user=deploy"))
    for mm, ss in ((25, 14), (25, 52)):
        lines.append(_line(f"{BASE}02:{mm:02d}:{ss:02d}.000000+00:00", "sshd", nxt(),
                           f"Failed password for root from 45.155.205.233 port {51800 + ss} ssh2"))
    lines.append(_line(f"{BASE}02:26:30.900000+00:00", "sshd", nxt(),
                       "session closed for user deploy"))

    # ---- 03:00 the second IP: username fishing --------------------------
    fishing = ["guest", "test1", "admin1", "oracle", "postgres", "ubuntu",
               "git", "jenkins", "deploy1", "user", "backup"]
    t = 3 * 3600 + 41
    for i, user in enumerate(fishing):
        secs = 3 * 3600 + 12 * 60 + i * 172  # spread over ~31 minutes
        hh, mm, ss = secs // 3600, (secs % 3600) // 60, secs % 60
        lines.append(_line(f"{BASE}{hh:02d}:{mm:02d}:{ss:02d}.{(i * 3) % 10}00000+00:00",
                           "sshd", nxt(),
                           f"Invalid user {user} from 185.220.101.34 port {43200 + i * 11}"))

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
