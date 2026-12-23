<p align="center"><img src="assets/banner.png" alt="LogSentinel banner" width="100%"></p>

# logsentinel

**Detect the attacker in your auth logs with one command.** 8 detectors over Linux `auth.log` - brute force, success-after-fail compromises, root probes, username fishing, sudo escalation, odd-hours logins, first-time source IPs. Severity-weighted scoring, SARIF for CI, a live dashboard, and a built-in synthetic "night of the attack" generator so every number below is reproducible offline. Zero dependencies, reads plain files, nothing leaves your machine.

```bash
python -m logsentinel scan --authlog /var/log/auth.log
```

Most "log analysis" repos are regex soup with no opinion. This one makes claims you can check: each finding carries the exact raw lines that triggered it, a severity, and a threshold that is documented, configurable, and tested in both directions - it fires on the attack, and it stays silent on the look-alike that should not trip it.

## The demo that matters

`logsentinel lab` writes a deterministic attack night inside otherwise boring traffic. Scanning it:

```bash
python -m logsentinel lab --out attack-night.log
python -m logsentinel scan --authlog attack-night.log --out reports --formats md,json
```

| Finding | Severity | What the log actually contained |
| --- | --- | --- |
| 17 failed passwords from `45.155.205.233` in 10 min | **CRITICAL** | the brute force, 02:11-02:18 |
| `deploy` logged in from the same IP after 17 failures | **CRITICAL** | 02:20:07 - the compromise |
| root over SSH: 2 attempts, 0 accepted | **HIGH** | 02:25 - give up on root, the attacker didn't |
| 3 failed sudo/su authentications for `deploy` | MEDIUM | 02:23 - sudo password guessing |
| 11 invalid-user probes from `185.220.101.34` | MEDIUM | 03:12-03:40 - a second IP fishing usernames |
| odd-hours logins (`alice` at 01:14, `deploy` at 02:20) | LOW | the red herring + the compromise, seen cheaply |
| first-time source IPs for both users | LOW | `198.51.100.7` is normal travel; `45.155.205.233` is not |
| 3 root-level sudo/su commands by `deploy` | LOW | including `/bin/cat /var/log/auth.log` |

**Score 4/100 (F) - "under active attack"**, from a 47-event, 5 KB log. The same scan on the boring day traffic scores **100/100 (A)**, and CI gates both directions on every push.

The interesting one is `success_after_failures`: the same IP that failed 17 times then succeeded once. No single line in the log is an attack - the *sequence* is. That is the same lesson the multi-turn chapter of [`llm-redteam`](https://github.com/Emytrendz/llm-redteam) teaches from the other side: per-message (or per-line) judgment misses what only a window can see.

## The dashboard

`logsentinel serve` puts the same findings on a live page - score gauge, severity
filter, and every finding one click away from the raw lines that produced it.

```bash
python -m logsentinel serve --authlog /var/log/auth.log
# > serving http://127.0.0.1:8800 (4/100 grade F, 10 finding(s))
```

Every page refresh re-scans the file, so leave it open on a box you are investigating
and the view keeps up with the log as new lines land. Still one dependency-free
command: the HTML is a string, the data is `/api/report`, and thresholds are the same
flags `scan` takes.

It binds `127.0.0.1` and has no authentication, on purpose - it serves the contents of
an auth log, so `--host 0.0.0.0` is a decision the tool makes you type out loud (and
warns about when you do).

## Quick start

```bash
git clone https://github.com/Emytrendz/logsentinel.git && cd logsentinel
python -m logsentinel lab --out attack-night.log        # synthetic attack, offline
python -m logsentinel scan --authlog attack-night.log   # watch all 8 detectors fire
python -m logsentinel serve --authlog attack-night.log  # ... or open it as a dashboard

# your real log (classic syslog or rsyslog ISO, auto-detected per line)
python -m logsentinel scan --authlog /var/log/auth.log --year 2026 --out reports --formats md,json
# with SARIF, findings land in GitHub code scanning
python -m logsentinel scan --authlog /var/log/auth.log --out reports --formats sarif
```

Tune the guesses to your traffic - defaults suit a small server, not a bastion:

```bash
python -m logsentinel list                              # all detectors + defaults
python -m logsentinel scan --authlog auth.log \
  --window-min 15 --fail-threshold 12 --success-after 2 --odd-start 1 --odd-end 6
```

## The detectors

| Detector | Fires when | Severity |
| --- | --- | --- |
| `brute_force` | N failed passwords from one IP inside a sliding window (8 in 10 min; critical at 2x) | high / critical |
| `success_after_failures` | a login from an IP with enough recent failures (3) - the compromise signature | critical |
| `root_login` | any SSH as `root` (refused = high, accepted = critical) | high / critical |
| `user_enumeration` | many invalid-user probes from one IP (10) | medium |
| `sudo_failures` | repeated failed sudo/su per user (3) | medium |
| `odd_hours_login` | successes inside the odd-hours window (00:00-05:00); medium only for users never seen before | low / medium |
| `new_source_ip` | a success from an IP the user never used in this log | low |
| `escalation_to_root` | sudo/su commands reaching root | low |

Every threshold is a documented guess about your traffic, which is why `list` prints them and every flag overrides one. The CI suite tests each detector twice: against its attack, and against the look-alike normal traffic that must **not** fire it (7 failures is a typo storm, one failure then success is Monday, hourly failures is a broken cron - none of these are brute force).

## How the score works

Each finding deducts: **critical -25, high -15, medium -8, low -3**. What remains is how quiet the log was.

| Grade | Score | Meaning |
| --- | --- | --- |
| A | >= 90 | quiet - nothing anomalous |
| B | 75-89 | minor anomalies - skim the lows |
| C | 60-74 | suspicious activity present |
| D | 40-59 | likely intrusion activity |
| F | < 40 | under active attack |

It is a triage number, not a probability: one critical compromise cannot hide behind nine low-severity noise findings, and the deductions are visible in the report so you can disagree with the arithmetic, not just the conclusion.

## Gates for CI

Two directions, both proven by the demo log:

```bash
# a log that should be quiet - fail the build if findings appear
python -m logsentinel scan --authlog /var/log/auth.log --min-score 90

# a canary: the attack night must be detected - fail the build if it is not
python -m logsentinel scan --authlog attack-night.log --max-score 90
```

With `--formats sarif`, findings land in GitHub code scanning as annotations.

## Honest limitations

- **Single host, auth logs only.** No syslog shipping, no journald, no Windows EVTX, no network telemetry. If your intrusion never touches auth, this sees nothing.
- **Heuristics with guesses in them.** 8-in-10-minutes is a config value, not a law. A patient attacker at 7-in-10 gets through; drop the threshold and typo storms page you at 3am. Tune per host, and treat grade A as "this corpus is quiet", never "this host is secure".
- **No IP reputation, no geo.** `new_source_ip` says "unfamiliar", not "hostile" - a VPN exit is the same finding as an attacker. The evidence lines exist precisely so a human decides.
- **UTC-ish assumptions.** Odd-hours detection uses the timestamps in the log; if your server logs in a timezone nobody on it lives in, the "odd hours" are odd for nobody.
- **Classic syslog has no year.** Pass `--year`, or December quietly lands in the wrong year and your windows go strange.
- **Score is triage, not forensics.** Deductions are linear and uncorrelated; five low findings from one noisy cron host read the same as five low findings from five hosts. Read the findings table, not the number alone.
- **The dashboard is for you, not your team.** Loopback only, no auth, no history: it re-scans one file on demand, and it does not persist anything.

## Changelog

- **1.1.0** - `logsentinel serve`: a live loopback dashboard (score gauge, severity filter, evidence one click away), re-scanning the log on every request. `--host`/`--port`/`--refresh`/`--open`, loopback by default, no auth on purpose. 64 tests, including a live re-scan test that proves new log lines show up.
- **1.0.0** - initial release: auth.log parser (classic syslog + rsyslog ISO, auto-detected per line), 8 detectors with configurable thresholds and tested negative cases, severity-weighted score (A-F), console/markdown/JSON/SARIF reports, `--min-score`/`--max-score` CI gates, deterministic synthetic attack-night generator. 49 tests.

## Roadmap

- [ ] `journalctl` input (structured, no year guessing)
- [ ] Multiple-file scans and `--baseline` diffing between runs (regressions become finding IDs)
- [x] `logsentinel serve` - the report as a local dashboard, like the red-team harness
- [ ] Per-user allowlists (`--allow deploy@203.0.113.5`) to silence known-good pairs
- [ ] Windows EVTX input

## Ethics

Read logs from machines you own or are authorized to monitor. The lab generator is synthetic and references only documentation IP ranges (RFC 5737); nothing here contacts any host.

## License

MIT - see [LICENSE](LICENSE).
