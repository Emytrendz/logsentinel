<p align="center"><img src="assets/banner.png" alt="LogSentinel banner" width="100%"></p>

# logsentinel

**Detect the attacker in your auth logs with one command.** 11 detectors over Linux `auth.log` - brute force, distributed credential stuffing and its slowed-down cousin, patient single sources, success-after-fail compromises, root probes, username fishing, sudo escalation, odd-hours logins, first-time source IPs. Severity-weighted scoring, SARIF for CI, a live dashboard, and a built-in synthetic "night of the attack" generator so every number below is reproducible offline. Zero dependencies, reads plain files, nothing leaves your machine.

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
python -m logsentinel scan --authlog attack-night.log   # watch all 11 detectors fire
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
| `distributed_failures` | many failures across many IPs against **one account** (20+ from 4+ sources, 30 min), only when no single IP is big enough to be a burst - credential stuffing | high / critical |
| `patient_spray` | a spray slowed to hours: 20+ failures against one account from 6+ sources in 180 min, high at 1.5x - the same shape as stuffing, just patient | medium / high |
| `slow_spray` | one source accumulating failures across a whole day (60 in 24h; high at 1.5x), and only when no burst exists to explain them - patient guessing | medium / high |
| `success_after_failures` | a login from an IP with enough recent failures (3) - the compromise signature | critical |
| `root_login` | any SSH as `root` (refused = high, accepted = critical) | high / critical |
| `user_enumeration` | many invalid-user probes from one IP (10) | medium |
| `sudo_failures` | repeated failed sudo/su per user (3) | medium |
| `odd_hours_login` | successes inside the odd-hours window (00:00-05:00); medium only for users never seen before | low / medium |
| `new_source_ip` | a success from an IP the user never used in this log | low |
| `escalation_to_root` | sudo/su commands reaching root | low |

`brute_force` and `distributed_failures` ask opposite questions, and the tool needs both: the first looks at one source and counts, the second looks at one account and asks *how spread out* the noise is. A botnet that sends three attempts from each of forty addresses trips neither `brute_force` (no IP bursts) nor anything per-IP - it trips `distributed_failures`, because 120 failures against `admin` is loud even when every individual source is quiet. That detector exists because a ten-host experiment found the hole, not because the code looked thin: `simulations/results/ten-places.md` shows the host going from 100/A to 85/B when it landed.

Every threshold is a documented guess about your traffic, which is why `list` prints them and every flag overrides one. The CI suite tests each detector twice: against its attack, and against the look-alike normal traffic that must **not** fire it (7 failures is a typo storm, one failure then success is Monday, hourly failures is a broken cron - none of these are brute force).

## Recurring scans: baselines

A scan that runs every hour reports the same six findings every hour, and a human learns to ignore all six. So findings carry stable ids, and a baseline turns the question into "what is new?":

```bash
# first run: record what is already true
python -m logsentinel scan --authlog /var/log/auth.log --write-baseline .logsentinel.json

# every run after: only new findings fail the build
python -m logsentinel scan --authlog /var/log/auth.log \
  --baseline .logsentinel.json --max-new 0
```

Reports mark each finding `new` or `known` (`NEW` in the console, a column in markdown, `"new": true` in JSON), and `serve --baseline` puts a **NEW** badge on the cards that changed - re-reading the baseline on every refresh, so you can promote a finding to "known" without restarting the dashboard.

The baseline is deliberately plain JSON so it lives in a repo and is reviewable in a diff:

```json
{"tool": "logsentinel", "version": "1.2.0", "ids": ["bruteforce-45.155.205.233", "..."]}
```

Two honest caveats: a finding's id is built from what it detected (detector plus account or source), so a *worsening* of the same finding - the same attacker doubling down - does not read as new even though the count grew; and a missing baseline file means "everything is new", never an error, because the first run of a new job should not fail.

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
- **Aggregation has a blind spot too.** `distributed_failures` groups by account; a spray that rotates both source *and* username - one attempt per pair - stays under every threshold here. That is a job for identity-provider logs, not a host auth log, and pretending otherwise would be the dishonest option.
- **The long horizons trade precision for coverage.** `patient_spray` looks across three hours, so a shared-NAT office with one stale password can look like a campaign; it asks for six sources and twenty failures to limit that, and stays at medium below 1.5x. `slow_spray` has the mirror problem at one source.
- **The day window is a blunt instrument too.** `slow_spray` catches a source that keeps guessing across 24 hours, but its default (60 a day) is set above what a retrying cron job produces (48 a day) - drop it and the noise comes back. It also cannot see a source that guesses *below* that line and succeeds, or that rotates addresses.
- **Baselines hide drift by design.** A finding that was present at baseline time is never "new" again, even if it gets worse. Baseline the quiet, not the incident.
- **The dashboard is for you, not your team.** Loopback only, no auth, no history: it re-scans one file on demand, and it does not persist anything.

## Validated on ten hosts - and scored on fifty

`simulations/ten_places.py` builds ten synthetic hosts - a bastion under real brute force, a drive-by on a laptop, a host whose only sin is a broken cron - and scans all ten with one set of defaults:

| Host | What happened | Score | ...because |
| --- | --- | --- | --- |
| `bastion01` | brute force, then a login that lands | 26 F | a compromise is not noise |
| `dev-laptop` | five misses, then a hit | 66 C | `success_after_failures` |
| `mail-relay` | credential stuffing, 10 IPs | 85 B | only `distributed_failures` sees it |
| `homelab-nas` | one human awake at 01:20 | 97 A | one low, and the low is true |
| `k8s-node` | broken cron, one failure an hour | 92 A | looks like a burst, is not |

Full table, per-host findings and the two places the tool is *blind* are in [`simulations/results/ten-places.md`](simulations/results/ten-places.md). Reproduce with `python simulations/ten_places.py`; the logs are deterministic and use RFC 5737 addresses.

Ten hosts show what the tool looks like; fifty with **labels** show whether it is right.
`simulations/fifty_places.py` builds 50 hosts - 24 benign, 26 with a real incident - and
fixes the expected answer *before* scanning, so a miss is countable:

- **20/26 incidents caught** by their expected detector
- **2/24 benign hosts raised a high or critical finding** (`cron-burst`: a deploy script
  retrying eight times in eight minutes; `typo-storm`: a human who forgot their password)
- **6 incidents missed by their label** - campaigns that rotate both address and username,
  invalid usernames spread across addresses, two failures then a hit, a stolen key with no
  failures, and two that have since been closed: the patient single source (`slow_spray`,
  v1.4.0) and the spray slower than 30 minutes (`patient_spray`, v1.5.0) - both now 85/B.
  Labels stay as written: the scorecard records what was blind, not what got fixed

It also found a real bug in the detector this section is about: `gray-zone` (90 failures,
ten sources, nine each, over 24 minutes) scored 100/A on v1.2.0, because
`distributed_failures` yielded on a source's *total* while `brute_force` needed a
*windowed* burst, and neither fired. v1.3.0 yields only when a burst actually exists;
`gray-zone` now scores 75/B with a critical. Full scorecard: 
[`simulations/results/fifty-places.md`](simulations/results/fifty-places.md).

## Changelog

- **1.5.0** - `patient_spray`: the same credential stuffing, run slower. Ten sources, one attempt each every 45 minutes is 30 failures against `admin` in 90 minutes - and every 30-minute window holds only a third of it, so `distributed_failures` saw nothing. The long horizon (180 min, 20 failures, 6+ sources) asks for *more* evidence because slow evidence is weak evidence, stands down when the fast horizon already fired for that account, and yields to `brute_force` on a real burst. `--patient-window-min` / `--patient-min-failures` / `--patient-min-ips`. Corpus: `patient-spray` 100/A to 85/B; two of six blind spots now closed. 122 tests.
- **1.4.0** - `slow_spray`: one source, steady failures across a rolling day - the patient-source case that every burst detector is blind to by construction (96 failures, one every 15 minutes, scored 100/A). Fires at 60 per source per 24h, escalates at 1.5x, and stays silent when a real burst exists because `brute_force` already tells that story. Default set above the 48/day a two-per-hour retry loop produces. `--day-window-hours` / `--day-min-failures`. The fifty-place corpus's `slow-drip` goes 100/A to 85/B; five blind spots remain, listed by name in `simulations/results/fifty-places.md`. 110 tests.
- **1.3.0** - fixed a hole in `distributed_failures`: it yielded to `brute_force` whenever a single source's *total* reached `fail_threshold`, even when that source never burst inside the burst window - so 90 failures against one account, nine per source over 24 minutes, scored 100/A. The yield now checks for an actual burst. Found by `simulations/fifty_places.py`, a 50-host *labelled* corpus (20/26 incidents caught, 2/24 false alarms, 6 documented blind spots). 98 tests.
- **1.2.0** - `distributed_failures`: credential stuffing across many IPs against one account, the case per-IP detection cannot see (a ten-host experiment that scored a real spray 100/A is what shipped it). Baselines: `--write-baseline`, `--baseline`, `--max-new` for recurring scans, `"new"`/`"known"` in every report format, `NEW` badges in the dashboard. 96 tests.
- **1.1.0** - `logsentinel serve`: a live loopback dashboard (score gauge, severity filter, evidence one click away), re-scanning the log on every request. `--host`/`--port`/`--refresh`/`--open`, loopback by default, no auth on purpose. 64 tests, including a live re-scan test that proves new log lines show up.
- **1.0.0** - initial release: auth.log parser (classic syslog + rsyslog ISO, auto-detected per line), 8 detectors with configurable thresholds and tested negative cases, severity-weighted score (A-F), console/markdown/JSON/SARIF reports, `--min-score`/`--max-score` CI gates, deterministic synthetic attack-night generator. 49 tests.

## Roadmap

- [ ] `journalctl` input (structured, no year guessing)
- [x] `--baseline` diffing between runs (regressions become finding IDs)
- [ ] Multiple-file scans (`auth.log` plus rotated copies, one score)
- [x] `logsentinel serve` - the report as a local dashboard, like the red-team harness
- [x] Per-source daily rate (`--day-min-failures`), the patient-source case
- [x] Longer-horizon spray (`--patient-window-min`), the slowed-down stuffing case
- [ ] Campaign grouping for sprays that rotate address *and* username
- [ ] Per-user allowlists (`--allow deploy@203.0.113.5`) to silence known-good pairs
- [ ] Windows EVTX input

## Ethics

Read logs from machines you own or are authorized to monitor. The lab generator is synthetic and references only documentation IP ranges (RFC 5737); nothing here contacts any host.

## License

MIT - see [LICENSE](LICENSE).
