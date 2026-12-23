# LogSentinel across ten places

Ten synthetic hosts, one detector with one set of defaults, no per-host tuning.
Every log is deterministic and uses RFC 5737 / RFC 1918 addresses only.

| Host | What it is | Events | Findings | C / H / M / L | Score | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| `web01` | public web frontend, key-only, three engineers | 19 | 1 | 0 / 0 / 0 / 1 | **97** | A |
| `bastion01` | the front door: brute force, then a login that lands | 30 | 6 | 2 / 1 / 0 / 3 | **26** | F |
| `ci-runner` | build agent: key auth all day, one stale sudo password | 22 | 1 | 0 / 0 / 1 / 0 | **92** | A |
| `db-primary` | database host: username fishing and root probes | 19 | 2 | 0 / 1 / 1 / 0 | **77** | B |
| `homelab-nas` | one human, awake at 01:20, logging in at 01:20 | 7 | 1 | 0 / 0 / 0 / 1 | **97** | A |
| `dev-laptop` | a drive-by that worked: five misses then one hit | 12 | 4 | 1 / 0 / 0 / 3 | **66** | C |
| `mail-relay` | credential stuffing: 30 failures, 10 IPs, 3 each | 32 | 1 | 0 / 1 / 0 / 0 | **85** | B |
| `k8s-node` | broken cron: one failure per hour, all day | 27 | 1 | 0 / 0 / 1 / 0 | **92** | A |
| `jump-host` | the insider: normal hours, four root commands | 10 | 1 | 0 / 0 / 0 / 1 | **97** | A |
| `archive01` | quiet host, admin logging in from abroad | 6 | 1 | 0 / 0 / 0 / 1 | **97** | A |

C/H/M/L = critical / high / medium / low findings. Score is 100 minus severity deductions (critical -25, high -15, medium -8, low -3).

## What each host looked like to the detectors

### `web01` - 97/100 (A): quiet - nothing anomalous

19 auth events, 1853 bytes, 1 finding(s).

- low: deploy ran 1 root-level command(s) via sudo/su
- detectors fired: `escalation_to_root`

### `bastion01` - 26/100 (F): under active attack

30 auth events, 3395 bytes, 6 finding(s).

- critical: 22 failed passwords from 45.155.205.233 in 10 min
- critical: ops logged in from 45.155.205.233 after 22 failures from the same IP
- high: root over SSH: 2 attempts (0 accepted) from 45.155.205.233
- detectors fired: `brute_force`, `escalation_to_root`, `new_source_ip`, `odd_hours_login`, `root_login`, `success_after_failures`

### `ci-runner` - 92/100 (A): quiet - nothing anomalous

22 auth events, 2414 bytes, 1 finding(s).

- medium: 4 failed sudo/su authentications for runner
- detectors fired: `sudo_failures`

### `db-primary` - 77/100 (B): minor anomalies - skim the lows

19 auth events, 2058 bytes, 2 finding(s).

- high: root over SSH: 4 attempts (0 accepted) from 185.220.101.34
- medium: 14 invalid-user probes from 185.220.101.34 - username fishing
- detectors fired: `root_login`, `user_enumeration`

### `homelab-nas` - 97/100 (A): quiet - nothing anomalous

7 auth events, 721 bytes, 1 finding(s).

- low: owner logged in at 01:20 from 192.0.2.44
- detectors fired: `odd_hours_login`

### `dev-laptop` - 66/100 (C): suspicious activity present

12 auth events, 1361 bytes, 4 finding(s).

- critical: emmanuel logged in from 91.240.118.172 after 5 failures from the same IP
- low: emmanuel logged in at 04:43 from 91.240.118.172
- low: emmanuel logged in from 91.240.118.172 - first appearance for this user
- detectors fired: `escalation_to_root`, `new_source_ip`, `odd_hours_login`, `success_after_failures`

### `mail-relay` - 85/100 (B): minor anomalies - skim the lows

32 auth events, 3726 bytes, 1 finding(s).

- high: 30 failed passwords for admin from 10 IPs in 30 min - credential stuffing
- detectors fired: `distributed_failures`

### `k8s-node` - 92/100 (A): quiet - nothing anomalous

27 auth events, 2972 bytes, 1 finding(s).

- medium: monitoring logged in at 02:01 from 10.0.4.20
- detectors fired: `odd_hours_login`

### `jump-host` - 97/100 (A): quiet - nothing anomalous

10 auth events, 1149 bytes, 1 finding(s).

- low: bob ran 4 root-level command(s) via sudo/su
- detectors fired: `escalation_to_root`

### `archive01` - 97/100 (A): quiet - nothing anomalous

6 auth events, 597 bytes, 1 finding(s).

- low: alice logged in from 198.51.100.7 - first appearance for this user
- detectors fired: `new_source_ip`

## The two places that matter most

**`mail-relay` - credential stuffing, caught by aggregation only.** Thirty failed passwords, three per IP: no per-IP burst ever exists, so `brute_force` cannot see it. Since v1.2.0 the `distributed_failures` detector does - it groups failures by *account* and requires many sources, which is the inverse question. On v1.1.0 this host scored 100/A with zero findings; it now scores 85/B with one high. Keeping the before/after in this file is deliberate: the gap was not found by reading the code, it was found by running the tool on a log nobody had tuned for.

**`jump-host` - the insider is a low finding.** A known user on a known IP at 10:11 running `cat /etc/shadow`, `rsync`, `scp` and `tar` as root produces one low-severity escalation finding (97, grade A). Nothing about the *auth* was anomalous - only the command list was. This tool does not measure that, and says so.

## Reproduce

```bash
python simulations/ten_places.py
for f in simulations/results/logs/*.log; do python -m logsentinel scan --authlog "$f"; done
```
