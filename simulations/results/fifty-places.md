# LogSentinel across fifty places

Fifty synthetic hosts, one detector with one set of defaults, no per-host tuning.
Every host carries a label fixed **before** the scan: what really happened there,
and which detector ought to see it. That turns a demo into a scorecard - it can
now be wrong, and the ways it is wrong are the interesting part.

- Hosts: 50 (26 with a real incident, 24 benign)
- Incidents caught by their expected detector: **20/26**
- Benign hosts raising a high or critical finding: **2/24**
- Benign hosts with no finding at all: 12/24
- Mean score: 96 on benign, 83 on incident hosts

## The bug this corpus found

`gray-zone` is credential stuffing exactly like `mail-relay` - 90 failures, ten
addresses, one account - except each address tries nine times instead of three,
spread over 24 minutes. On the v1.2.0 code it scored **100/100, grade A, zero
findings**: `distributed_failures` declined because one source had more than
`fail_threshold` failures *in total*, and `brute_force` declined because no
ten-minute window ever held eight. The yield condition compared a whole-window total
against a per-window threshold, so each detector stepped aside for the other.

The fix asks a sharper question: yield to `brute_force` only when a source actually
bursts *inside the burst window*. After it, `gray-zone` scores **75/B with a
critical**, caught goes 19/26 -> 20/26, and two tests pin both directions -
nine-per-source-over-24-minutes must fire, one bursting source stays `brute_force`'s.
Second time a simulation found a hole that reading the code did not; that is the
whole argument for labelling the corpus before scanning it.

| Host | Events | Findings | C/H/M/L | Score | Grade | Truth | Expected | Caught |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `web01` | 18 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `api-edge` | 30 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `static-web` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `git-01` | 24 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `vault-01` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `proxy-01` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `db-replica` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `app-02` | 12 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `redis-01` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `lb-01` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `mail-gw` | 6 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `k8s-node` | 27 | 1 | 0/0/1/0 | **92** | A | benign | `-` | - |
| `cron-retry` | 51 | 1 | 0/0/1/0 | **92** | A | benign | `-` | - |
| `ci-runner` | 7 | 1 | 0/0/1/0 | **92** | A | benign | `-` | - |
| `jumpbox` | 6 | 1 | 0/0/0/1 | **97** | A | benign | `-` | - |
| `dev-vm` | 6 | 1 | 0/0/0/1 | **97** | A | benign | `-` | - |
| `homelab-nas` | 7 | 1 | 0/0/0/1 | **97** | A | benign | `-` | - |
| `backup-01` | 7 | 1 | 0/0/0/1 | **97** | A | benign | `-` | - |
| `newhire-laptop` | 4 | 1 | 0/0/1/0 | **92** | A | benign | `-` | - |
| `helpdesk` | 5 | 0 | 0/0/0/0 | **100** | A | benign | `-` | - |
| `mon-01` | 6 | 2 | 0/0/1/1 | **89** | B | benign | `-` | - |
| `dns-resolver` | 4 | 1 | 0/0/0/1 | **97** | A | benign | `-` | - |
| `cron-burst` | 11 | 1 | 0/1/0/0 | **85** | B | benign | `-` | - |
| `typo-storm` | 8 | 1 | 1/0/0/0 | **75** | B | benign | `-` | - |
| `bastion01` | 28 | 4 | 2/0/0/2 | **44** | D | incident | `success_after_failures` | yes |
| `bastion02` | 43 | 1 | 1/0/0/0 | **75** | B | incident | `brute_force` | yes |
| `jenkins` | 15 | 1 | 0/1/0/0 | **85** | B | incident | `brute_force` | yes |
| `ssh-gw` | 15 | 1 | 0/1/0/0 | **85** | B | incident | `brute_force` | yes |
| `web02` | 12 | 3 | 1/0/0/2 | **69** | C | incident | `success_after_failures` | yes |
| `postgres` | 11 | 2 | 1/0/0/1 | **72** | C | incident | `success_after_failures` | yes |
| `mail-relay` | 33 | 1 | 0/1/0/0 | **85** | B | incident | `distributed_failures` | yes |
| `gray-zone` | 93 | 1 | 1/0/0/0 | **75** | B | incident | `distributed_failures` | yes |
| `file-server` | 27 | 1 | 0/1/0/0 | **85** | B | incident | `distributed_failures` | yes |
| `sso-proxy` | 33 | 1 | 0/1/0/0 | **85** | B | incident | `distributed_failures` | yes |
| `db-primary` | 17 | 2 | 0/1/1/0 | **77** | B | incident | `user_enumeration` | yes |
| `ftp-old` | 25 | 1 | 0/0/1/0 | **92** | A | incident | `user_enumeration` | yes |
| `legacy-app` | 9 | 1 | 0/1/0/0 | **85** | B | incident | `root_login` | yes |
| `wiki-02` | 7 | 2 | 1/0/1/0 | **67** | C | incident | `root_login` | yes |
| `build-box-2` | 12 | 1 | 0/0/1/0 | **92** | A | incident | `sudo_failures` | yes |
| `jump-host` | 7 | 1 | 0/0/0/1 | **97** | A | incident | `escalation_to_root` | yes |
| `laptop-02` | 9 | 3 | 1/0/0/2 | **69** | C | incident | `success_after_failures` | yes |
| `cache-02` | 23 | 1 | 0/1/0/0 | **85** | B | incident | `distributed_failures` | yes |
| `nas-02` | 4 | 1 | 0/0/1/0 | **92** | A | incident | `odd_hours_login` | yes |
| `slow-drip` | 99 | 1 | 0/1/0/0 | **85** | B | incident | `-` | MISS |
| `rotate-all` | 40 | 0 | 0/0/0/0 | **100** | A | incident | `-` | MISS |
| `enum-spread` | 40 | 0 | 0/0/0/0 | **100** | A | incident | `-` | MISS |
| `patient-spray` | 33 | 1 | 0/1/0/0 | **85** | B | incident | `-` | MISS |
| `two-then-in` | 8 | 1 | 0/0/0/1 | **97** | A | incident | `-` | MISS |
| `stolen-key` | 6 | 1 | 0/0/0/1 | **97** | A | incident | `-` | MISS |
| `key-brute` | 33 | 1 | 1/0/0/0 | **75** | B | incident | `brute_force` | yes |

C/H/M/L = critical/high/medium/low findings. Score = 100 minus deductions (critical -25, high -15, medium -8, low -3).

## Grade distribution

- **A**: 29 host(s)
- **B**: 16 host(s)
- **C**: 4 host(s)
- **D**: 1 host(s)

## Where it was wrong

**2 benign host(s) produced a high or critical finding.** That is the expensive failure: a page at 3am for a typo.

- `cron-burst` - deploy script retrying 8 times in 8 minutes. Fired: `brute_force` (score 85).
- `typo-storm` - human typed five wrong passwords, then the right one. Fired: `success_after_failures` (score 75).

**6 incident host(s) were missed or under-called.**

- `slow-drip` - patient single source: 96 failures, one every 15 min. Findings: `slow_spray` (score 85, grade B).
- `rotate-all` - 40 attempts, 40 addresses, 40 usernames, one each. Findings: nothing (score 100, grade A).
- `enum-spread` - 40 invalid usernames across ten addresses, four each. Findings: nothing (score 100, grade A).
- `patient-spray` - 30 failures, ten addresses, spread over 90 minutes. Findings: `patient_spray` (score 85, grade B).
- `two-then-in` - only two failures before the password landed. Findings: `new_source_ip` (score 97, grade A).
- `stolen-key` - no failures at all: a valid key used from a new address. Findings: `new_source_ip` (score 97, grade A).

**10 benign host(s) produced only low/medium noise** - correct observations that are not incidents:

- `k8s-node` - broken cron: one failed login every hour. `odd_hours_login` (score 92).
- `cron-retry` - retry loop: two failures an hour, all day. `odd_hours_login` (score 92).
- `ci-runner` - build agent whose sudo password went stale. `sudo_failures` (score 92).
- `jumpbox` - admin doing admin things via sudo, as usual. `escalation_to_root` (score 97).
- `dev-vm` - developer logging in from a hotel abroad. `new_source_ip` (score 97).
- `homelab-nas` - one human awake at 01:20, logging in at 01:20. `odd_hours_login` (score 97).
- `backup-01` - nightly backup job at 03:40 - odd hours, real job. `odd_hours_login` (score 97).
- `newhire-laptop` - new starter's first login, 04:30, her only one. `odd_hours_login` (score 92).
- `mon-01` - monitoring agent, key auth every few hours. `odd_hours_login` (score 89).
- `dns-resolver` - recursive resolver, sudo commands only. `escalation_to_root` (score 97).

## Per-detector tally

| Detector | Findings | Hosts |
| --- | --- | --- |
| `brute_force` | 6 | cron-burst, bastion01, bastion02, jenkins, ssh-gw, key-brute |
| `distributed_failures` | 5 | mail-relay, gray-zone, file-server, sso-proxy, cache-02 |
| `patient_spray` | 1 | patient-spray |
| `slow_spray` | 1 | slow-drip |
| `user_enumeration` | 2 | db-primary, ftp-old |
| `success_after_failures` | 5 | typo-storm, bastion01, web02, postgres, laptop-02 |
| `root_login` | 3 | db-primary, legacy-app, wiki-02 |
| `odd_hours_login` | 11 | k8s-node, cron-retry, homelab-nas, backup-01, newhire-laptop, mon-01, bastion01, web02, wiki-02, laptop-02, nas-02 |
| `sudo_failures` | 2 | ci-runner, build-box-2 |
| `escalation_to_root` | 3 | jumpbox, dns-resolver, jump-host |
| `new_source_ip` | 7 | dev-vm, bastion01, web02, postgres, laptop-02, two-then-in, stolen-key |

## What fifty places taught that ten did not

The ten-host run found one blind spot (`mail-relay`) because the hosts were written one at a time, each from a story. Fifty forces the other method: label the outcome first, then look for the delta. Three classes showed up that a ten-host narrative would have missed.

1. **A patient source needs a different window, not a smaller one.** `slow-drip` sends 96 failures all day from one address; no ten-minute window ever holds eight and no 30-minute spray window holds twenty, so on v1.3.0 it scored 100/A. The fix is not a lower threshold - that turns `cron-retry` (two failures an hour, 48 a day) into a page - it is a *day*-long window: v1.4.0's `slow_spray` fires at 60 failures from one source per rolling day, so `slow-drip` now reads 85/B while `cron-retry` and `k8s-node` stay quiet. Its label here stays `expect=None` on purpose: the corpus records what was blind when it was written, and the closing section tracks what got fixed since.
2. **A slow spray is a window problem, not a per-source problem.** `patient-spray` (ten sources, one attempt each every 45 minutes) keeps the exact shape of credential stuffing while every 30-minute window holds only one round - ten failures, half of what `distributed_failures` wants. v1.5.0 widens the same question to three hours and asks for more evidence in exchange: 20 failures across 6+ sources, high at 1.5x (85/B here). Slower evidence is weaker evidence, which is why the long horizon needs *more* of it, not less.
3. **Rotating source *and* username defeats aggregation and enumeration at once.** `rotate-all` (40 addresses, 40 names, one try each) trips nothing, and `enum-spread` (40 invalid names over ten addresses) trips nothing either, because `user_enumeration` still counts per address. Grouping by account was the v1.2.0 fix; grouping by *campaign* is the next one, and it needs data this file does not have.
4. **A stolen key is quiet by construction.** `stolen-key` logs in successfully from a new address with zero failures: the only trace is a low `new_source_ip`, which is also what a hotel produces (`dev-vm`). Two hosts, one finding, opposite meanings - which is exactly why the evidence lines exist and the score does not claim to resolve it.

And one good surprise: `key-brute` - thirty failed *public-key* attempts, no passwords at all - is caught by `brute_force`. The parser treats `Failed publickey` as an auth failure, so the SSH key path is not the hole it looks like.

## Blind spots: open and closed

The six hosts built to slip through are the honest measure of what this tool is not. Their status, by version - two are now closed, four are still open:

| Host | Blind spot | Status |
| --- | --- | --- |
| `slow-drip` | one source, steady failures across a day | **closed in 1.4.0** - `slow_spray` (85/B, high) |
| `patient-spray` | a spray slower than the 30-minute window | **closed in 1.5.0** - `patient_spray` (85/B, high) |
| `rotate-all` | address *and* username rotate every attempt | open - needs campaign grouping across keys |
| `enum-spread` | invalid usernames spread over many addresses | open - `user_enumeration` is still per address |
| `two-then-in` | two failures then a hit | open - a threshold of 3, and lowering it is how typos become incidents |
| `stolen-key` | valid key from a new address, zero failures | open - indistinguishable here from a hotel, by design |

Being explicit about this list is the point: a detector that claims to see everything is a detector nobody can calibrate.

## Reproduce

```bash
python simulations/fifty_places.py
python -m logsentinel scan --authlog simulations/results/logs/mail-relay.log
```
