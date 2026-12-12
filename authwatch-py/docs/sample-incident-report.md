# AuthWatch Incident Report

- **Source file:** `auth.log`
- **Period analysed:** 2026-10-21 08:02:30 to 08:24:40 UTC
- **Failed logins analysed:** 18 from 8 source addresses against 8 usernames
- **Incidents detected:** 4 (0 high, 2 medium, 2 low)

> Lab data only. Generated automatically from log lines; verify findings before acting on them.

## Summary

AuthWatch flagged 4 incidents. The most significant is **INC-2** (brute force, medium severity): 6 failed logins from 198.51.100.23 over 3m 30s.

| ID | Severity | Type | Subject | Window (UTC) | Events |
|---|---|---|---|---|---|
| INC-1 | LOW | Brute force | `203.0.113.50` | 2026-10-21 08:05:00 to 08:07:15 UTC | 6 |
| INC-2 | MEDIUM | Brute force | `198.51.100.23` | 2026-10-21 08:10:00 to 08:13:30 UTC | 6 |
| INC-3 | MEDIUM | Password spraying | `198.51.100.23` | 2026-10-21 08:10:00 to 08:13:30 UTC | 6 |
| INC-4 | LOW | Account targeting | `root` | 2026-10-21 08:20:00 to 08:24:40 UTC | 5 |

## Detection rules applied

- **Brute force:** 5+ failed logins from one IP within 5m
- **Password spraying:** 5+ different usernames from one IP within 10m
- **Account targeting:** 5+ failed logins on one username from 3+ different IPs within 10m

Time windows are inclusive and use the timestamps in the log. Overlapping hits for the same subject are merged into one incident. Severity scales with volume and is raised one level when the same IP trips more than one rule.

## Incident details

### INC-1: Brute force (LOW)

- **Subject:** `203.0.113.50`
- **Window:** 2026-10-21 08:05:00 to 08:07:15 UTC (2m 15s)
- **Failed logins:** 6 from 1 address against 1 username
- **Attempts on non-existent accounts:** 0 of 6
- **Status:** OPEN

**What happened.** 6 failed logins from 203.0.113.50 over 2m 15s.

**Why it matters.** Many failed logins from one address in a short time is the signature of automated password guessing against SSH.

**Evidence**

| Time (UTC) | Username | Source IP | Port | Method |
|---|---|---|---|---|
| 2026-10-21 08:05:00 | `root` | `203.0.113.50` | 40001 | password |
| 2026-10-21 08:05:20 | `root` | `203.0.113.50` | 40002 | password |
| 2026-10-21 08:05:41 | `root` | `203.0.113.50` | 40003 | password |
| 2026-10-21 08:06:02 | `root` | `203.0.113.50` | 40004 | password |
| 2026-10-21 08:06:30 | `root` | `203.0.113.50` | 40005 | password |
| 2026-10-21 08:07:15 | `root` | `203.0.113.50` | 40006 | password |

**Recommended actions**

- Rate-limit or block the source address at your own firewall or with a tool such as fail2ban.
- Prefer SSH keys: set `PasswordAuthentication no` and `PermitRootLogin no` in `sshd_config`.
- Search the full authentication log for any *successful* login from this address after the window.

**Analyst review**

- [ ] Confirmed malicious
- [ ] False positive or known source (note why)
- [ ] Source blocked or rate-limited
- [ ] Affected credentials rotated or keys verified
- [ ] Incident closed

### INC-2: Brute force (MEDIUM)

- **Subject:** `198.51.100.23`
- **Window:** 2026-10-21 08:10:00 to 08:13:30 UTC (3m 30s)
- **Failed logins:** 6 from 1 address against 6 usernames
- **Attempts on non-existent accounts:** 6 of 6
- **Status:** OPEN

**What happened.** 6 failed logins from 198.51.100.23 over 3m 30s.

**Why it matters.** Many failed logins from one address in a short time is the signature of automated password guessing against SSH.

**Evidence**

| Time (UTC) | Username | Source IP | Port | Method |
|---|---|---|---|---|
| 2026-10-21 08:10:00 | `admin` | `198.51.100.23` | 52001 | password |
| 2026-10-21 08:10:40 | `test` | `198.51.100.23` | 52002 | password |
| 2026-10-21 08:11:20 | `oracle` | `198.51.100.23` | 52003 | password |
| 2026-10-21 08:12:05 | `postgres` | `198.51.100.23` | 52004 | password |
| 2026-10-21 08:12:50 | `ubuntu` | `198.51.100.23` | 52005 | password |
| 2026-10-21 08:13:30 | `guest` | `198.51.100.23` | 52006 | password |

**Recommended actions**

- Rate-limit or block the source address at your own firewall or with a tool such as fail2ban.
- Prefer SSH keys: set `PasswordAuthentication no` and `PermitRootLogin no` in `sshd_config`.
- Search the full authentication log for any *successful* login from this address after the window.

**Analyst review**

- [ ] Confirmed malicious
- [ ] False positive or known source (note why)
- [ ] Source blocked or rate-limited
- [ ] Affected credentials rotated or keys verified
- [ ] Incident closed

### INC-3: Password spraying (MEDIUM)

- **Subject:** `198.51.100.23`
- **Window:** 2026-10-21 08:10:00 to 08:13:30 UTC (3m 30s)
- **Failed logins:** 6 from 1 address against 6 usernames
- **Attempts on non-existent accounts:** 6 of 6
- **Status:** OPEN

**What happened.** 198.51.100.23 tried 6 different usernames (6 attempts) over 3m 30s.

**Why it matters.** One address trying many different usernames points to account enumeration or password spraying: a few guesses per account, spread wide to stay under per-account lockouts.

**Evidence**

| Time (UTC) | Username | Source IP | Port | Method |
|---|---|---|---|---|
| 2026-10-21 08:10:00 | `admin` | `198.51.100.23` | 52001 | password |
| 2026-10-21 08:10:40 | `test` | `198.51.100.23` | 52002 | password |
| 2026-10-21 08:11:20 | `oracle` | `198.51.100.23` | 52003 | password |
| 2026-10-21 08:12:05 | `postgres` | `198.51.100.23` | 52004 | password |
| 2026-10-21 08:12:50 | `ubuntu` | `198.51.100.23` | 52005 | password |
| 2026-10-21 08:13:30 | `guest` | `198.51.100.23` | 52006 | password |

**Recommended actions**

- Check which of the attempted usernames exist on the host; rotate credentials for any that do.
- Restrict who may log in over SSH with `AllowUsers` or `AllowGroups`.
- Require keys or multi-factor authentication, and block or rate-limit the source address.

**Analyst review**

- [ ] Confirmed malicious
- [ ] False positive or known source (note why)
- [ ] Source blocked or rate-limited
- [ ] Affected credentials rotated or keys verified
- [ ] Incident closed

### INC-4: Account targeting (LOW)

- **Subject:** `root`
- **Window:** 2026-10-21 08:20:00 to 08:24:40 UTC (4m 40s)
- **Failed logins:** 5 from 5 addresses against 1 username
- **Attempts on non-existent accounts:** 0 of 5
- **Status:** OPEN

**What happened.** root received 5 failed logins from 5 different IPs over 4m 40s.

**Why it matters.** One account attacked from several addresses suggests a distributed attempt (or credential stuffing) against an account the attacker believes is valid.

**Evidence**

| Time (UTC) | Username | Source IP | Port | Method |
|---|---|---|---|---|
| 2026-10-21 08:20:00 | `root` | `192.0.2.101` | 41001 | password |
| 2026-10-21 08:21:10 | `root` | `192.0.2.102` | 41002 | password |
| 2026-10-21 08:22:20 | `root` | `192.0.2.103` | 41003 | publickey |
| 2026-10-21 08:23:30 | `root` | `192.0.2.104` | 41004 | password |
| 2026-10-21 08:24:40 | `root` | `2001:db8::5` | 41005 | password |

**Recommended actions**

- Confirm whether the targeted account is valid and privileged; rotate its credentials if so.
- Disable password login for it (keys only) and consider disabling direct root login.
- Blocking single addresses helps little against a distributed attack; harden authentication instead.

**Analyst review**

- [ ] Confirmed malicious
- [ ] False positive or known source (note why)
- [ ] Source blocked or rate-limited
- [ ] Affected credentials rotated or keys verified
- [ ] Incident closed

## Limitations

- Only `Failed password` and `Failed publickey` lines count as failures; `Invalid user` lines are ignored because sshd also logs a matching failure for the same attempt.
- Successful logins are not analysed, so a login that followed an attack must be checked in the full log.
- Addresses behind shared NAT can look like one noisy source; slow, distributed attacks below the thresholds are not detected.

