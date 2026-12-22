# Log Sentinel
 
A small log analysis tool that parses Linux `auth.log` and nginx access logs and flags common attack patterns: brute-force login attempts (SSH and web) and suspicious `sudo` usage. Alerts are filtered by severity and printed as JSON.
 
Built as part of the [The Engineers Club](https://theengineers.club) security engineering challenges.
 
## Features
 
- **auth.log parser**: turns raw lines into structured events (`ssh_failed`, `ssh_success`, `sudo_command`, `sudo_failed`) and skips empty, malformed and irrelevant lines (sessions, cron, etc.)
- **nginx parser** (combined log format): extracts login attempts as `http_login_failed` / `http_login_success` events (`POST` to a sensitive path, by status code) and skips everything else
- **Brute-force detector**: N or more failed logins (SSH or web) from the same IP within a sliding time window (defaults: 5 failures in 60 seconds)
- **sudo abuse detector**: flags failed sudo attempts and sudo commands run by users outside an expected allowlist
- **Severity filter**: `low`, `medium`, `high`, `critical`
- **JSON output** to stdout; errors go to stderr with a non-zero exit code
 
## Quick start
 
```bash
python3 -m venv .venv          # or: uv venv --seed
source .venv/bin/activate
make install
 
python src/main.py --file src/auth.log --format auth
python src/main.py --file src/auth.log --format auth --severity high
python src/main.py --file src/nginx.log --format nginx
```
 
## Example output
 
Running against the sample log in `src/auth.log` with `--severity high`:
 
```json
[
  {
    "source_ip": "203.0.113.45",
    "event_count": 6,
    "window_start": "2026-12-08 10:00:01",
    "window_end": "2026-12-08 10:00:19",
    "severity": "high"
  },
  {
    "user": "intern",
    "command": "/bin/cat /etc/shadow",
    "timestamp": "2026-12-08 10:20:33",
    "severity": "high"
  }
]
```
 
Running against the sample nginx log in `src/nginx.log`:
 
```json
[
  {
    "source_ip": "192.0.2.99",
    "event_count": 5,
    "window_start": "2026-12-08 10:06:00",
    "window_end": "2026-12-08 10:06:10",
    "severity": "high"
  },
  {
    "source_ip": "203.0.113.66",
    "event_count": 6,
    "window_start": "2026-12-08 10:20:01",
    "window_end": "2026-12-08 10:20:16",
    "severity": "high"
  }
]
```
 
## How it works
 
```
auth.log  → parse_auth_line()  ┐
nginx.log → parse_nginx_line() ┴→ events → detect_brute_force()  ┐
                                         → detect_sudo_abuse()   ┴→ filter_by_severity() → JSON
```
 
1. Each format has its own parser, selected through a small registry (`{"auth": parse_auth_line, "nginx": parse_nginx_line}`), so adding a format means writing one function and adding one entry.
2. Each parser runs a chain of early-exit filters (e.g. for auth: line too short → invalid timestamp → process is not `sshd`/`sudo` → unknown message pattern). Anything that fails a filter is dropped.
3. Matching lines become event dicts with the same shape (`timestamp`, `event_type`, `source_ip`, `user`, `command`, `message`), so detectors don't need to know anything about the raw format.
4. Detectors consume events and return alert dicts; `main()` combines them, applies the severity filter and prints JSON.
 
## Design decisions
 
**Sliding window instead of fixed time buckets.**
With fixed buckets (e.g. 10:00–10:05, 10:05–10:10), an attack that straddles a boundary gets split in two and can fall below the threshold in both halves. Here the window starts at each failed login, so 5 failures at 10:04:58 plus 5 at 10:05:02 are reported as one attack with `event_count=10` (covered by a test).
 
**Skip ahead only after an alert.**
After a window triggers, the next window starts after the last event already reported, so one burst produces one alert instead of one per overlapping window. When a window does *not* trigger, the start only moves forward by one event: jumping past those events can miss an attack that starts in the middle (e.g. failures at `[0, 50, 55, 58, 62, 64]` seconds: the window from 0 has 4 events, but the one from 50 has 5).
 
**The window boundary is inclusive.**
A failure exactly `window_seconds` after the first one counts as inside the window (`<=`). It's an explicit choice, kept consistent across code and tests.
 
**Missing year in syslog timestamps.**
`auth.log` lines (`Dec  8 10:00:01`) have no year or timezone. The parser assumes the current year and parses the full date with it, which also avoids Python's deprecation warning for year-less dates. This is documented as an assumption: it is correct for recent logs, not for old archives (see limitations).
 
**"Expected sudo users" is a policy, not something the log can tell.**
A successful `sudo` means the user *is* allowed by the system, so the log alone can't say who *should* be. The detector compares against an allowlist passed as a parameter (`expected_users`), the same way a SIEM uses a reference list. This catches cases like an account that was quietly added to the `sudo` group.
 
**Order of checks matters for sudo failures.**
`3 incorrect password attempts` lines also contain `COMMAND=`, so failure patterns are checked before the "command executed" pattern; otherwise a failed attempt would be classified as a successful command.
 
**Field extraction anchored on keywords, not fixed positions.**
`Failed password for invalid user admin from ...` shifts every word by two positions compared to `Failed password for root from ...`. The parser finds `from` and takes the words around it, which handles both variants (also covered by a test).
 
**What counts as a failed web login.**
A `401` on its own is not a login failure: in the sample log, an internal service hitting `POST /api/v1/orders` with an expired token produces five `401`s in a few seconds. The nginx parser only reports `POST` requests to sensitive paths, where the path (lowercased) contains `login`, `signin` or `auth` (`SENSITIVE_PATHS`), with `401`/`403` as failures and `302`/`200` as successes. The default patterns cover common cases (`/login`, `/wp-login.php`); in a real deployment the list would come from the application owners, as part of onboarding the log source.
 
**One sliding window for SSH and web.**
The brute-force detector doesn't care where a failure comes from: it counts `ssh_failed` and `http_login_failed` events per source IP, so the same algorithm protects both services.
 
**The parser describes, detectors interpret.**
The parser reports what the log says, line by line. Decisions like grouping, counting or deduplicating belong to the detectors.
 
## Testing
 
```bash
make test
```
 
Tests cover:
 
- **auth parser**: empty file, malformed lines, the full sample file (19 events from 27 lines), `invalid user` variant, sudo command with spaces, both sudo failure variants
- **nginx parser**: failed login on `/login`, the sensitive-path pattern (`/wp-login.php`), the full sample file (14 events from 33 lines)
- **Brute force**: threshold edge (4 vs 5 failures), events outside the window, per-IP counting, a burst across a time boundary reported as a single attack
- **sudo abuse**: failed attempt, unexpected user, expected user
- **Severity filter**: minimum level, all levels, empty list
 
## Limitations & next steps
 
- **Year rollover**: reading December logs in January assigns the wrong year. Planned fix: if a parsed date lands in the future, subtract one year.
- **No timezone / UTC normalization**: timestamps are naive local time. nginx logs do include a UTC offset, but it is currently dropped so nginx and auth.log timestamps stay comparable. Next step is normalizing both to UTC right after parsing (assuming the host's timezone for auth.log).
- **Low-and-slow attacks**: failures spaced to stay under the threshold (e.g. one every 20 seconds) are not detected by a single fixed-size window.
- **Attacker-controlled fields**: usernames come from the attacker. A username like `from` would confuse the `from`-based extraction; searching from the end of the line or validating the IP would harden it.
- **Duplicate sudo failures**: PAM and sudo can log the same failed attempt twice; the detector currently reports both.
- **Sensitive path matching is a heuristic**: login endpoints with other names (e.g. `/session`, `/oauth/token`) are missed, and a path like `/author` matches `auth`.
- **Mixed sources in one window**: SSH and web failures from the same IP are counted together, and the alert doesn't say which service they came from. An `alert_type` / source field is a planned improvement.
- **Formats**: the syslog parser is not implemented yet (`--format syslog` exits with a clear error).
 
## Credits
 
This project comes from the [The Engineers Club](https://theengineers.club) security engineering challenges. The initial scaffolding (CLI stub, Makefile, test placeholders and the original challenge description) was provided by the challenge. The parsing, detection and filtering logic and the tests are my own work.