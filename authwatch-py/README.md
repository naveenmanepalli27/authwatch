# AuthWatch

A small, defensive tool that reads Linux SSH authentication logs, detects brute-force,
password-spraying and account-targeting behaviour, alerts on the console (and optionally
Discord), and shows the results on a web dashboard. It can also write a Markdown incident report.

**Local-lab use only.** It reads sample files you point it at. It never touches real system logs,
scans anything, or contacts any host (except your own Discord webhook, if you configure one).

## What it does

- **Parses** `sshd` failed-login lines (syslog and ISO-8601 timestamps, IPv4 and IPv6) with strict validation.
- **Detects** three attack patterns with sliding-window rules, merging each attack into one incident.
- **Alerts** once per incident on the console, and on Discord only if `DISCORD_WEBHOOK_URL` is set.
- **Shows** totals, open incidents, top IPs, targeted usernames, recent incidents and a timeline.
- **Reports** with `python -m authwatch.report`: a Markdown incident report with evidence and recommended actions.
- **Treats the log as hostile**: output is escaped, sanitised and covered by tests.

## Architecture

```mermaid
flowchart LR
    LOG["Sample SSH auth log<br/>(auth.log, local lab only)"] --> PARSER["parser.py<br/>validate and normalise"]
    PARSER -->|"FailedLoginEvent"| DETECTOR["detector.py<br/>3 sliding-window rules"]
    DETECTOR -->|"Incident"| ANALYTICS["analytics.py<br/>dashboard numbers"]
    DETECTOR -->|"new or escalated incidents"| ALERTS["alerts.py<br/>AlertService"]
    ALERTS --> CONSOLE["Console channel"]
    ALERTS -.->|"only if DISCORD_WEBHOOK_URL is set"| DISCORD["Discord webhook"]
    ANALYTICS --> WEB["web.py<br/>FastAPI"]
    WEB --> PAGE["Dashboard page<br/>Jinja2 + Chart.js"]
    WEB --> API["JSON API<br/>/api/dashboard, /api/alerts"]
    DETECTOR --> REPORT["report.py<br/>Markdown incident report"]
```

More detail, including the reload sequence and security model, is in [docs/architecture.md](docs/architecture.md).

## Quick start (Windows PowerShell, Python 3.11+)

```powershell
cd authwatch-py
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m authwatch.web
```

Open <http://127.0.0.1:8000>. The dashboard loads `samples\auth.log`; press **Reload log** after
editing the file. Stop the server with `Ctrl+C`. API docs are at `/docs`.

If activation is blocked, run `Set-ExecutionPolicy -Scope Process RemoteSigned` first.
In `cmd.exe`, activate with `.venv\Scripts\activate.bat`.

Expected result for `samples\auth.log`: **18 failed attempts and 4 incidents**, with four
`[ALERT]` lines printed in the terminal.

Other commands:

```powershell
python -m authwatch samples\auth.log --year 2026            # parser only, as a table (add --json)
python -m authwatch.report samples\auth.log --year 2026     # incident report to the screen
python -m authwatch.report samples\auth.log --year 2026 -o report.md
python -m authwatch.alerts                                  # send a test alert to configured channels
python -m pytest                                            # run the tests
python -m uvicorn authwatch.web:create_configured_app --factory --reload   # developer auto-reload
```

## Configuration

All settings are optional environment variables. A bad value stops startup with a one-line message
and exit code 2. PowerShell example: `$env:AUTHWATCH_LOG_PATH = "samples\auth_iso.log"`

| Variable | Default | Meaning |
|---|---|---|
| `AUTHWATCH_LOG_PATH` | `samples/auth.log` | log file to analyse |
| `AUTHWATCH_LOG_YEAR` | current year | year for syslog-style dates (they have none) |
| `AUTHWATCH_HOST` | `127.0.0.1` | bind address; keep it on localhost |
| `AUTHWATCH_PORT` | `8000` | port (1-65535) |
| `AUTHWATCH_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL` |
| `AUTHWATCH_LOG_FILE` | unset | also write logs to this file (rotated at 1 MB, 3 backups) |
| `DISCORD_WEBHOOK_URL` | unset | enables Discord alerts; **a secret** |
| `AUTHWATCH_ALERT_MIN_SEVERITY` | `LOW` | `LOW`, `MEDIUM` or `HIGH`: quietest severity that alerts |

## Detection rules

Windows are inclusive and use the timestamps in the log, not the wall clock. Overlapping hits for
the same subject merge into one incident.

| Rule | Fires when |
|---|---|
| Brute force | one IP has 5+ failed logins within 5 minutes |
| Password spraying | one IP tries 5+ different usernames within 10 minutes |
| Account targeting | one username gets 5+ failed logins from 3+ different IPs within 10 minutes |

The "3+ IPs" minimum is configurable (`DetectionConfig.targeting_distinct_ips`). Severity scales with
volume (2x the threshold = medium, 4x = high) and goes up one level when the same IP trips more than one
rule. Only `Failed password` and `Failed publickey` lines count; `Invalid user` lines are ignored on purpose,
because sshd also logs a matching failure for the same attempt and counting both would double every threshold.

## Alerts

Every new incident prints one line to the console, for example:

```
[ALERT] 21 Oct 08:07:15 UTC | LOW    | Brute force | 203.0.113.50 | 6 failed logins from 203.0.113.50 over 2m 15s
```

Discord is **off unless `DISCORD_WEBHOOK_URL` is set**.

- An incident is announced once per channel, and again (`[ALERT UPDATE]`) only if its severity rises,
  so reloading the dashboard never repeats alerts.
- A failed Discord post is logged (without the URL) and retried on the next reload. At most 20 alerts per
  channel are sent per reload; a Discord rate limit pauses that channel for the rest of the run.
- Alert history is at `/api/alerts`. The page shows which channels are on, never the URL.

### Setting up Discord (optional)

1. In Discord: *Server Settings > Integrations > Webhooks > New Webhook*, pick a channel, then *Copy Webhook URL*.
2. Put it in an environment variable. **Never** paste it into code, a README, a screenshot or a commit.

PowerShell, for the current window only (recommended for demos):

```powershell
$env:DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/<id>/<token>"
$env:AUTHWATCH_ALERT_MIN_SEVERITY = "MEDIUM"      # optional
python -m authwatch.alerts                         # sends a test alert to every configured channel
python -m authwatch.web
```

Command Prompt: `set DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/<id>/<token>`.
To keep it for future terminals: `setx DISCORD_WEBHOOK_URL "..."` (new windows only). To turn Discord off:
`Remove-Item Env:DISCORD_WEBHOOK_URL`. If the webhook ever leaks, delete it in Discord and create a new one.

## Incident reports

`python -m authwatch.report <logfile> --year 2026` writes a Markdown report: summary table, the rules
applied, and for each incident the evidence events, why it matters, recommended actions and an analyst
checklist. Use `--incident 2` for one incident, `--max-evidence N` to limit rows and `-o file.md` to save it.
See the [sample incident report](docs/sample-incident-report.md); it is generated from `samples/auth.log`,
and a test fails if it ever goes out of date.

## Logging and error handling

- Application logs go to **stderr**; console alerts go to **stdout**, so they can be redirected separately.
- Each reload logs a one-line summary (lines, failed logins, incidents, timing). Each web request logs
  `METHOD path -> status (ms)`; static files log at `DEBUG` only.
- Webhook URLs are redacted from every log line and traceback. Newlines and control characters in log text are
  flattened, so a crafted username cannot forge log entries.
- A log file that cannot be read shows a red banner and **keeps the last good data on screen**.
- An unexpected error returns a generic page (or JSON under `/api/`) with a short reference that matches the
  server log. Stack traces are never sent to the browser. Unknown URLs get a friendly 404.
- Bad log lines are counted and reported, never fatal.

## Testing

```powershell
python -m pytest
```

The tests cover the parser (valid, ignored and malformed lines, file errors), every rule at its exact
thresholds and window edges, the dashboard numbers, alert delivery (including a real HTTP round trip against a
throwaway local server), error pages, logging safety and the documentation itself. They never contact the real
Discord: the webhook variable is cleared automatically.

## Security notes

- The log is attacker-controlled. Values are validated and size-limited in the parser, HTML-escaped in the page,
  and stripped of control characters in console alerts and log lines. Discord messages disable mentions and
  escape markdown.
- The page sends security headers and a Content-Security-Policy with a per-response nonce (no `unsafe-inline`).
- The only secret is the optional webhook URL: read from the environment, accepted only if it is a real
  `https://discord.com/api/webhooks/...` address, never logged or displayed, and never followed through redirects.
- The server binds to `127.0.0.1` by default and has **no login**. Do not expose it to a network.
- `POST /reload` only re-reads the log file, so it is safe without authentication on localhost.

## Limitations and roadmap

Known limits, stated plainly:

- **No database yet.** Data is rebuilt from the log file; alert history and the "already announced" memory reset on
  restart, so a restart re-announces open incidents.
- All incidents are `OPEN`; there is no acknowledge or resolve workflow yet.
- Only `sshd` failed logins are analysed. Successful logins are not correlated with attacks.
- Slow attacks below the thresholds and rotation inside an IPv6 range are not detected. Many users behind one
  shared address can look like one noisy source.
- Syslog timestamps have no year; logs that cross New Year need the right `--year`.
- No dashboard authentication (local use only).

Planned next: SQLite storage with idempotent ingestion and log upload, an incident status workflow, an allow-list,
live log tailing, correlation with successful logins, dashboard login, and a Java/Spring Boot port.

## Chart.js and offline demos

The timeline chart loads Chart.js from a local copy if present, otherwise from the jsDelivr CDN. For a demo
without internet, download <https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js> and save it as
`authwatch\static\vendor\chart.umd.min.js`. Without either, the page still works and shows a notice instead of
the chart.

## Screenshots

See the [screenshots checklist](docs/screenshots-checklist.md) for what to capture and how to keep it safe to share.

<!--
![Dashboard](docs/images/01-dashboard.png)
![Console alerts](docs/images/06-console-alerts.png)
![Incident report](docs/images/11-report.png)
-->

## Documentation

- [Architecture and design decisions](docs/architecture.md)
- [Sample incident report](docs/sample-incident-report.md)
- [Screenshots checklist](docs/screenshots-checklist.md)
- [Interview questions and answers](docs/interview-questions.md)

## Project layout

```
authwatch/parser.py          log lines -> FailedLoginEvent
authwatch/detector.py        three rules, incident merging, severity
authwatch/analytics.py       dashboard numbers (top IPs, usernames, timeline)
authwatch/alerts.py          console and Discord channels, AlertService
authwatch/web.py             FastAPI app, error handling, request logging, security headers
authwatch/report.py          Markdown incident reports
authwatch/logging_setup.py   log handlers with redaction and log-injection protection
authwatch/errors.py          ConfigError
authwatch/templates/         dashboard.html, error.html (Jinja2, auto-escaped)
authwatch/static/            style.css, optional vendor/chart.umd.min.js
samples/                     auth.log, auth_iso.log (reserved documentation IPs only)
docs/                        architecture, sample report, screenshots checklist, interview Q&A
tests/                       parser, detector, dashboard, alerts, logging, errors, report, docs tests
```
