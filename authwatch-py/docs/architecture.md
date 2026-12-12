# AuthWatch architecture

AuthWatch is a small, single-process Python application. A log file goes in; incidents,
alerts, a dashboard and a report come out. There is no database yet (see
[Limitations and roadmap](../README.md#limitations-and-roadmap)), so everything is rebuilt
from the log file on each load.

## Components and data flow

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

| Module | Responsibility | Depends on |
|---|---|---|
| `parser.py` | Turn `sshd` log lines into validated `FailedLoginEvent` objects; count ignored and invalid lines | nothing |
| `detector.py` | Run the three rules over events; merge overlapping hits; score severity | parser |
| `analytics.py` | Compute totals, top IPs, targeted usernames, recent incidents and the timeline | detector |
| `alerts.py` | Announce incidents on the console and optionally Discord; deduplicate; contain failures | detector |
| `web.py` | HTTP layer: pages, JSON API, error handling, request logging, security headers | all of the above |
| `report.py` | Markdown incident report (also a command-line tool) | parser, detector |
| `logging_setup.py` | Log handlers with secret redaction and log-injection protection | nothing |
| `errors.py` | `ConfigError`, the one exception type for bad settings | nothing |

Dependencies point one way (parser at the bottom, web at the top), so each layer can be
unit-tested without the ones above it.

## What happens on a reload

```mermaid
sequenceDiagram
    actor U as Analyst
    participant W as web.py
    participant P as parser
    participant D as detector
    participant A as AlertService
    participant C as Console and Discord
    U->>W: POST /reload
    W->>P: parse_file(log)
    P-->>W: events and line counts
    W->>D: detect(events)
    D-->>W: incidents
    W->>A: dispatch(incidents)
    A->>C: send new or escalated incidents only
    W-->>U: 303 redirect to /
    U->>W: GET /
    W-->>U: dashboard page
```

Only one reload runs at a time. A second lock protects the data the pages read, so a slow
Discord call never blocks someone viewing the dashboard.

## Failure behaviour of the data

```mermaid
stateDiagram-v2
    [*] --> Empty: first load fails
    [*] --> Fresh: first load succeeds
    Empty --> Fresh: reload succeeds
    Fresh --> Fresh: reload succeeds
    Fresh --> Stale: reload fails
    Stale --> Fresh: reload succeeds
```

- **Empty**: nothing has loaded yet; the page shows a banner with the reason.
- **Fresh**: the data matches the log as of the last successful load.
- **Stale**: the latest reload failed (file deleted, permissions, unexpected error). The page keeps
  showing the last good data and says so in a banner, instead of going blank.

## Detection algorithm

All three rules share one routine: group events by a key (source IP, or username), sort by time,
and slide a window across the group with two pointers.

1. For each new event, add it to the window and to a counter of the values being counted
   (usernames or source IPs).
2. While the oldest event in the window is more than `window` older than the newest, drop it and
   decrement its counter entry.
3. If the window now meets the threshold (event count, and distinct count where the rule has one),
   the rule fires.
4. Consecutive firings that overlap are merged, so a 500-attempt attack is one incident, not 496.

Sorting costs O(n log n); the sliding window is O(n) per group because each event enters and leaves
the window once. Windows are inclusive: events exactly `window` apart still count together.
Detection uses log timestamps, never the wall clock, so results are repeatable and tests are exact.

## Key design decisions

| Decision | Why |
|---|---|
| Count only `Failed password` / `Failed publickey` | sshd also writes `Invalid user X` for the same attempt; counting both would double every threshold |
| Timezone-aware timestamps everywhere | Syslog has no year or zone; making both explicit avoids silent comparison bugs |
| Incident = merged span per (rule, subject) | One attack, one incident, one alert |
| Alert fingerprint = (rule, subject, window start), per channel | Reloads never repeat alerts; a rise in severity does alert again; a failed channel is retried |
| One failing channel never affects others or the page | Alerting is a side effect; it must not take the dashboard down |
| Config from environment variables, validated at startup | Secrets stay out of code; a bad value stops startup with one clear line |
| Strict Content-Security-Policy with a per-response nonce | No `unsafe-inline` for scripts or styles; the one inline script needs the nonce |

## Security model

The tool treats everything in a log file as hostile, because the log is written by whoever is
attacking the server.

| Threat | Defence |
|---|---|
| HTML or script injection through a username | Jinja2 auto-escaping; strict CSP; a test with a `<script>` username |
| Markdown or mention injection in Discord messages | Mentions disabled; markdown characters escaped |
| Forged log lines through newlines in a username or path | Control characters replaced before anything is logged |
| Terminal escape sequences in console alerts | Control characters stripped from alert text |
| Webhook URL leaking | Read only from the environment; checked against an allow-list; hidden from `repr`, logs and tracebacks; redirects never followed |
| Oversized or malformed input | Line, username, file and error-list size limits in the parser |
| Network exposure | Binds to `127.0.0.1` by default; warns if bound elsewhere |

Out of scope today: authentication on the dashboard (it is local-only by design) and protection of
the log files themselves.
