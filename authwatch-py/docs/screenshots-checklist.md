# Screenshots checklist

Use this to capture a clean, safe set of screenshots for your README, portfolio or report.
Save them in `docs/images/` with the file names below, then uncomment the matching lines in the
README's "Screenshots" section.

## Before you start

- [ ] Run everything on the **sample logs** (`samples\auth.log`). Never screenshot real system logs.
- [ ] Use a fresh PowerShell window so no old output or environment variables show.
- [ ] Browser: a clean window at about **1280 px wide**, zoom 100%, no bookmarks bar, no other tabs visible.
- [ ] Windows capture: `Win + Shift + S` (Snipping Tool), then save as PNG.
- [ ] Reload the dashboard once so the "loaded" time is visible and recent.

## The shots

| # | File name | What to show | How to produce it |
|---|---|---|---|
| 1 | `01-dashboard.png` | The whole dashboard: summary cards, chart, both tables, incident list | `python -m authwatch.web`, open <http://127.0.0.1:8000>. Needs internet, or the local Chart.js copy, for the chart (see README) |
| 2 | `02-summary-cards.png` | The four cards: 18 failed attempts, 4 open incidents, 8 IPs, 8 usernames | Crop of shot 1 |
| 3 | `03-timeline.png` | The "Failed logins over time" bar chart with visible bars | Crop of shot 1 |
| 4 | `04-top-ips-and-users.png` | "Top suspicious IPs" and "Targeted usernames" side by side with *flagged* tags | Crop of shot 1 |
| 5 | `05-incidents-table.png` | The four incidents with severity chips and plain-English details | Crop of shot 1 |
| 6 | `06-console-alerts.png` | Four `[ALERT]` lines in the terminal, plus the INFO log lines around them | Start the server; screenshot the PowerShell window |
| 7 | `07-discord-alert.png` | A real Discord embed from AuthWatch | Set `DISCORD_WEBHOOK_URL`, run `python -m authwatch.alerts`. **Use a throwaway server and delete the webhook afterwards** |
| 8 | `08-tests-passing.png` | The pytest summary line showing all tests passed | `python -m pytest` |
| 9 | `09-parser-cli.png` | The parser table output with the "18 failed logins, 5 ignored, 3 invalid" line | `python -m authwatch samples\auth.log --year 2026` |
| 10 | `10-error-banner.png` | The red "Could not load the log" banner with the last good data still visible | Start the server, rename `samples\auth.log`, press *Reload log*, then rename it back |
| 11 | `11-report.png` | The top of the generated incident report rendered as Markdown | `python -m authwatch.report samples\auth.log --year 2026 -o report.md`, open the preview |
| 12 | `12-mobile.png` | The dashboard at phone width (cards stack, tables scroll) | Browser dev tools (`F12`), device toolbar, 390 px wide |
| 13 | `13-architecture.png` | The rendered Mermaid architecture diagram | Open `README.md` on GitHub, or the VS Code Markdown preview |

Optional extras: the `/docs` API page (shot of the endpoints), the sample incident report open in a
viewer, and a 20-second screen recording of *Reload log* triggering no repeated alerts.

## Before you share any screenshot

- [ ] No webhook URL, token or `DISCORD_WEBHOOK_URL` value visible (terminal, history, environment listing).
- [ ] No real hostnames, IP addresses, usernames, e-mail addresses or file paths from your own machine.
      The sample data only uses reserved documentation addresses (`192.0.2.x`, `198.51.100.x`,
      `203.0.113.x`, `2001:db8::`), so those are safe.
- [ ] No unrelated browser tabs, notifications, bookmarks or personal profile pictures.
- [ ] Text is readable at the size it will be shown. Crop to the relevant part rather than shrinking.
- [ ] If you captured a Discord channel, the server and channel names are acceptable to publish.
- [ ] File sizes are reasonable (under about 500 KB each; PNG is fine).

## Adding them to the README

Uncomment and adjust this block in the README's "Screenshots" section:

```markdown
![Dashboard](docs/images/01-dashboard.png)
![Console alerts](docs/images/06-console-alerts.png)
![Incident report](docs/images/11-report.png)
```

A good portfolio order is: dashboard, console alerts, Discord alert, error banner, tests passing.
Add one-line captions saying what each image proves ("alerts fire once per incident", "the page keeps
the last good data when the log disappears").
