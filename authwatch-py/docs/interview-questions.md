# Interview questions and strong answers

Answers are drafted from what this codebase actually does. Put them in your own words, and only
claim what you can demonstrate: interviewers dig into details, and being upfront about limits
(there is no database yet, the dashboard has no login) is a strength, not a weakness. Where an
answer depends on a choice only you can speak to, it says so.

## 30-second pitch

> AuthWatch reads SSH authentication logs from a lab machine, detects brute force, password
> spraying and account targeting with sliding-window rules, and alerts on the console and
> optionally Discord. It has a web dashboard and generates incident reports. I focused on
> correctness and on treating log data as hostile input, so the rules are tested at their exact
> boundaries and the output is escaped and sanitised everywhere.

---

## Project and design

**1. Walk me through what happens from a log line to an alert.**
The parser matches the line, validates the IP, port, timestamp and username, and produces a
`FailedLoginEvent` (or counts it as ignored or invalid). The detector groups events by IP or
username, sorts them, and slides a time window across each group. When a window meets a threshold
the rule fires, and overlapping hits are merged into one incident with a severity. The alert
service announces each new incident once per channel: always on the console, and on Discord only
if the webhook variable is set. The dashboard and report are built from the same incidents, so
their numbers always agree.

**2. Why did you structure it as separate modules?**
Each layer has one job and depends only on the layers below it: parser, then detector, then
analytics and alerts, then web. That lets me unit-test the detector with hand-built events
without any web server, and test the web layer with a fake alert service. It also means the rule
logic is independent of the language and framework, so it could be ported.

**3. Why Python and FastAPI when the plan mentioned Java and Spring Boot?** *(answer truthfully)*
A defensible framing: the detection logic is the interesting part and is framework-independent,
so I prototyped it in Python where iteration is fast, and designed the modules so the rules, the
parser tests and the sample logs act as a specification for a Spring Boot port. If you would
rather be direct: "My original plan was Java; I built this version in Python to move faster, and
here is how I would map it."

**4. Why no database?**
I chose to get the detection correct and tested first. All state can be rebuilt from the log, so
persistence was not needed to prove the rules. It is the main gap and the next step: SQLite tables
for events, incidents and alerts, with a hash of each log line as a unique key so re-ingesting a
file is idempotent. It would also make alert history and incident status survive restarts.

## Detection

**5. How does the sliding window work, and what is its complexity?**
Events for one IP (or username) are sorted by time. I keep two pointers and a counter of the
distinct values I care about. Each new event is added on the right; while the oldest event is
older than the window, I remove it on the left. Each event enters and leaves once, so it is O(n)
per group after an O(n log n) sort. The counter makes "how many distinct usernames are in the
window" an O(1) lookup instead of rescanning.

**6. Why are the windows inclusive, and how did you test the edge?**
Five failures at 0, 60, 120, 180 and 300 seconds are exactly five minutes apart; "within 5
minutes" most naturally includes that, so the boundary is inclusive. I tested both sides: a fifth
failure at exactly 300 s fires, and one at 301 s does not. Boundary tests like that are where
off-by-one bugs hide.

**7. Why does it ignore `Invalid user` lines?**
For an attempt against a non-existent account, sshd typically writes both `Invalid user admin from
...` and `Failed password for invalid user admin from ...`. Counting both would double every
count and make the 5-attempt thresholds fire at 3 real attempts. I count only the `Failed ...`
lines, and a test documents the choice.

**8. What is the difference between brute force, password spraying and account targeting?**
Brute force is many guesses from one source, usually against one account. Spraying is the
opposite shape: one source tries a few common passwords against many accounts, staying under
per-account lockouts. Account targeting is many sources hitting one account, which suggests a
distributed attack or credential stuffing. The three rules group by different keys (IP, IP with
distinct usernames, username with distinct IPs) to catch each shape.

**9. The account-targeting rule needs 3 different IPs. Why not 5, or 2?**
The requirement was "5+ failures from different IPs", which can be read several ways. A single
source is already caught by brute force, so requiring several sources keeps the rules from
overlapping. I made the IP minimum configurable (default 3) rather than hard-coding a guess, and
documented it. *(If you chose differently, say what and why.)*

**10. How would you reduce false positives?**
Real sources of noise include many users behind one NAT address, monitoring or backup jobs, and
people mistyping a password. Mitigations: tune thresholds per environment (they are
configuration), add an allow-list of known addresses, use severity so one weak signal does not
page anyone, and add an incident status workflow with a "false positive" outcome. Raising
severity when one IP trips two rules is a cheap way to prioritise.

**11. What attacks would your detector miss?**
Slow, low-and-slow attacks that stay under the thresholds; attackers rotating addresses inside an
IPv6 range (a /64 gives them 2^64 addresses, so grouping by prefix would be needed); attacks that
succeed on the first try, since I do not yet correlate a later successful login; and anything
that never reaches the log. Being able to list these limits shows you understand the problem.

## Security of the tool itself

**12. A log file is attacker-controlled. How does the tool defend itself?**
Every value is validated and size-limited at the parser: strict IP parsing, port range, username
length and control characters, line and file size. On output: Jinja2 auto-escaping and a strict
Content-Security-Policy for the page, control characters stripped from console alerts, markdown
and mentions neutralised in Discord messages, and control characters flattened in log lines so a
crafted username cannot forge extra log entries. There are tests with a `<script>` username and
with newline injection.

**13. How do you handle the Discord webhook secret?**
It comes only from an environment variable, never from code or files in the repository. The URL
is validated against an allow-list (https, a Discord host, the `/api/webhooks/` path, no
credentials or odd ports), so a typo or look-alike host fails at startup instead of leaking
alerts to someone else. It is excluded from `repr`, redacted from log messages and tracebacks,
never shown on the page or API, and redirects are not followed. The tests clear the variable so a
test run can never post to a real channel.

**14. What are the dashboard's security limits?**
It has no authentication, so it binds to `127.0.0.1` by default and logs a warning if bound
elsewhere. I added security headers and a nonce-based Content-Security-Policy with no
`unsafe-inline`. If this were to be shared, the next steps are a login, HTTPS, and Host-header
validation against DNS-rebinding.

**15. Is this legal and ethical to build and demo?**
Yes, as a defensive tool run on data you own. It only reads sample files you give it, never
touches real system logs by default, does not scan or probe anything, and all sample addresses are
from the reserved documentation ranges. I would only point it at logs from systems I am
authorised to monitor.

## Engineering quality

**16. How did you test it, and how do you know the rules are right?**
Detection uses timestamps from the log, not the clock, so tests are exact and repeatable. I test
each rule's threshold and window boundaries, merging of long attacks, separate bursts, unsorted
input and configuration validation. The sample log is built to trigger exactly four incidents,
and a test asserts them. Network behaviour is tested with fake transports and a throwaway local
HTTP server (success, 429 with Retry-After, redirects, timeouts). There are also tests that the
docs match the code, such as the sample report being regenerated and compared.

**17. How does error handling work?**
Bad settings stop startup with a one-line message and exit code 2. A log file that disappears
shows a banner and keeps the last good data on screen. Unexpected errors return a generic page
with a short reference that matches the server log, never a stack trace. Alerting is a side
effect: a failing or slow Discord call is contained, retried on the next reload, and never breaks
the page. Bad log lines are counted and reported, not fatal.

**18. How do you avoid duplicate or spammy alerts?**
Each incident has a fingerprint (rule, subject, window start), and each channel remembers what it
has announced. Reloading does nothing new; a rise in severity alerts again, marked as an update; a
failed send is retried later. There is also a per-reload cap and a pause on Discord rate limits.
The limitation is that the memory lives in the process, so a restart re-announces; a database
would fix that.

**19. How do you handle concurrency?**
A reload lock allows one reload at a time, and a separate short lock protects the data the pages
read. The split matters because a reload can spend seconds sending alerts over the network, and
page views must not wait for that.

## Scaling and next steps

**20. How would you scale this to real, continuous logs?**
Tail the file (or read from journald or syslog forwarding) and process events incrementally
rather than re-reading the whole file; keep per-key windows in memory and expire old events;
persist events and incidents to a database; and, if volume demanded it, partition by source IP
across workers. The window logic already works on an ordered stream, so the core would not change.

**21. How is this different from fail2ban or a SIEM?**
fail2ban reacts by banning addresses; AuthWatch detects and reports, and is deliberately
read-only. A SIEM correlates many sources at scale with a query language and retention. This
project is closer to the small detection rules a SIEM would run, built end to end so I understand
how they work.

**22. If you had another month, what would you build?**
In order: SQLite persistence with idempotent ingestion; an incident status workflow
(acknowledge, resolve, false positive); an allow-list; correlation with successful logins after an
attack; live log tailing; and a login for the dashboard. Then the Java/Spring Boot port if that
is still the goal.

**23. What is the hardest problem you ran into?** *(use your own story)*
Good, true candidates from this project: deciding how to count failures without double counting
`Invalid user` lines; getting inclusive window boundaries and merged incidents right; or making
alerts idempotent across reloads while still escalating severity. Pick the one you genuinely
struggled with and explain how you found it, what you tried, and what test now guards it.

## Quick facts to have ready

- Rules: 5+ failures from one IP in 5 min; 5+ usernames from one IP in 10 min; 5+ failures on one
  username from 3+ IPs in 10 min.
- Sample log result: 18 failed logins, 4 incidents.
- Stack: Python 3.11+, FastAPI, Jinja2, Chart.js, pytest.
- Documentation: [architecture](architecture.md), [sample report](sample-incident-report.md),
  [screenshots checklist](screenshots-checklist.md).
