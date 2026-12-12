"""Markdown incident reports for AuthWatch.

    python -m authwatch.report samples/auth.log --year 2026
    python -m authwatch.report samples/auth.log --year 2026 -o report.md
    python -m authwatch.report samples/auth.log --year 2026 --incident 2

The report is generated from the same parser and detector as the dashboard, so its
numbers always match. It is deterministic (no "generated at" clock), which lets the
sample report in ``docs/`` be checked against the code by a test.

Everything that comes from the log (usernames, IPs) is untrusted: it is shown inside
Markdown code spans, with backticks and pipes neutralised and control characters removed.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from authwatch.detector import (
    DetectionConfig, Incident, RuleType, Severity, detect, format_duration,
)
from authwatch.parser import FailedLoginEvent, LogFileError, parse_file

DEFAULT_MAX_EVIDENCE = 25
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_WHY = {
    RuleType.BRUTE_FORCE: (
        "Many failed logins from one address in a short time is the signature of automated "
        "password guessing against SSH."),
    RuleType.PASSWORD_SPRAYING: (
        "One address trying many different usernames points to account enumeration or password "
        "spraying: a few guesses per account, spread wide to stay under per-account lockouts."),
    RuleType.ACCOUNT_TARGETING: (
        "One account attacked from several addresses suggests a distributed attempt (or "
        "credential stuffing) against an account the attacker believes is valid."),
}

_ACTIONS = {
    RuleType.BRUTE_FORCE: [
        "Rate-limit or block the source address at your own firewall or with a tool such as fail2ban.",
        "Prefer SSH keys: set `PasswordAuthentication no` and `PermitRootLogin no` in `sshd_config`.",
        "Search the full authentication log for any *successful* login from this address after the window.",
    ],
    RuleType.PASSWORD_SPRAYING: [
        "Check which of the attempted usernames exist on the host; rotate credentials for any that do.",
        "Restrict who may log in over SSH with `AllowUsers` or `AllowGroups`.",
        "Require keys or multi-factor authentication, and block or rate-limit the source address.",
    ],
    RuleType.ACCOUNT_TARGETING: [
        "Confirm whether the targeted account is valid and privileged; rotate its credentials if so.",
        "Disable password login for it (keys only) and consider disabling direct root login.",
        "Blocking single addresses helps little against a distributed attack; harden authentication instead.",
    ],
}

_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}


def md_code(value: object, limit: int = 80) -> str:
    """Untrusted text as a Markdown code span that is safe inside a table cell."""
    text = _CONTROL.sub(" ", str(value))[:limit].replace("`", "'").replace("|", "\\|")
    return f"`{text}`"


def _ts(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _window(start: datetime, end: datetime) -> str:
    s, e = start.astimezone(timezone.utc), end.astimezone(timezone.utc)
    end_text = e.strftime("%H:%M:%S") if s.date() == e.date() else _ts(e)
    return f"{_ts(s)} to {end_text} UTC"


def _duration_text(config_value) -> str:
    return format_duration(config_value)


def evidence_for(incident: Incident, events: list[FailedLoginEvent]) -> list[FailedLoginEvent]:
    """The failed logins that make up an incident, oldest first."""
    if incident.rule is RuleType.ACCOUNT_TARGETING:
        belongs = lambda e: e.username == incident.subject
    else:
        belongs = lambda e: e.source_ip == incident.subject
    return sorted((e for e in events if belongs(e) and incident.start <= e.timestamp <= incident.end),
                  key=lambda e: e.timestamp)


def _incident_id(incident: Incident) -> str:
    return f"INC-{incident.id}"


def render_report(
    events: list[FailedLoginEvent],
    incidents: list[Incident],
    *,
    source_name: str,
    config: DetectionConfig | None = None,
    only: int | None = None,
    max_evidence: int = DEFAULT_MAX_EVIDENCE,
) -> str:
    config = config or DetectionConfig()
    if only is not None and not any(i.id == only for i in incidents):
        raise ValueError(f"no incident with id {only}")
    shown = [i for i in incidents if only is None or i.id == only]
    ordered = sorted(events, key=lambda e: e.timestamp)

    by_severity = Counter(i.severity for i in incidents)
    lines: list[str] = ["# AuthWatch Incident Report", ""]

    period = "n/a"
    if ordered:
        period = _window(ordered[0].timestamp, ordered[-1].timestamp)
    lines += [
        f"- **Source file:** {md_code(source_name)}",
        f"- **Period analysed:** {period}",
        f"- **Failed logins analysed:** {len(ordered)} from {len({e.source_ip for e in ordered})} source "
        f"addresses against {len({e.username for e in ordered})} usernames",
        f"- **Incidents detected:** {len(incidents)} "
        f"({by_severity.get(Severity.HIGH, 0)} high, {by_severity.get(Severity.MEDIUM, 0)} medium, "
        f"{by_severity.get(Severity.LOW, 0)} low)",
    ]
    if only is not None:
        lines.append(f"- **Detail shown for:** INC-{only} only")
    lines += ["", "> Lab data only. Generated automatically from log lines; verify findings before acting on them.", ""]

    # --- summary -------------------------------------------------------------
    lines += ["## Summary", ""]
    if not incidents:
        lines += ["No incidents were detected in this log.", ""]
    else:
        top = min(incidents, key=lambda i: (_SEVERITY_ORDER[i.severity], -i.event_count, i.id))
        lines += [
            f"AuthWatch flagged {len(incidents)} incident{'s' if len(incidents) != 1 else ''}. "
            f"The most significant is **{_incident_id(top)}** ({top.rule.label.lower()}, "
            f"{top.severity.value.lower()} severity): {top.summary}.",
            "",
            "| ID | Severity | Type | Subject | Window (UTC) | Events |",
            "|---|---|---|---|---|---|",
        ]
        for i in incidents:
            lines.append(f"| {_incident_id(i)} | {i.severity.value} | {i.rule.label} | {md_code(i.subject)} "
                         f"| {_window(i.start, i.end)} | {i.event_count} |")
        lines.append("")

    # --- rules -----------------------------------------------------------------
    lines += [
        "## Detection rules applied", "",
        f"- **Brute force:** {config.brute_force_threshold}+ failed logins from one IP within "
        f"{_duration_text(config.brute_force_window)}",
        f"- **Password spraying:** {config.spraying_usernames}+ different usernames from one IP within "
        f"{_duration_text(config.spraying_window)}",
        f"- **Account targeting:** {config.targeting_failures}+ failed logins on one username from "
        f"{config.targeting_distinct_ips}+ different IPs within {_duration_text(config.targeting_window)}",
        "",
        "Time windows are inclusive and use the timestamps in the log. Overlapping hits for the same "
        "subject are merged into one incident. Severity scales with volume and is raised one level when "
        "the same IP trips more than one rule.",
        "",
    ]

    # --- details -----------------------------------------------------------------
    if shown:
        lines += ["## Incident details", ""]
    for incident in shown:
        evidence = evidence_for(incident, ordered)
        invalid = sum(1 for e in evidence if e.invalid_user)
        lines += [
            f"### {_incident_id(incident)}: {incident.rule.label} ({incident.severity.value})", "",
            f"- **Subject:** {md_code(incident.subject)}",
            f"- **Window:** {_window(incident.start, incident.end)} "
            f"({format_duration(incident.end - incident.start)})",
            f"- **Failed logins:** {incident.event_count} from {incident.distinct_ips} address"
            f"{'es' if incident.distinct_ips != 1 else ''} against {incident.distinct_usernames} username"
            f"{'s' if incident.distinct_usernames != 1 else ''}",
            f"- **Attempts on non-existent accounts:** {invalid} of {len(evidence)}",
            f"- **Status:** {incident.status}",
            "",
            f"**What happened.** {incident.summary}.",
            "",
            f"**Why it matters.** {_WHY[incident.rule]}",
            "",
            "**Evidence**", "",
            "| Time (UTC) | Username | Source IP | Port | Method |",
            "|---|---|---|---|---|",
        ]
        for e in evidence[:max_evidence]:
            lines.append(f"| {_ts(e.timestamp)} | {md_code(e.username)} | {md_code(e.source_ip)} "
                         f"| {e.port} | {e.method} |")
        if len(evidence) > max_evidence:
            lines += ["", f"_Showing the first {max_evidence} of {len(evidence)} events._"]
        lines += ["", "**Recommended actions**", ""]
        lines += [f"- {action}" for action in _ACTIONS[incident.rule]]
        lines += [
            "", "**Analyst review**", "",
            "- [ ] Confirmed malicious",
            "- [ ] False positive or known source (note why)",
            "- [ ] Source blocked or rate-limited",
            "- [ ] Affected credentials rotated or keys verified",
            "- [ ] Incident closed",
            "",
        ]

    lines += [
        "## Limitations", "",
        "- Only `Failed password` and `Failed publickey` lines count as failures; `Invalid user` lines are "
        "ignored because sshd also logs a matching failure for the same attempt.",
        "- Successful logins are not analysed, so a login that followed an attack must be checked in the full log.",
        "- Addresses behind shared NAT can look like one noisy source; slow, distributed attacks below the "
        "thresholds are not detected.",
        "",
    ]
    return "\n".join(lines)


# --- command line ------------------------------------------------------------------

def _year(value: str) -> int:
    try:
        year = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a year: {value!r}") from None
    if not 1970 <= year <= 9999:
        raise argparse.ArgumentTypeError("year must be between 1970 and 9999")
    return year


def _positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m authwatch.report",
        description="Write a Markdown incident report for a sample SSH auth log (local lab use).")
    parser.add_argument("logfile", help="path to an auth log file")
    parser.add_argument("--year", type=_year, help="year for syslog-style timestamps (default: current year)")
    parser.add_argument("--incident", type=_positive, metavar="N", help="show details for INC-N only")
    parser.add_argument("--max-evidence", type=_positive, default=DEFAULT_MAX_EVIDENCE,
                        help=f"evidence rows per incident (default {DEFAULT_MAX_EVIDENCE})")
    parser.add_argument("-o", "--output", help="write the report to this file instead of printing it")
    args = parser.parse_args(argv)

    try:
        summary = parse_file(args.logfile, year=args.year)
    except LogFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    config = DetectionConfig()
    incidents = detect(summary.events, config)
    try:
        report = render_report(summary.events, incidents, source_name=summary.source, config=config,
                               only=args.incident, max_evidence=args.max_evidence)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc.strerror or type(exc).__name__}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output} ({len(incidents)} incidents)")
    else:
        sys.stdout.buffer.write((report + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
