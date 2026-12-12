"""Turns parsed events and incidents into the numbers the dashboard shows.

``build_dashboard`` returns plain dicts/lists/ints/strings only, so the same
structure feeds the HTML template and the JSON API.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable

from authwatch.detector import Incident, RuleType, Severity
from authwatch.parser import FailedLoginEvent

TOP_N = 5
RECENT_INCIDENTS = 10
MAX_TIMELINE_BUCKETS = 60
_BUCKET_MINUTES = (1, 5, 15, 60, 360, 1440)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _utc(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc)


def format_time(moment: datetime) -> str:
    """'21 Oct 08:05:00' in UTC (locale-independent)."""
    m = _utc(moment)
    return f"{m.day:02d} {_MONTHS[m.month - 1]} {m:%H:%M:%S}"


def _bucket_minutes(span: timedelta) -> int:
    for minutes in _BUCKET_MINUTES:
        if span / timedelta(minutes=minutes) + 1 <= MAX_TIMELINE_BUCKETS:
            return minutes
    return _BUCKET_MINUTES[-1]


def build_timeline(events: list[FailedLoginEvent]) -> dict:
    """Failed logins per time bucket, with empty buckets filled in (UTC)."""
    if not events:
        return {"bucket_minutes": 1, "labels": [], "values": []}
    times = [_utc(e.timestamp) for e in events]
    minutes = _bucket_minutes(max(times) - min(times))
    size = minutes * 60

    def floor(moment: datetime) -> int:
        return int(moment.timestamp()) // size * size

    counts = Counter(floor(t) for t in times)
    first, last = min(counts), max(counts)
    multi_day = min(times).date() != max(times).date()
    labels, values = [], []
    for start in range(first, last + size, size):
        moment = datetime.fromtimestamp(start, tz=timezone.utc)
        day = f"{moment.day:02d} {_MONTHS[moment.month - 1]}"
        if minutes >= 1440:
            label = day
        elif multi_day:
            label = f"{day} {moment:%H:%M}"
        else:
            label = f"{moment:%H:%M}"
        labels.append(label)
        values.append(counts.get(start, 0))
    return {"bucket_minutes": minutes, "labels": labels, "values": values}


def _share(value: int, maximum: int) -> int:
    return round(100 * value / maximum) if maximum else 0


def build_dashboard(
    events: Iterable[FailedLoginEvent],
    incidents: Iterable[Incident],
) -> dict:
    events = list(events)
    incidents = list(incidents)

    open_incidents = [i for i in incidents if i.status == "OPEN"]
    by_severity = Counter(i.severity for i in open_incidents)

    # --- per-IP and per-username aggregates --------------------------------
    ip_failures: Counter[str] = Counter()
    ip_users: dict[str, set[str]] = defaultdict(set)
    user_failures: Counter[str] = Counter()
    user_ips: dict[str, set[str]] = defaultdict(set)
    for e in events:
        ip_failures[e.source_ip] += 1
        ip_users[e.source_ip].add(e.username)
        user_failures[e.username] += 1
        user_ips[e.username].add(e.source_ip)

    ip_incidents = Counter(i.subject for i in incidents if i.rule is not RuleType.ACCOUNT_TARGETING)
    user_incidents = Counter(i.subject for i in incidents if i.rule is RuleType.ACCOUNT_TARGETING)

    top_ips_raw = sorted(ip_failures, key=lambda ip: (-ip_failures[ip], -len(ip_users[ip]), ip))[:TOP_N]
    top_users_raw = sorted(user_failures, key=lambda u: (-user_failures[u], -len(user_ips[u]), u))[:TOP_N]
    max_ip = ip_failures[top_ips_raw[0]] if top_ips_raw else 0
    max_user = user_failures[top_users_raw[0]] if top_users_raw else 0

    top_ips = [{
        "ip": ip,
        "failures": ip_failures[ip],
        "usernames": len(ip_users[ip]),
        "incidents": ip_incidents[ip],
        "flagged": ip_incidents[ip] > 0,
        "share": _share(ip_failures[ip], max_ip),
    } for ip in top_ips_raw]

    targeted = [{
        "username": user,
        "failures": user_failures[user],
        "ips": len(user_ips[user]),
        "incidents": user_incidents[user],
        "flagged": user_incidents[user] > 0,
        "share": _share(user_failures[user], max_user),
    } for user in top_users_raw]

    recent = sorted(incidents, key=lambda i: (i.end, i.id), reverse=True)[:RECENT_INCIDENTS]
    recent_incidents = [{
        "id": i.id,
        "rule": i.rule.value,
        "rule_label": i.rule.label,
        "subject": i.subject,
        "severity": i.severity.value,
        "status": i.status,
        "start": i.start.isoformat(),
        "end": i.end.isoformat(),
        "start_display": format_time(i.start),
        "end_display": format_time(i.end),
        "event_count": i.event_count,
        "summary": i.summary,
    } for i in recent]

    times = [_utc(e.timestamp) for e in events]
    return {
        "summary": {
            "total_failed": len(events),
            "open_incidents": len(open_incidents),
            "incidents_by_severity": {s.value: by_severity.get(s, 0) for s in
                                      (Severity.HIGH, Severity.MEDIUM, Severity.LOW)},
            "unique_ips": len(ip_failures),
            "unique_usernames": len(user_failures),
            "first_event": format_time(min(times)) if times else None,
            "last_event": format_time(max(times)) if times else None,
        },
        "top_ips": top_ips,
        "targeted_usernames": targeted,
        "recent_incidents": recent_incidents,
        "timeline": build_timeline(events),
    }


def empty_dashboard() -> dict:
    return build_dashboard([], [])
