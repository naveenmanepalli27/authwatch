"""Detection rules for AuthWatch.

Three rules run over parsed ``FailedLoginEvent`` objects:

* BRUTE_FORCE        one source IP, 5+ failed logins within 5 minutes
* PASSWORD_SPRAYING  one source IP, 5+ different usernames within 10 minutes
* ACCOUNT_TARGETING  one username, 5+ failed logins from 3+ different IPs
                     within 10 minutes (the IP minimum is configurable)

All rules use a sliding time window. A window is *inclusive*: events exactly
``window`` apart still count together. Overlapping hits for the same subject
are merged, so one long attack produces one incident rather than hundreds.

Detection uses the timestamps in the log, never the wall clock, so results
are repeatable and easy to unit-test.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Callable, Iterable

from authwatch.parser import FailedLoginEvent


class RuleType(str, Enum):
    BRUTE_FORCE = "BRUTE_FORCE"
    PASSWORD_SPRAYING = "PASSWORD_SPRAYING"
    ACCOUNT_TARGETING = "ACCOUNT_TARGETING"

    @property
    def label(self) -> str:
        return {
            RuleType.BRUTE_FORCE: "Brute force",
            RuleType.PASSWORD_SPRAYING: "Password spraying",
            RuleType.ACCOUNT_TARGETING: "Account targeting",
        }[self]


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


_SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH]


@dataclass(frozen=True)
class DetectionConfig:
    brute_force_threshold: int = 5
    brute_force_window: timedelta = timedelta(minutes=5)
    spraying_usernames: int = 5
    spraying_window: timedelta = timedelta(minutes=10)
    targeting_failures: int = 5
    targeting_distinct_ips: int = 3
    targeting_window: timedelta = timedelta(minutes=10)

    def __post_init__(self) -> None:
        for name in ("brute_force_threshold", "spraying_usernames",
                     "targeting_failures", "targeting_distinct_ips"):
            value = getattr(self, name)
            if not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be an integer >= 1, got {value!r}")
        for name in ("brute_force_window", "spraying_window", "targeting_window"):
            value = getattr(self, name)
            if not isinstance(value, timedelta) or value <= timedelta(0):
                raise ValueError(f"{name} must be a positive timedelta, got {value!r}")


@dataclass(frozen=True)
class Incident:
    id: int
    rule: RuleType
    subject: str               # the IP (brute force, spraying) or username (targeting)
    severity: Severity
    status: str                # always "OPEN" until incident workflow exists
    start: datetime            # timezone-aware
    end: datetime
    event_count: int
    distinct_usernames: int
    distinct_ips: int
    summary: str


def _find_spans(
    events: list[FailedLoginEvent],
    window: timedelta,
    min_events: int,
    distinct_of: Callable[[FailedLoginEvent], str] | None = None,
    min_distinct: int = 0,
) -> list[tuple[int, int]]:
    """Return merged (first_index, last_index) spans where the rule fires.

    ``events`` must be sorted by timestamp and belong to a single subject.
    """
    spans: list[tuple[int, int]] = []
    counts: Counter[str] = Counter()
    left = 0
    for right, event in enumerate(events):
        if distinct_of is not None:
            counts[distinct_of(event)] += 1
        while event.timestamp - events[left].timestamp > window:
            if distinct_of is not None:
                key = distinct_of(events[left])
                counts[key] -= 1
                if counts[key] == 0:
                    del counts[key]
            left += 1
        in_window = right - left + 1
        fires = in_window >= min_events and (
            distinct_of is None or len(counts) >= min_distinct
        )
        if fires:
            if spans and left <= spans[-1][1]:
                spans[-1] = (spans[-1][0], right)   # overlaps previous hit: extend
            else:
                spans.append((left, right))
    return spans


def _format_duration(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    minutes, secs = divmod(seconds, 60)
    return f"{minutes}m {secs:02d}s" if secs else f"{minutes}m"


format_duration = _format_duration      # public name, used by the report generator


def _base_severity(metric: int, threshold: int) -> Severity:
    ratio = metric / threshold
    if ratio >= 4:
        return Severity.HIGH
    if ratio >= 2:
        return Severity.MEDIUM
    return Severity.LOW


def _escalate(severity: Severity) -> Severity:
    index = min(_SEVERITY_ORDER.index(severity) + 1, len(_SEVERITY_ORDER) - 1)
    return _SEVERITY_ORDER[index]


def detect(
    events: Iterable[FailedLoginEvent],
    config: DetectionConfig | None = None,
) -> list[Incident]:
    """Run all three rules and return incidents ordered by start time."""
    config = config or DetectionConfig()
    ordered = sorted(events, key=lambda e: e.timestamp)

    by_ip: dict[str, list[FailedLoginEvent]] = defaultdict(list)
    by_user: dict[str, list[FailedLoginEvent]] = defaultdict(list)
    for event in ordered:
        by_ip[event.source_ip].append(event)
        by_user[event.username].append(event)

    # (rule, subject, span_events, severity)
    drafts: list[tuple[RuleType, str, list[FailedLoginEvent], Severity]] = []

    for ip, group in by_ip.items():
        for first, last in _find_spans(group, config.brute_force_window,
                                       config.brute_force_threshold):
            span = group[first:last + 1]
            drafts.append((RuleType.BRUTE_FORCE, ip, span,
                           _base_severity(len(span), config.brute_force_threshold)))

        for first, last in _find_spans(group, config.spraying_window, 0,
                                       lambda e: e.username, config.spraying_usernames):
            span = group[first:last + 1]
            users = len({e.username for e in span})
            drafts.append((RuleType.PASSWORD_SPRAYING, ip, span,
                           _base_severity(users, config.spraying_usernames)))

    for username, group in by_user.items():
        for first, last in _find_spans(group, config.targeting_window,
                                       config.targeting_failures,
                                       lambda e: e.source_ip, config.targeting_distinct_ips):
            span = group[first:last + 1]
            drafts.append((RuleType.ACCOUNT_TARGETING, username, span,
                           _base_severity(len(span), config.targeting_failures)))

    # An IP that trips more than one IP-based rule is more worrying: raise severity one level.
    rules_per_ip: dict[str, set[RuleType]] = defaultdict(set)
    for rule, subject, _, _ in drafts:
        if rule is not RuleType.ACCOUNT_TARGETING:
            rules_per_ip[subject].add(rule)

    drafts.sort(key=lambda d: (d[2][0].timestamp, d[0].value, d[1]))

    incidents: list[Incident] = []
    for number, (rule, subject, span, severity) in enumerate(drafts, start=1):
        if rule is not RuleType.ACCOUNT_TARGETING and len(rules_per_ip[subject]) > 1:
            severity = _escalate(severity)
        users = len({e.username for e in span})
        ips = len({e.source_ip for e in span})
        duration = _format_duration(span[-1].timestamp - span[0].timestamp)
        if rule is RuleType.BRUTE_FORCE:
            summary = f"{len(span)} failed logins from {subject} over {duration}"
        elif rule is RuleType.PASSWORD_SPRAYING:
            summary = f"{subject} tried {users} different usernames ({len(span)} attempts) over {duration}"
        else:
            summary = f"{subject} received {len(span)} failed logins from {ips} different IPs over {duration}"
        incidents.append(Incident(
            id=number, rule=rule, subject=subject, severity=severity, status="OPEN",
            start=span[0].timestamp, end=span[-1].timestamp, event_count=len(span),
            distinct_usernames=users, distinct_ips=ips, summary=summary,
        ))
    return incidents
