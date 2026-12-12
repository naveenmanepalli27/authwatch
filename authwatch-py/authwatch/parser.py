"""SSH failed-login parser for AuthWatch (phase 1).

Turns raw Linux ``sshd`` auth-log lines into validated ``FailedLoginEvent``
objects. Only *failed* authentication lines are returned as events:

* ``Failed password for [invalid user] <user> from <ip> port <port> ssh2``
* ``Failed publickey for [invalid user] <user> from <ip> port <port> ssh2``

Other sshd lines (``Accepted ...``, ``Invalid user ...``, ``Connection closed``)
are deliberately IGNORED. In particular, ``Invalid user X from ...`` is
ignored because sshd also writes a ``Failed password for invalid user X``
line for the same attempt; counting both would double every threshold.

Two timestamp styles are supported:

* classic syslog:  ``Oct 21 09:08:01``      (no year, so one is supplied)
* ISO-8601:        ``2026-10-21T09:08:01.123456+05:30``

All returned timestamps are timezone-aware, so later detection phases can
safely compare them. Timestamps without a zone are assumed to be in
``tz`` (UTC by default).

Everything in a log line is attacker-controlled data, so values are validated
and size-limited before they leave this module.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from enum import Enum
from pathlib import Path

MAX_LINE_LENGTH = 4096          # longer lines are rejected as invalid
MAX_RAW_LINE_STORED = 1024      # raw_line is truncated to this many characters
MAX_USERNAME_LENGTH = 64        # longer usernames are truncated
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_ERRORS_KEPT = 100           # cap on per-line errors kept in a ParseSummary

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

_SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?)"
    r"\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_FAILED_MSG = re.compile(
    r"^Failed (?P<method>password|publickey) for (?P<invalid>invalid user )?"
    r"(?P<user>.+) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh2)?\s*$"
)


class LogFileError(Exception):
    """The log file could not be read (missing, not a file, too large, I/O error)."""


class Outcome(Enum):
    PARSED = "parsed"    # a valid failed-login event
    IGNORED = "ignored"  # a normal line that is not a failed login
    INVALID = "invalid"  # looks like a failed login but is malformed


@dataclass(frozen=True, slots=True)
class FailedLoginEvent:
    timestamp: datetime      # timezone-aware
    host: str
    username: str
    source_ip: str           # normalised IPv4/IPv6 text
    port: int
    method: str              # "password" or "publickey"
    invalid_user: bool       # True if sshd said "invalid user"
    raw_line: str            # original line, truncated to MAX_RAW_LINE_STORED

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "host": self.host,
            "username": self.username,
            "source_ip": self.source_ip,
            "port": self.port,
            "method": self.method,
            "invalid_user": self.invalid_user,
            "raw_line": self.raw_line,
        }


@dataclass(frozen=True, slots=True)
class ParseResult:
    outcome: Outcome
    event: FailedLoginEvent | None = None
    reason: str | None = None


@dataclass(slots=True)
class ParseSummary:
    source: str
    total_lines: int = 0
    events: list[FailedLoginEvent] = field(default_factory=list)
    ignored: int = 0
    invalid: int = 0
    errors: list[tuple[int, str]] = field(default_factory=list)  # (line_no, reason)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "total_lines": self.total_lines,
            "parsed": len(self.events),
            "ignored": self.ignored,
            "invalid": self.invalid,
            "errors": [{"line": n, "reason": r} for n, r in self.errors],
        }


def _invalid(reason: str) -> ParseResult:
    return ParseResult(Outcome.INVALID, reason=reason)


def _parse_syslog_timestamp(m: re.Match, year: int, tz: tzinfo) -> datetime:
    hh, mm, ss = (int(p) for p in m.group("time").split(":"))
    month = _MONTHS.get(m.group("month"))
    if month is None:
        raise ValueError(f"unknown month {m.group('month')!r}")
    return datetime(year, month, int(m.group("day")), hh, mm, ss, tzinfo=tz)


def _parse_iso_timestamp(text: str, tz: tzinfo) -> datetime:
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=tz)


def _clean_username(raw: str) -> tuple[str | None, str | None]:
    """Return (username, error). Rejects control characters, truncates length."""
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return None, "username contains control characters"
    name = raw.strip()
    if not name:
        return None, "empty username"
    return name[:MAX_USERNAME_LENGTH], None


def parse_line(
    line: str,
    *,
    year: int | None = None,
    tz: tzinfo = timezone.utc,
) -> ParseResult:
    """Parse one log line.

    ``year`` is used for classic syslog timestamps (default: current year).
    ``tz`` is assumed for timestamps that carry no zone information.
    """
    if not isinstance(line, str):
        raise TypeError("line must be a str")
    if year is None:
        year = datetime.now().year
    if not 1970 <= year <= 9999:
        raise ValueError(f"year out of range: {year}")

    line = line.rstrip("\r\n")
    if not line.strip():
        return ParseResult(Outcome.IGNORED, reason="blank line")
    if len(line) > MAX_LINE_LENGTH:
        return _invalid(f"line longer than {MAX_LINE_LENGTH} characters")

    looks_failed = "Failed password" in line or "Failed publickey" in line

    syslog = _SYSLOG_PREFIX.match(line)
    iso = None if syslog else _ISO_PREFIX.match(line)
    if not syslog and not iso:
        if looks_failed:
            return _invalid("unrecognised log prefix or timestamp format")
        return ParseResult(Outcome.IGNORED, reason="not an sshd line")

    prefix = syslog or iso
    message = prefix.group("msg")
    if not (message.startswith("Failed password") or message.startswith("Failed publickey")):
        return ParseResult(Outcome.IGNORED, reason="not a failed-login message")

    failed = _FAILED_MSG.match(message)
    if not failed:
        return _invalid("malformed failed-login message")

    try:
        timestamp = (
            _parse_syslog_timestamp(syslog, year, tz)
            if syslog
            else _parse_iso_timestamp(iso.group("ts"), tz)
        )
    except ValueError as exc:
        return _invalid(f"invalid timestamp: {exc}")

    try:
        source_ip = str(ipaddress.ip_address(failed.group("ip")))
    except ValueError:
        return _invalid(f"invalid source IP: {failed.group('ip')[:45]!r}")

    port = int(failed.group("port"))
    if not 1 <= port <= 65535:
        return _invalid("port out of range (must be 1-65535)")

    username, error = _clean_username(failed.group("user"))
    if error:
        return _invalid(error)

    event = FailedLoginEvent(
        timestamp=timestamp,
        host=prefix.group("host"),
        username=username,
        source_ip=source_ip,
        port=port,
        method=failed.group("method"),
        invalid_user=failed.group("invalid") is not None,
        raw_line=line[:MAX_RAW_LINE_STORED],
    )
    return ParseResult(Outcome.PARSED, event=event)


def parse_file(
    path: str | Path,
    *,
    year: int | None = None,
    tz: tzinfo = timezone.utc,
) -> ParseSummary:
    """Parse a whole log file. Bad lines are counted, never fatal.

    Raises ``LogFileError`` if the file is missing, not a regular file,
    larger than ``MAX_FILE_BYTES`` or cannot be read.
    """
    file_path = Path(path)
    try:
        if not file_path.exists():
            raise LogFileError(f"file not found: {file_path}")
        if not file_path.is_file():
            raise LogFileError(f"not a regular file: {file_path}")
        if file_path.stat().st_size > MAX_FILE_BYTES:
            raise LogFileError(f"file larger than {MAX_FILE_BYTES // (1024 * 1024)} MB: {file_path}")

        summary = ParseSummary(source=file_path.name)
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, line in enumerate(handle, start=1):
                summary.total_lines += 1
                result = parse_line(line, year=year, tz=tz)
                if result.outcome is Outcome.PARSED:
                    summary.events.append(result.event)
                elif result.outcome is Outcome.IGNORED:
                    summary.ignored += 1
                else:
                    summary.invalid += 1
                    if len(summary.errors) < MAX_ERRORS_KEPT:
                        summary.errors.append((line_no, result.reason or "invalid line"))
        return summary
    except OSError as exc:
        raise LogFileError(f"cannot read {file_path}: {exc}") from exc
