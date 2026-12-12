"""Alert delivery for AuthWatch (local lab use).

Every new incident is announced on the console. If the environment variable
``DISCORD_WEBHOOK_URL`` is set, it is also posted to that Discord webhook.

Settings come from environment variables only; nothing secret is stored in code:

    DISCORD_WEBHOOK_URL           optional; a https://discord.com/api/webhooks/... URL
    AUTHWATCH_ALERT_MIN_SEVERITY  optional; LOW (default), MEDIUM or HIGH

Behaviour worth knowing:

* Each incident is alerted once per channel. It is alerted again only if its
  severity rises. A channel that failed is retried on the next dispatch.
* A failing channel never stops other channels and never raises into the app.
* The webhook URL is a secret: it is never logged, printed or shown in errors.
* Incident text comes from log files (untrusted). It is stripped of control
  characters, and Discord messages disable mentions and escape markdown.

Send a test alert through whatever is configured with:

    python -m authwatch.alerts
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping, Protocol, TextIO
from urllib.parse import urlparse

from authwatch.analytics import format_time
from authwatch.detector import Incident, RuleType, Severity
from authwatch.errors import ConfigError

log = logging.getLogger("authwatch.alerts")

WEBHOOK_ENV = "DISCORD_WEBHOOK_URL"
MIN_SEVERITY_ENV = "AUTHWATCH_ALERT_MIN_SEVERITY"
DISCORD_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_PER_RUN = 20          # per channel, per dispatch; protects Discord rate limits
HISTORY_SIZE = 200

_ALLOWED_WEBHOOK_HOSTS = frozenset({
    "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com",
})
SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2}
_EMBED_COLORS = {Severity.LOW: 0x2E9E5B, Severity.MEDIUM: 0xE8912D, Severity.HIGH: 0xD64545}

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_~|>\[\]()#<])")


class AlertConfigError(ConfigError):
    """Alert settings are invalid. Messages never include the webhook URL."""


# --- configuration -----------------------------------------------------------

def validate_webhook_url(url: str) -> str:
    """Accept only genuine Discord webhook URLs (blocks typos and SSRF-style misuse)."""
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError:
        port = -1
    problems = []
    if parsed.scheme != "https":
        problems.append("must use https")
    if (parsed.hostname or "").lower() not in _ALLOWED_WEBHOOK_HOSTS:
        problems.append("host must be discord.com or discordapp.com")
    if not parsed.path.startswith("/api/webhooks/"):
        problems.append("path must start with /api/webhooks/")
    if parsed.username or parsed.password:
        problems.append("must not contain credentials")
    if port not in (None, 443):
        problems.append("must use the default https port")
    if problems:
        raise AlertConfigError(f"{WEBHOOK_ENV} is not a valid Discord webhook URL: " + "; ".join(problems))
    return url


@dataclass(frozen=True)
class AlertConfig:
    discord_webhook_url: str | None = field(default=None, repr=False)   # secret: never in repr
    min_severity: Severity = Severity.LOW
    max_per_run: int = DEFAULT_MAX_PER_RUN

    @property
    def discord_enabled(self) -> bool:
        return self.discord_webhook_url is not None

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "AlertConfig":
        env = os.environ if environ is None else environ
        url = (env.get(WEBHOOK_ENV) or "").strip() or None
        if url is not None:
            validate_webhook_url(url)

        raw = (env.get(MIN_SEVERITY_ENV) or "").strip()
        if raw:
            try:
                min_severity = Severity(raw.upper())
            except ValueError:
                raise AlertConfigError(f"{MIN_SEVERITY_ENV} must be LOW, MEDIUM or HIGH") from None
        else:
            min_severity = Severity.LOW
        return cls(discord_webhook_url=url, min_severity=min_severity)


# --- channels ----------------------------------------------------------------

@dataclass(frozen=True)
class ChannelResult:
    ok: bool
    detail: str
    rate_limited: bool = False


class AlertChannel(Protocol):
    name: str

    def send(self, incident: Incident, *, escalated_from: Severity | None = None) -> ChannelResult: ...


def _clean(text: object, limit: int = 200) -> str:
    return _CONTROL_CHARS.sub(" ", str(text))[:limit]


def _escape_markdown(text: str) -> str:
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


class ConsoleAlertChannel:
    """Prints one line per alert. ASCII-safe so Windows consoles never choke."""

    name = "console"

    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream

    def format(self, incident: Incident, escalated_from: Severity | None = None) -> str:
        tag = "ALERT UPDATE" if escalated_from is not None else "ALERT"
        return (
            f"[{tag}] {format_time(incident.end)} UTC | {incident.severity.value:<6} | "
            f"{incident.rule.label} | {_clean(incident.subject, 64)} | {_clean(incident.summary)}"
        )

    def send(self, incident: Incident, *, escalated_from: Severity | None = None) -> ChannelResult:
        stream = self._stream if self._stream is not None else sys.stdout
        line = self.format(incident, escalated_from)
        encoding = getattr(stream, "encoding", None) or "utf-8"
        line = line.encode(encoding, errors="replace").decode(encoding, errors="replace")
        try:
            print(line, file=stream, flush=True)
        except (OSError, ValueError) as exc:
            return ChannelResult(False, f"console write failed: {type(exc).__name__}")
        return ChannelResult(True, "written")


@dataclass(frozen=True)
class HttpResult:
    status: int
    retry_after: float | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: a webhook that redirects is wrong or hostile."""

    def redirect_request(self, *args, **kwargs):
        return None


def _parse_retry_after(value: str | None) -> float | None:
    try:
        seconds = float(value) if value is not None else None
    except ValueError:
        return None
    return seconds if seconds is not None and 0 <= seconds < 3600 else None


def http_post(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> HttpResult:
    """POST with the standard library. Returns the status; raises OSError on network trouble."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return HttpResult(response.status)
    except urllib.error.HTTPError as exc:
        try:
            retry = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            return HttpResult(exc.code, retry)
        finally:
            exc.close()


class DiscordWebhookChannel:
    name = "discord"

    def __init__(
        self,
        webhook_url: str,
        *,
        timeout: float = DISCORD_TIMEOUT_SECONDS,
        post: Callable[[str, bytes, Mapping[str, str], float], HttpResult] | None = None,
    ) -> None:
        self._url = validate_webhook_url(webhook_url)
        self._timeout = timeout
        self._post = post or http_post

    def __repr__(self) -> str:                      # keep the secret out of logs and tracebacks
        return "DiscordWebhookChannel(url=<hidden>)"

    def build_payload(self, incident: Incident, escalated_from: Severity | None = None) -> dict:
        subject = _clean(incident.subject, 64).replace("`", "'")
        title = f"{incident.severity.value}: {incident.rule.label}"
        if escalated_from is not None:
            title += f" (raised from {escalated_from.value})"
        window = f"{format_time(incident.start)} to {format_time(incident.end)} UTC"
        return {
            "username": "AuthWatch",
            "allowed_mentions": {"parse": []},       # log text can never ping anyone
            "embeds": [{
                "title": title[:256],
                "description": _escape_markdown(_clean(incident.summary, 1000)),
                "color": _EMBED_COLORS[incident.severity],
                "fields": [
                    {"name": "Subject", "value": f"`{subject}`", "inline": True},
                    {"name": "Events", "value": str(incident.event_count), "inline": True},
                    {"name": "Window", "value": window, "inline": False},
                ],
                "footer": {"text": "AuthWatch - local lab"},
            }],
        }

    def send(self, incident: Incident, *, escalated_from: Severity | None = None) -> ChannelResult:
        body = json.dumps(self.build_payload(incident, escalated_from)).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "AuthWatch/1.0 (local lab)"}
        try:
            result = self._post(self._url, body, headers, self._timeout)
        except OSError as exc:
            reason = getattr(exc, "reason", None) or exc
            return ChannelResult(False, f"network error: {type(exc).__name__}: {_clean(reason, 80)}")
        if 200 <= result.status < 300:
            return ChannelResult(True, f"HTTP {result.status}")
        if result.status == 429:
            wait = f", retry after {result.retry_after:g}s" if result.retry_after is not None else ""
            return ChannelResult(False, f"rate limited by Discord{wait}", rate_limited=True)
        return ChannelResult(False, f"Discord returned HTTP {result.status}")


# --- service -----------------------------------------------------------------

@dataclass(frozen=True)
class AlertRecord:
    time: str
    incident_id: int
    rule: str
    subject: str
    severity: str
    channel: str
    status: str            # SENT, FAILED or SKIPPED
    detail: str

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class AlertService:
    def __init__(
        self,
        channels: list[AlertChannel],
        *,
        min_severity: Severity = Severity.LOW,
        max_per_run: int = DEFAULT_MAX_PER_RUN,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if max_per_run < 1:
            raise ValueError("max_per_run must be >= 1")
        self.channels = list(channels)
        self.min_severity = min_severity
        self.max_per_run = max_per_run
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._notified: dict[tuple[str, tuple], Severity] = {}
        self._history: deque[AlertRecord] = deque(maxlen=HISTORY_SIZE)
        self._lock = threading.Lock()

    @staticmethod
    def _fingerprint(incident: Incident) -> tuple:
        return (incident.rule.value, incident.subject, incident.start.isoformat())

    def describe(self) -> dict:
        return {"channels": [c.name for c in self.channels], "min_severity": self.min_severity.value}

    def history(self) -> list[dict]:
        with self._lock:
            return [r.to_dict() for r in reversed(self._history)]

    def dispatch(self, incidents: list[Incident]) -> list[AlertRecord]:
        """Alert on new (or escalated) incidents. Never raises."""
        records: list[AlertRecord] = []
        with self._lock:
            attempts = {c.name: 0 for c in self.channels}
            blocked: set[str] = set()
            for incident in incidents:
                if SEVERITY_RANK[incident.severity] < SEVERITY_RANK[self.min_severity]:
                    continue
                fingerprint = self._fingerprint(incident)
                for channel in self.channels:
                    if channel.name in blocked:
                        continue
                    previous = self._notified.get((channel.name, fingerprint))
                    if previous is not None and SEVERITY_RANK[incident.severity] <= SEVERITY_RANK[previous]:
                        continue                                        # already announced
                    if attempts[channel.name] >= self.max_per_run:
                        records.append(self._record(incident, channel.name, "SKIPPED",
                                                    "per-run alert limit reached; will retry on next reload"))
                        continue
                    attempts[channel.name] += 1
                    try:
                        result = channel.send(incident, escalated_from=previous)
                    except Exception as exc:                            # a channel must never take the app down
                        log.warning("alert channel %s crashed: %s", channel.name, type(exc).__name__)
                        result = ChannelResult(False, f"unexpected error: {type(exc).__name__}")
                    if result.ok:
                        self._notified[(channel.name, fingerprint)] = incident.severity
                    else:
                        log.warning("alert via %s failed: %s", channel.name, result.detail)
                        if result.rate_limited:
                            blocked.add(channel.name)
                    records.append(self._record(incident, channel.name,
                                                "SENT" if result.ok else "FAILED", result.detail))
            self._history.extend(records)
        return records

    def _record(self, incident: Incident, channel: str, status: str, detail: str) -> AlertRecord:
        return AlertRecord(
            time=self._clock().astimezone(timezone.utc).isoformat(timespec="seconds"),
            incident_id=incident.id, rule=incident.rule.value, subject=_clean(incident.subject, 64),
            severity=incident.severity.value, channel=channel, status=status, detail=detail,
        )


def build_alert_service(
    environ: Mapping[str, str] | None = None,
    *,
    stream: TextIO | None = None,
    post: Callable[[str, bytes, Mapping[str, str], float], HttpResult] | None = None,
) -> AlertService:
    """Console always; Discord only when DISCORD_WEBHOOK_URL is set."""
    config = AlertConfig.from_env(environ)
    channels: list[AlertChannel] = [ConsoleAlertChannel(stream)]
    if config.discord_enabled:
        channels.append(DiscordWebhookChannel(config.discord_webhook_url, post=post))
    return AlertService(channels, min_severity=config.min_severity, max_per_run=config.max_per_run)


# --- "python -m authwatch.alerts": send a test alert ---------------------------

def main() -> int:
    try:
        service = build_alert_service()
    except AlertConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    now = datetime.now(timezone.utc)
    test_incident = Incident(
        id=0, rule=RuleType.BRUTE_FORCE, subject="203.0.113.1", severity=Severity.LOW,
        status="OPEN", start=now - timedelta(minutes=1), end=now, event_count=5,
        distinct_usernames=1, distinct_ips=1,
        summary="TEST ALERT from AuthWatch (not a real incident)",
    )
    print(f"Sending a test alert to: {', '.join(service.describe()['channels'])}")
    records = service.dispatch([test_incident])
    for r in records:
        print(f"  {r.channel}: {r.status} ({r.detail})")
    if "discord" not in service.describe()["channels"]:
        print(f"  (Discord is off: {WEBHOOK_ENV} is not set)")
    return 0 if records and all(r.status == "SENT" for r in records) else 1


if __name__ == "__main__":
    sys.exit(main())
