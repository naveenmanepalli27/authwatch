import io
import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from authwatch import alerts
from authwatch.alerts import (
    AlertConfig, AlertConfigError, AlertService, ChannelResult, ConsoleAlertChannel,
    DiscordWebhookChannel, HttpResult, build_alert_service, http_post, validate_webhook_url,
)
from authwatch.detector import Incident, RuleType, Severity
from authwatch.web import create_app

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
# A well-formed but fake webhook URL, used only with injected fake transports.
FAKE_URL = "https://discord.com/api/webhooks/123456789/not-a-real-token"
START = datetime(2026, 10, 21, 8, 5, 0, tzinfo=timezone.utc)


def make_incident(id=1, subject="203.0.113.50", severity=Severity.MEDIUM, rule=RuleType.BRUTE_FORCE,
                  summary="6 failed logins from 203.0.113.50 over 2m 15s", start=START):
    return Incident(id=id, rule=rule, subject=subject, severity=severity, status="OPEN",
                    start=start, end=start + timedelta(minutes=2), event_count=6,
                    distinct_usernames=1, distinct_ips=1, summary=summary)


class RecordingChannel:
    def __init__(self, name="rec", results=None):
        self.name = name
        self.sent = []
        self._results = list(results or [])

    def send(self, incident, *, escalated_from=None):
        self.sent.append((incident, escalated_from))
        return self._results.pop(0) if self._results else ChannelResult(True, "ok")


# --- configuration ---------------------------------------------------------

def test_no_webhook_means_discord_disabled():
    config = AlertConfig.from_env({})
    assert config.discord_webhook_url is None and not config.discord_enabled


def test_blank_webhook_is_treated_as_unset():
    assert not AlertConfig.from_env({"DISCORD_WEBHOOK_URL": "   "}).discord_enabled


def test_valid_webhook_enables_discord_and_is_trimmed():
    config = AlertConfig.from_env({"DISCORD_WEBHOOK_URL": f"  {FAKE_URL}  "})
    assert config.discord_enabled and config.discord_webhook_url == FAKE_URL


def test_config_repr_never_contains_the_secret():
    assert "not-a-real-token" not in repr(AlertConfig.from_env({"DISCORD_WEBHOOK_URL": FAKE_URL}))


@pytest.mark.parametrize("url", [
    "http://discord.com/api/webhooks/1/abc",             # not https
    "https://evil.example.com/api/webhooks/1/abc",       # wrong host
    "https://discord.com.evil.example/api/webhooks/1/a",  # look-alike host
    "https://discord.com/other/path",                    # wrong path
    "https://user:pw@discord.com/api/webhooks/1/abc",    # credentials
    "https://discord.com:8443/api/webhooks/1/abc",       # odd port
    "https://discord.com:notaport/api/webhooks/1/abc",   # unparseable port
    "not a url",
])
def test_bad_webhook_urls_are_rejected_without_echoing_them(url):
    with pytest.raises(AlertConfigError) as exc:
        validate_webhook_url(url)
    assert url not in str(exc.value)


def test_bad_webhook_in_env_fails_fast():
    with pytest.raises(AlertConfigError, match="DISCORD_WEBHOOK_URL"):
        AlertConfig.from_env({"DISCORD_WEBHOOK_URL": "https://evil.example.com/api/webhooks/1/a"})


@pytest.mark.parametrize("raw, expected", [("high", Severity.HIGH), (" Medium ", Severity.MEDIUM), ("LOW", Severity.LOW)])
def test_min_severity_from_env(raw, expected):
    assert AlertConfig.from_env({"AUTHWATCH_ALERT_MIN_SEVERITY": raw}).min_severity is expected


def test_bad_min_severity_is_rejected():
    with pytest.raises(AlertConfigError, match="AUTHWATCH_ALERT_MIN_SEVERITY"):
        AlertConfig.from_env({"AUTHWATCH_ALERT_MIN_SEVERITY": "urgent"})


def test_build_service_without_env_is_console_only():
    assert build_alert_service({}).describe()["channels"] == ["console"]


def test_build_service_with_webhook_adds_discord():
    service = build_alert_service({"DISCORD_WEBHOOK_URL": FAKE_URL})
    assert service.describe()["channels"] == ["console", "discord"]


# --- console channel -------------------------------------------------------

def test_console_line_contains_the_essentials():
    out = io.StringIO()
    result = ConsoleAlertChannel(out).send(make_incident(severity=Severity.HIGH))
    line = out.getvalue()
    assert result.ok
    assert line.startswith("[ALERT] ")
    for expected in ("HIGH", "Brute force", "203.0.113.50", "6 failed logins", "21 Oct 08:07:00 UTC"):
        assert expected in line
    assert line.count("\n") == 1


def test_console_marks_escalations():
    out = io.StringIO()
    ConsoleAlertChannel(out).send(make_incident(), escalated_from=Severity.LOW)
    assert out.getvalue().startswith("[ALERT UPDATE]")


def test_console_strips_control_characters_from_log_text():
    out = io.StringIO()
    nasty = make_incident(subject="bad\x1b[31mname\r\nFAKE LINE", summary="x\x07y\nz")
    ConsoleAlertChannel(out).send(nasty)
    assert out.getvalue().count("\n") == 1
    assert "\x1b" not in out.getvalue() and "\x07" not in out.getvalue()


def test_console_survives_non_ascii_on_narrow_encodings():
    raw = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    result = ConsoleAlertChannel(raw).send(make_incident(subject="用户"))
    assert result.ok


def test_console_reports_a_broken_stream_instead_of_raising():
    class Broken:
        encoding = "utf-8"
        def write(self, _):
            raise OSError("closed")
        def flush(self):
            pass
    result = ConsoleAlertChannel(Broken()).send(make_incident())
    assert not result.ok and "OSError" in result.detail


def test_console_defaults_to_stdout(capsys):
    ConsoleAlertChannel().send(make_incident())
    assert "[ALERT]" in capsys.readouterr().out


# --- discord channel -------------------------------------------------------

def test_discord_payload_shape_and_safety():
    channel = DiscordWebhookChannel(FAKE_URL, post=lambda *a: HttpResult(204))
    payload = channel.build_payload(make_incident(severity=Severity.HIGH))
    assert payload["allowed_mentions"] == {"parse": []}
    embed = payload["embeds"][0]
    assert embed["title"] == "HIGH: Brute force"
    assert embed["color"] == 0xD64545
    fields = {f["name"]: f["value"] for f in embed["fields"]}
    assert fields["Subject"] == "`203.0.113.50`" and fields["Events"] == "6"
    assert "21 Oct 08:05:00" in fields["Window"]
    json.dumps(payload)                                   # must be serialisable


def test_discord_escapes_attacker_controlled_text():
    evil = "[click](http://evil.example) @everyone `x`"
    channel = DiscordWebhookChannel(FAKE_URL, post=lambda *a: HttpResult(204))
    embed = channel.build_payload(make_incident(subject=evil, summary=f"{evil} tried 5 usernames"))["embeds"][0]
    assert "[click](" not in embed["description"]
    assert "\\[click\\]\\(" in embed["description"]
    subject = embed["fields"][0]["value"]
    assert subject.count("`") == 2                        # backticks inside the name are neutralised


def test_discord_title_shows_escalation():
    channel = DiscordWebhookChannel(FAKE_URL, post=lambda *a: HttpResult(204))
    title = channel.build_payload(make_incident(severity=Severity.HIGH), Severity.LOW)["embeds"][0]["title"]
    assert "raised from LOW" in title


def test_discord_posts_json_with_a_user_agent_and_timeout():
    seen = {}

    def fake_post(url, body, headers, timeout):
        seen.update(url=url, body=json.loads(body), headers=dict(headers), timeout=timeout)
        return HttpResult(204)

    result = DiscordWebhookChannel(FAKE_URL, post=fake_post).send(make_incident())
    assert result.ok
    assert seen["url"] == FAKE_URL
    assert seen["headers"]["Content-Type"] == "application/json"
    assert seen["headers"]["User-Agent"].startswith("AuthWatch")
    assert seen["timeout"] == alerts.DISCORD_TIMEOUT_SECONDS
    assert seen["body"]["embeds"][0]["title"].endswith("Brute force")


@pytest.mark.parametrize("status", [400, 401, 404, 500, 302])
def test_discord_error_statuses_are_failures(status):
    result = DiscordWebhookChannel(FAKE_URL, post=lambda *a: HttpResult(status)).send(make_incident())
    assert not result.ok and str(status) in result.detail and not result.rate_limited


def test_discord_rate_limit_is_flagged():
    result = DiscordWebhookChannel(FAKE_URL, post=lambda *a: HttpResult(429, 2.5)).send(make_incident())
    assert not result.ok and result.rate_limited and "2.5" in result.detail


def test_discord_network_error_is_reported_without_the_url():
    def boom(*args):
        raise ConnectionRefusedError("refused")
    result = DiscordWebhookChannel(FAKE_URL, post=boom).send(make_incident())
    assert not result.ok and "ConnectionRefusedError" in result.detail
    assert "not-a-real-token" not in result.detail


def test_discord_channel_repr_hides_the_url():
    assert "not-a-real-token" not in repr(DiscordWebhookChannel(FAKE_URL))


def test_discord_channel_refuses_a_bad_url():
    with pytest.raises(AlertConfigError):
        DiscordWebhookChannel("https://example.com/api/webhooks/1/a")


# --- real HTTP transport, against a throwaway local server ------------------

@pytest.fixture()
def local_server(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")     # keep these tests off any corporate proxy
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    received = []
    mode = {"status": 204, "headers": {}, "delay": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received.append((self.headers.get("User-Agent"), self.rfile.read(length)))
            if mode["delay"]:
                threading.Event().wait(mode["delay"])
            self.send_response(mode["status"])
            for key, value in mode["headers"].items():
                self.send_header(key, value)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/hook", received, mode
    server.shutdown()
    server.server_close()


def test_http_post_success(local_server):
    url, received, _ = local_server
    assert http_post(url, b'{"a":1}', {"User-Agent": "AuthWatch/1.0"}, 3).status == 204
    assert received == [("AuthWatch/1.0", b'{"a":1}')]


def test_http_post_reports_http_errors_and_retry_after(local_server):
    url, _, mode = local_server
    mode.update(status=429, headers={"Retry-After": "3"})
    result = http_post(url, b"{}", {}, 3)
    assert (result.status, result.retry_after) == (429, 3.0)


def test_http_post_does_not_follow_redirects(local_server):
    url, received, mode = local_server
    mode.update(status=302, headers={"Location": "http://127.0.0.1:9/elsewhere"})
    assert http_post(url, b"{}", {}, 3).status == 302
    assert len(received) == 1


def test_http_post_times_out(local_server):
    url, _, mode = local_server
    mode.update(delay=1.0)
    with pytest.raises(OSError):
        http_post(url, b"{}", {}, 0.2)


def test_http_post_connection_refused(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with pytest.raises(OSError):
        http_post("http://127.0.0.1:9/", b"{}", {}, 1)


# --- alert service ---------------------------------------------------------

def test_each_incident_is_alerted_once_per_channel():
    channel = RecordingChannel()
    service = AlertService([channel])
    incident = make_incident()
    first = service.dispatch([incident])
    second = service.dispatch([incident])
    assert [r.status for r in first] == ["SENT"] and second == []
    assert len(channel.sent) == 1


def test_escalation_alerts_again_with_the_old_severity():
    channel = RecordingChannel()
    service = AlertService([channel])
    service.dispatch([make_incident(severity=Severity.LOW)])
    service.dispatch([make_incident(severity=Severity.HIGH)])
    service.dispatch([make_incident(severity=Severity.MEDIUM)])      # lower again: no alert
    assert [(i.severity, old) for i, old in channel.sent] == [(Severity.LOW, None), (Severity.HIGH, Severity.LOW)]


def test_different_incidents_each_alert():
    channel = RecordingChannel()
    AlertService([channel]).dispatch([
        make_incident(id=1),
        make_incident(id=2, subject="198.51.100.23"),
        make_incident(id=3, start=START + timedelta(hours=1)),
    ])
    assert len(channel.sent) == 3


def test_minimum_severity_filters_quietly():
    channel = RecordingChannel()
    service = AlertService([channel], min_severity=Severity.MEDIUM)
    records = service.dispatch([make_incident(severity=Severity.LOW), make_incident(id=2, subject="x", severity=Severity.MEDIUM)])
    assert len(records) == 1 and records[0].severity == "MEDIUM"


def test_failed_channel_does_not_block_others_and_is_retried_later():
    flaky = RecordingChannel("discord", [ChannelResult(False, "Discord returned HTTP 500")])
    steady = RecordingChannel("console")
    service = AlertService([steady, flaky])
    incident = make_incident()
    first = service.dispatch([incident])
    assert {(r.channel, r.status) for r in first} == {("console", "SENT"), ("discord", "FAILED")}
    second = service.dispatch([incident])
    assert [(r.channel, r.status) for r in second] == [("discord", "SENT")]    # console not repeated
    assert len(steady.sent) == 1 and len(flaky.sent) == 2


def test_a_crashing_channel_is_contained():
    class Crasher:
        name = "crasher"
        def send(self, incident, *, escalated_from=None):
            raise RuntimeError("secret-looking details")
    good = RecordingChannel()
    records = AlertService([Crasher(), good]).dispatch([make_incident()])
    by_channel = {r.channel: r for r in records}
    assert by_channel["crasher"].status == "FAILED"
    assert "secret-looking" not in by_channel["crasher"].detail
    assert by_channel["rec"].status == "SENT"


def test_rate_limit_stops_that_channel_for_the_rest_of_the_run():
    limited = RecordingChannel("discord", [ChannelResult(False, "rate limited", rate_limited=True)])
    other = RecordingChannel("console")
    service = AlertService([limited, other])
    records = service.dispatch([make_incident(id=i, subject=f"192.0.2.{i}") for i in range(1, 4)])
    assert len(limited.sent) == 1 and len(other.sent) == 3
    assert [r.status for r in records if r.channel == "discord"] == ["FAILED"]


def test_per_run_limit_defers_the_rest():
    channel = RecordingChannel()
    service = AlertService([channel], max_per_run=2)
    incidents = [make_incident(id=i, subject=f"192.0.2.{i}") for i in range(1, 5)]
    first = service.dispatch(incidents)
    assert [r.status for r in first] == ["SENT", "SENT", "SKIPPED", "SKIPPED"]
    second = service.dispatch(incidents)                                 # deferred ones go out now
    assert [r.status for r in second] == ["SENT", "SENT"]
    assert len(channel.sent) == 4


def test_history_is_newest_first_and_stamped_by_the_clock():
    clock = iter([datetime(2026, 10, 21, 9, 0, tzinfo=timezone.utc), datetime(2026, 10, 21, 9, 1, tzinfo=timezone.utc)])
    service = AlertService([RecordingChannel()], clock=lambda: next(clock))
    service.dispatch([make_incident(id=1)])
    service.dispatch([make_incident(id=2, subject="198.51.100.23")])
    history = service.history()
    assert [h["incident_id"] for h in history] == [2, 1]
    assert history[0]["time"] == "2026-10-21T09:01:00+00:00"


def test_empty_dispatch_is_a_no_op():
    assert AlertService([RecordingChannel()]).dispatch([]) == []


def test_invalid_max_per_run_is_rejected():
    with pytest.raises(ValueError):
        AlertService([], max_per_run=0)


# --- test-alert command ----------------------------------------------------

def test_cli_without_webhook_prints_to_console_only(capsys, monkeypatch):
    assert alerts.main() == 0
    out = capsys.readouterr().out
    assert "TEST ALERT" in out and "Discord is off" in out


def test_cli_rejects_a_bad_webhook(capsys, monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://evil.example.com/api/webhooks/1/a")
    assert alerts.main() == 2
    assert "evil.example.com" not in capsys.readouterr().err


# --- web integration -------------------------------------------------------

def sample_app(service, **kwargs):
    return TestClient(create_app(SAMPLES / "auth.log", year=2026, alert_service=service, **kwargs))


def test_startup_alerts_each_sample_incident_once():
    channel = RecordingChannel()
    client = sample_app(AlertService([channel]))
    assert len(channel.sent) == 4
    client.post("/reload")
    client.post("/reload")
    assert len(channel.sent) == 4                                       # reloads do not repeat alerts


def test_api_alerts_lists_history_and_channels():
    client = sample_app(AlertService([RecordingChannel()]))
    body = client.get("/api/alerts").json()
    assert body["channels"] == ["rec"] and len(body["alerts"]) == 4
    assert {a["status"] for a in body["alerts"]} == {"SENT"}


def test_console_alerts_appear_by_default(capsys):
    TestClient(create_app(SAMPLES / "auth.log", year=2026))
    out = capsys.readouterr().out
    assert out.count("[ALERT]") == 4
    assert "Account targeting" in out and "203.0.113.50" in out


def test_discord_used_when_env_is_set(monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", FAKE_URL)
    sent = []
    monkeypatch.setattr(alerts, "http_post", lambda url, body, headers, timeout: sent.append((url, json.loads(body))) or HttpResult(204))
    client = TestClient(create_app(SAMPLES / "auth.log", year=2026))
    assert len(sent) == 4 and all(url == FAKE_URL for url, _ in sent)
    assert "Alerts: console + discord" in client.get("/").text
    assert "not-a-real-token" not in client.get("/").text
    assert "not-a-real-token" not in client.get("/api/alerts").text


def test_bad_webhook_env_stops_startup_with_a_clear_error(monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://evil.example.com/api/webhooks/1/a")
    with pytest.raises(AlertConfigError):
        create_app(SAMPLES / "auth.log", year=2026)


def test_failing_alert_channel_never_breaks_the_dashboard():
    broken = RecordingChannel("discord", [ChannelResult(False, "Discord returned HTTP 500")] * 4)
    client = sample_app(AlertService([broken]))
    assert client.get("/").status_code == 200
    statuses = {a["status"] for a in client.get("/api/alerts").json()["alerts"]}
    assert "FAILED" in statuses


def test_a_dispatch_exception_never_breaks_the_dashboard():
    class Exploding(AlertService):
        def dispatch(self, incidents):
            raise RuntimeError("boom")
    client = sample_app(Exploding([RecordingChannel()]))
    assert client.get("/").status_code == 200
    assert client.post("/reload", follow_redirects=False).status_code == 303


def test_min_severity_env_filters_alerts(monkeypatch, capsys):
    monkeypatch.setenv("AUTHWATCH_ALERT_MIN_SEVERITY", "MEDIUM")
    TestClient(create_app(SAMPLES / "auth.log", year=2026))
    assert capsys.readouterr().out.count("[ALERT]") == 2                # the two MEDIUM incidents
