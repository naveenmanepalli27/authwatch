import io
import json
import logging
import re
import threading
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from authwatch import web
from authwatch.alerts import AlertService, ChannelResult, ConsoleAlertChannel
from authwatch.errors import ConfigError
from authwatch.logging_setup import configure_logging
from authwatch.web import ServerSettings, create_app, create_configured_app

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
SAMPLE_LOG = SAMPLES / "auth.log"
BAD_LINE = "Oct 21 08:00:0{n} h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2\n"


def quiet_alerts():
    return AlertService([ConsoleAlertChannel(io.StringIO())])


def make_client(log_path=SAMPLE_LOG, **kwargs):
    app = create_app(log_path, year=2026, alert_service=quiet_alerts(), **kwargs)
    return TestClient(app, raise_server_exceptions=False), app


def boom(*args, **kwargs):
    raise RuntimeError("secret internal detail")


# --- friendly HTTP errors -----------------------------------------------------

def test_unknown_page_gets_a_friendly_404():
    client, _ = make_client()
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert "Page not found" in response.text and "Back to the dashboard" in response.text
    assert "text/html" in response.headers["content-type"]
    assert "Traceback" not in response.text


def test_unknown_api_path_gets_json_404():
    client, _ = make_client()
    response = client.get("/api/no-such-endpoint")
    assert response.status_code == 404
    assert response.json()["error"] == "not_found"


def test_missing_static_file_is_a_clean_404():
    client, _ = make_client()
    assert client.get("/static/nope.css").status_code == 404


def test_wrong_method_gets_405_with_allow_header():
    client, _ = make_client()
    response = client.post("/")
    assert response.status_code == 405
    assert "GET" in response.headers["allow"]
    assert "Method not allowed" in response.text


def test_error_pages_have_a_strict_csp_and_security_headers():
    client, _ = make_client()
    response = client.get("/no-such-page")
    assert "script-src 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"


# --- unexpected errors ------------------------------------------------------

def test_unexpected_error_shows_a_reference_not_a_stack_trace(monkeypatch, caplog):
    client, app = make_client()
    monkeypatch.setattr(app.state.authwatch.alerts, "describe", boom)
    with caplog.at_level(logging.ERROR, logger="authwatch.web"):
        response = client.get("/")
    assert response.status_code == 500
    assert "Something went wrong" in response.text
    for leak in ("secret internal detail", "RuntimeError", "Traceback", "web.py"):
        assert leak not in response.text
    reference = re.search(r'class="mono">([0-9a-f]{8})<', response.text).group(1)
    record = next(r for r in caplog.records if reference in r.getMessage())
    assert record.exc_info and record.exc_info[0] is RuntimeError          # full detail goes to the log


def test_unexpected_error_under_api_returns_json(monkeypatch):
    client, app = make_client()
    monkeypatch.setattr(app.state.authwatch.alerts, "describe", boom)
    response = client.get("/api/alerts")
    body = response.json()
    assert response.status_code == 500
    assert body["error"] == "internal_error" and re.fullmatch(r"[0-9a-f]{8}", body["reference"])
    assert "secret internal detail" not in response.text


def test_error_page_falls_back_to_plain_text_if_templates_break(monkeypatch):
    client, _ = make_client()
    monkeypatch.setattr(web.templates, "TemplateResponse", boom)
    response = client.get("/")
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("text/plain")
    assert "Something went wrong" in response.text and "secret internal detail" not in response.text


# --- unreadable or broken logs ----------------------------------------------

def test_deleted_log_keeps_last_good_data_and_says_so(tmp_path):
    log = tmp_path / "live.log"
    log.write_text("".join(BAD_LINE.format(n=n) for n in range(6)))
    client, app = make_client(log)
    assert client.get("/api/dashboard").json()["data"]["summary"]["total_failed"] == 6

    log.unlink()
    client.post("/reload")
    body = client.get("/api/dashboard").json()
    assert body["stale"] is True and "not found" in body["error"]
    assert body["data"]["summary"]["total_failed"] == 6                      # still there
    page = client.get("/").text
    assert "Could not load the log" in page and "Showing the last successful load" in page

    log.write_text("".join(BAD_LINE.format(n=n) for n in range(3)))
    client.post("/reload")
    body = client.get("/api/dashboard").json()
    assert body["stale"] is False and body["error"] is None
    assert body["data"]["summary"]["total_failed"] == 3


def test_first_load_failure_is_empty_not_stale(tmp_path):
    client, _ = make_client(tmp_path / "missing.log")
    body = client.get("/api/dashboard").json()
    assert body["stale"] is False and body["loaded_at"] is None and body["error"]
    assert body["data"]["summary"]["total_failed"] == 0


def test_analysis_bug_gives_a_generic_message_and_a_logged_traceback(monkeypatch, caplog):
    monkeypatch.setattr(web, "detect", boom)
    with caplog.at_level(logging.ERROR, logger="authwatch.web"):
        client, _ = make_client()
    body = client.get("/api/dashboard").json()
    assert "Unexpected error" in body["error"] and "secret internal detail" not in body["error"]
    assert client.get("/").status_code == 200
    assert any(r.exc_info for r in caplog.records)


def test_successful_load_records_the_time():
    client, _ = make_client()
    assert client.get("/api/dashboard").json()["loaded_at"].endswith("UTC")


def test_load_summary_is_logged(caplog):
    with caplog.at_level(logging.INFO, logger="authwatch.web"):
        make_client()
    messages = " | ".join(r.getMessage() for r in caplog.records)
    assert "loaded auth.log: 26 lines, 18 failed logins, 4 incidents" in messages
    assert "3 line(s) in auth.log looked like failed logins" in messages


# --- concurrency -------------------------------------------------------------

def test_concurrent_reloads_and_reads_are_safe():
    sent = []

    class Counting:
        name = "count"

        def send(self, incident, *, escalated_from=None):
            sent.append(incident.id)
            return ChannelResult(True, "ok")

    app = create_app(SAMPLE_LOG, year=2026, alert_service=AlertService([Counting()]))
    state = app.state.authwatch
    errors = []

    def worker():
        try:
            for _ in range(5):
                state.reload()
                assert state.snapshot()["data"]["summary"]["total_failed"] == 18
        except Exception as exc:                                    # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert errors == []
    assert len(sent) == 4                                           # still one alert per incident


# --- security headers and CSP -----------------------------------------------

def test_security_headers_on_pages_and_api():
    client, _ = make_client()
    for path in ("/", "/api/health"):
        headers = client.get(path).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["cache-control"] == "no-store"


def test_dashboard_csp_uses_a_fresh_nonce_and_no_unsafe_inline():
    client, _ = make_client()
    first, second = client.get("/"), client.get("/")
    csp = first.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert f'nonce="{nonce}"' in first.text
    assert nonce != re.search(r"'nonce-([^']+)'", second.headers["content-security-policy"]).group(1)
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp


def test_dashboard_html_has_no_inline_styles_or_handlers():
    html = make_client()[0].get("/").text
    assert 'style="' not in html
    assert not re.search(r"\son[a-z]+=", html)
    assert html.count("<script") == html.count('nonce="') + html.count('type="application/json"')


def test_static_files_are_served_with_nosniff():
    client, _ = make_client()
    response = client.get("/static/style.css")
    assert response.status_code == 200 and response.headers["x-content-type-options"] == "nosniff"


# --- request logging -------------------------------------------------------------

def test_requests_are_logged_with_status_and_timing(caplog):
    client, _ = make_client()
    with caplog.at_level(logging.INFO, logger="authwatch.http"):
        client.get("/api/health")
        client.get("/nope")
    messages = [r.getMessage() for r in caplog.records]
    assert any(re.fullmatch(r"GET /api/health -> 200 \(\d+\.\d ms\)", m) for m in messages)
    assert any(m.startswith("GET /nope -> 404") for m in messages)


def test_static_requests_are_debug_only(caplog):
    client, _ = make_client()
    def http_records():
        return [r for r in caplog.records if r.name == "authwatch.http"]

    with caplog.at_level(logging.INFO, logger="authwatch.http"):
        client.get("/static/style.css")
    assert http_records() == []
    with caplog.at_level(logging.DEBUG, logger="authwatch.http"):
        client.get("/static/style.css")
    assert any("/static/style.css" in r.getMessage() for r in http_records())


def test_hostile_request_paths_cannot_forge_log_lines():
    stream = io.StringIO()
    configure_logging({}, stream=stream)
    client, _ = make_client()
    client.get("/api/x%0A2026-01-01%2000:00:00,000%20CRITICAL%20authwatch:%20FORGED")
    lines = [l for l in stream.getvalue().splitlines() if "FORGED" in l]
    assert len(lines) == 1 and "/api/x" in lines[0] and not lines[0].startswith("2026-01-01")


# --- server settings ---------------------------------------------------------------

def test_server_settings_defaults_and_values():
    assert ServerSettings.from_env({}) == ServerSettings("127.0.0.1", 8000)
    assert ServerSettings.from_env({"AUTHWATCH_HOST": " localhost ", "AUTHWATCH_PORT": "9000"}) == ServerSettings("localhost", 9000)


@pytest.mark.parametrize("port", ["abc", "0", "65536", "-1", "80.5"])
def test_bad_ports_are_rejected(port):
    with pytest.raises(ConfigError, match="AUTHWATCH_PORT"):
        ServerSettings.from_env({"AUTHWATCH_PORT": port})


def test_bad_host_is_rejected():
    with pytest.raises(ConfigError, match="AUTHWATCH_HOST"):
        ServerSettings.from_env({"AUTHWATCH_HOST": "bad host"})


@pytest.mark.parametrize("host, loopback", [
    ("127.0.0.1", True), ("localhost", True), ("::1", True), ("[::1]", True),
    ("0.0.0.0", False), ("192.168.1.5", False), ("example.com", False),
])
def test_loopback_detection(host, loopback):
    assert ServerSettings(host=host).is_loopback is loopback


# --- start-up behaviour (main) ----------------------------------------------------

@pytest.fixture()
def fake_uvicorn(monkeypatch):
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setenv("AUTHWATCH_LOG_PATH", str(SAMPLE_LOG))
    monkeypatch.setenv("AUTHWATCH_LOG_YEAR", "2026")
    return calls


def test_main_starts_the_server_on_localhost_by_default(fake_uvicorn, capsys):
    assert web.main() == 0
    assert fake_uvicorn == [{"host": "127.0.0.1", "port": 8000, "log_config": None, "access_log": False}]
    assert capsys.readouterr().out.count("[ALERT]") == 4


@pytest.mark.parametrize("name, value, fragment", [
    ("AUTHWATCH_PORT", "abc", "AUTHWATCH_PORT"),
    ("AUTHWATCH_LOG_YEAR", "twenty", "AUTHWATCH_LOG_YEAR"),
    ("AUTHWATCH_LOG_LEVEL", "loud", "AUTHWATCH_LOG_LEVEL"),
    ("DISCORD_WEBHOOK_URL", "https://evil.example.com/api/webhooks/1/secretvalue", "DISCORD_WEBHOOK_URL"),
])
def test_bad_settings_stop_startup_with_one_clear_line(fake_uvicorn, monkeypatch, capsys, name, value, fragment):
    monkeypatch.setenv(name, value)
    assert web.main() == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ") and fragment in err and "Traceback" not in err
    assert "secretvalue" not in err and "evil.example.com" not in err
    assert fake_uvicorn == []                                           # the server never started


def test_main_warns_when_not_bound_to_localhost(fake_uvicorn, monkeypatch, caplog):
    monkeypatch.setenv("AUTHWATCH_HOST", "0.0.0.0")
    with caplog.at_level(logging.WARNING, logger="authwatch.web"):
        assert web.main() == 0
    assert any("no login" in r.getMessage() for r in caplog.records)
    assert fake_uvicorn[0]["host"] == "0.0.0.0"


def test_configured_app_factory_sets_up_logging(monkeypatch):
    monkeypatch.setenv("AUTHWATCH_LOG_PATH", str(SAMPLE_LOG))
    monkeypatch.setenv("AUTHWATCH_LOG_YEAR", "2026")
    monkeypatch.setenv("AUTHWATCH_LOG_LEVEL", "WARNING")
    app = create_configured_app()
    assert app.state.authwatch.snapshot()["data"]["summary"]["total_failed"] == 18
    assert logging.getLogger("authwatch").level == logging.WARNING
    assert any(getattr(h, "_authwatch_handler", False) for h in logging.getLogger().handlers)


# --- page structure ----------------------------------------------------------------

def test_dashboard_html_is_well_nested():
    """Every opened block element is closed in order (catches broken template edits)."""
    from html.parser import HTMLParser

    void = {"meta", "link", "br", "img", "input", "hr"}
    tracked = {"html", "head", "body", "header", "main", "section", "div", "table", "thead", "tbody",
               "tr", "th", "td", "form", "script", "canvas", "p", "h1", "h2", "span", "footer"}
    problems, stack = [], []

    class Checker(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag in tracked and tag not in void:
                stack.append(tag)

        def handle_endtag(self, tag):
            if tag not in tracked:
                return
            if not stack or stack[-1] != tag:
                problems.append(f"unexpected </{tag}> (open: {stack[-3:]})")
            else:
                stack.pop()

    client, _ = make_client()
    for path in ("/", "/no-such-page"):
        stack.clear()
        Checker().feed(client.get(path).text)
        assert not problems and not stack, f"{path}: {problems or stack}"
