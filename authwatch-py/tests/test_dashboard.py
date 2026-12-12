from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from authwatch.analytics import build_dashboard, build_timeline, empty_dashboard
from authwatch.detector import detect
from authwatch.parser import FailedLoginEvent, parse_file
from authwatch.web import create_app

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
SAMPLE_LOG = SAMPLES / "auth.log"


@pytest.fixture(scope="module")
def sample_events():
    return parse_file(SAMPLE_LOG, year=2026).events


@pytest.fixture()
def client():
    return TestClient(create_app(SAMPLE_LOG, year=2026))


# --- analytics -------------------------------------------------------------

def test_summary_numbers(sample_events):
    data = build_dashboard(sample_events, detect(sample_events))
    summary = data["summary"]
    assert summary["total_failed"] == 18
    assert summary["open_incidents"] == 4
    assert sum(summary["incidents_by_severity"].values()) == 4
    assert summary["unique_ips"] == 8
    assert summary["first_event"] == "21 Oct 08:02:30"
    assert summary["last_event"] == "21 Oct 08:24:40"


def test_top_ips_are_ranked_and_flagged(sample_events):
    data = build_dashboard(sample_events, detect(sample_events))
    top = data["top_ips"]
    assert [r["ip"] for r in top[:2]] == ["198.51.100.23", "203.0.113.50"]   # tie broken by usernames
    assert top[0]["failures"] == 6 and top[0]["usernames"] == 6 and top[0]["flagged"]
    assert top[0]["share"] == 100
    assert len(top) <= 5
    assert not any(r["flagged"] for r in top if r["ip"] == "192.0.2.10")


def test_targeted_usernames(sample_events):
    data = build_dashboard(sample_events, detect(sample_events))
    first = data["targeted_usernames"][0]
    assert first["username"] == "root"
    assert first["failures"] == 11
    assert first["ips"] == 6
    assert first["flagged"]


def test_recent_incidents_newest_first(sample_events):
    data = build_dashboard(sample_events, detect(sample_events))
    ends = [r["end"] for r in data["recent_incidents"]]
    assert ends == sorted(ends, reverse=True)
    assert data["recent_incidents"][0]["rule"] == "ACCOUNT_TARGETING"


def test_timeline_counts_every_event_once(sample_events):
    timeline = build_dashboard(sample_events, []).get("timeline")
    assert sum(timeline["values"]) == 18
    assert len(timeline["labels"]) == len(timeline["values"])
    assert timeline["bucket_minutes"] == 1


def test_timeline_fills_gaps_with_zero():
    base = datetime(2026, 10, 21, 8, 0, tzinfo=timezone.utc)
    events = [FailedLoginEvent(base + timedelta(minutes=m), "h", "u", "192.0.2.1", 22, "password", False, "r")
              for m in (0, 3)]
    timeline = build_timeline(events)
    assert timeline["values"] == [1, 0, 0, 1]
    assert timeline["labels"] == ["08:00", "08:01", "08:02", "08:03"]


def test_timeline_bucket_grows_for_long_spans():
    base = datetime(2026, 10, 21, 0, 0, tzinfo=timezone.utc)
    events = [FailedLoginEvent(base + timedelta(hours=h), "h", "u", "192.0.2.1", 22, "password", False, "r")
              for h in (0, 30)]
    assert build_timeline(events)["bucket_minutes"] >= 60


def test_empty_dashboard_is_safe():
    data = empty_dashboard()
    assert data["summary"]["total_failed"] == 0
    assert data["top_ips"] == [] and data["recent_incidents"] == []
    assert data["timeline"]["labels"] == []


# --- web app ---------------------------------------------------------------

def test_dashboard_page_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    html = response.text
    for expected in ("AuthWatch", "Failed attempts", "Open incidents", "Top suspicious IPs",
                     "Targeted usernames", "Recent incidents", "203.0.113.50", "Password spraying"):
        assert expected in html


def test_api_returns_json(client):
    body = client.get("/api/dashboard").json()
    assert body["error"] is None
    assert body["data"]["summary"]["total_failed"] == 18
    assert body["source"]["file"] == "auth.log"


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_stylesheet_is_served(client):
    response = client.get("/static/style.css")
    assert response.status_code == 200
    assert "text/css" in response.headers["content-type"]


def test_reload_redirects_back_to_dashboard(client):
    response = client.post("/reload", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/"


def test_reload_picks_up_changes(tmp_path):
    log = tmp_path / "live.log"
    log.write_text("")
    client = TestClient(create_app(log, year=2026))
    assert client.get("/api/dashboard").json()["data"]["summary"]["total_failed"] == 0
    log.write_text("Oct 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2\n")
    client.post("/reload")
    assert client.get("/api/dashboard").json()["data"]["summary"]["total_failed"] == 1


def test_missing_log_shows_error_instead_of_crashing(tmp_path):
    client = TestClient(create_app(tmp_path / "missing.log"))
    response = client.get("/")
    assert response.status_code == 200
    assert "Could not load the log" in response.text
    assert client.get("/api/dashboard").json()["error"]


def test_attacker_controlled_username_is_escaped(tmp_path):
    log = tmp_path / "xss.log"
    evil = "<script>alert(1)</script>"
    log.write_text(f"Oct 21 08:00:01 h sshd[1]: Failed password for {evil} from 192.0.2.1 port 22 ssh2\n")
    html = TestClient(create_app(log, year=2026)).get("/").text
    assert evil not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_bad_year_environment_variable_fails_fast(monkeypatch):
    monkeypatch.setenv("AUTHWATCH_LOG_YEAR", "abc")
    with pytest.raises(ValueError, match="AUTHWATCH_LOG_YEAR"):
        create_app(SAMPLE_LOG)


def test_log_path_from_environment(monkeypatch):
    monkeypatch.setenv("AUTHWATCH_LOG_PATH", str(SAMPLES / "auth_iso.log"))
    body = TestClient(create_app()).get("/api/dashboard").json()
    assert body["data"]["summary"]["total_failed"] == 5
