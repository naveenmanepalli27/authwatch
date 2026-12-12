from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from authwatch import parser
from authwatch.__main__ import main
from authwatch.parser import LogFileError, Outcome, parse_file, parse_line

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
YEAR = 2026


def parsed(line, **kwargs):
    result = parse_line(line, year=YEAR, **kwargs)
    assert result.outcome is Outcome.PARSED, result.reason
    return result.event


# --- valid lines -----------------------------------------------------------

def test_failed_password_extracts_all_fields():
    line = "Oct 21 09:08:01 lab-server sshd[1234]: Failed password for root from 203.0.113.50 port 40001 ssh2"
    event = parsed(line)
    assert event.timestamp == datetime(2026, 10, 21, 9, 8, 1, tzinfo=timezone.utc)
    assert event.username == "root"
    assert event.source_ip == "203.0.113.50"
    assert event.port == 40001
    assert event.method == "password"
    assert event.host == "lab-server"
    assert event.invalid_user is False
    assert event.raw_line == line


def test_invalid_user_flag_and_username():
    event = parsed("Oct 21 09:08:01 h sshd[1]: Failed password for invalid user admin from 198.51.100.23 port 52001 ssh2")
    assert event.username == "admin"
    assert event.invalid_user is True


def test_failed_publickey():
    event = parsed("Oct 21 09:08:01 h sshd[1]: Failed publickey for bob from 192.0.2.103 port 41003 ssh2")
    assert event.method == "publickey"
    assert event.username == "bob"


def test_single_digit_day_padded_with_two_spaces():
    event = parsed("Oct  5 09:08:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2")
    assert (event.timestamp.month, event.timestamp.day) == (10, 5)


def test_message_without_ssh2_suffix_is_accepted():
    event = parsed("Oct 21 09:08:01 h sshd: Failed password for bob from 192.0.2.1 port 22")
    assert event.port == 22


def test_ipv6_address_is_normalised():
    event = parsed("Oct 21 09:08:01 h sshd[1]: Failed password for root from 2001:DB8:0:0:0:0:0:5 port 41005 ssh2")
    assert event.source_ip == "2001:db8::5"


# --- timestamps ------------------------------------------------------------

def test_iso_timestamp_with_offset_and_microseconds():
    event = parsed("2026-10-21T09:00:00.123456+05:30 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2")
    assert event.timestamp.utcoffset() == timedelta(hours=5, minutes=30)
    assert event.timestamp.microsecond == 123456


def test_iso_timestamp_zulu_and_naive_default_to_utc():
    zulu = parsed("2026-10-21T03:30:20Z h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2")
    naive = parsed("2026-10-21T03:30:20 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2")
    assert zulu.timestamp == naive.timestamp == datetime(2026, 10, 21, 3, 30, 20, tzinfo=timezone.utc)


def test_naive_timestamp_uses_supplied_timezone():
    ist = timezone(timedelta(hours=5, minutes=30))
    event = parsed("Oct 21 09:08:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2", tz=ist)
    assert event.timestamp.utcoffset() == timedelta(hours=5, minutes=30)


def test_default_year_is_current_year():
    result = parse_line("Oct 21 09:08:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2")
    assert result.event.timestamp.year == datetime.now().year


# --- ignored lines ---------------------------------------------------------

@pytest.mark.parametrize("line", [
    "",
    "   ",
    "Oct 21 08:00:01 h sshd[1]: Accepted password for alice from 192.0.2.10 port 51000 ssh2",
    "Oct 21 08:00:01 h sshd[1]: Invalid user admin from 198.51.100.23 port 52001",
    "Oct 21 08:00:01 h sshd[1]: Connection closed by authenticating user alice 192.0.2.10 port 51030 [preauth]",
    "Oct 21 08:01:12 h CRON[1100]: pam_unix(cron:session): session opened for user root by (uid=0)",
    "totally unrelated text",
])
def test_non_failed_lines_are_ignored(line):
    assert parse_line(line, year=YEAR).outcome is Outcome.IGNORED


# --- invalid (malformed) lines ---------------------------------------------

@pytest.mark.parametrize("line, fragment", [
    ("Oct 21 08:00:01 h sshd[1]: Failed password for bob from 999.1.1.1 port 22 ssh2", "invalid source IP"),
    ("Oct 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.77 port 99999 ssh2", "port out of range"),
    ("Oct 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.77 port 0 ssh2", "port out of range"),
    ("Oct 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.77 port abc ssh2", "malformed"),
    ("Oct 21 08:00:01 h sshd[1]: Failed password for bob", "malformed"),
    ("Feb 30 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2", "invalid timestamp"),
    ("Xyz 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2", "invalid timestamp"),
    ("Oct 21 25:00:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2", "invalid timestamp"),
    ("garbage Failed password for bob from 192.0.2.1 port 22 ssh2", "unrecognised"),
    ("Oct 21 08:00:01 h sshd[1]: Failed password for bo\tb from 192.0.2.1 port 22 ssh2", "control characters"),
])
def test_malformed_failed_lines_are_invalid(line, fragment):
    result = parse_line(line, year=YEAR)
    assert result.outcome is Outcome.INVALID
    assert fragment in result.reason


def test_overlong_line_is_invalid():
    line = "Oct 21 08:00:01 h sshd[1]: Failed password for " + "a" * 5000 + " from 192.0.2.1 port 22 ssh2"
    assert parse_line(line, year=YEAR).outcome is Outcome.INVALID


# --- size limits -----------------------------------------------------------

def test_long_username_is_truncated():
    event = parsed("Oct 21 08:00:01 h sshd[1]: Failed password for " + "a" * 200 + " from 192.0.2.1 port 22 ssh2")
    assert len(event.username) == parser.MAX_USERNAME_LENGTH


def test_raw_line_is_truncated_and_newline_stripped(monkeypatch):
    monkeypatch.setattr(parser, "MAX_RAW_LINE_STORED", 40)
    event = parsed("Oct 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2\r\n")
    assert len(event.raw_line) == 40
    assert "\n" not in event.raw_line


# --- argument validation ---------------------------------------------------

def test_non_string_line_raises_type_error():
    with pytest.raises(TypeError):
        parse_line(None)


@pytest.mark.parametrize("bad_year", [0, 1969, 10000])
def test_bad_year_raises_value_error(bad_year):
    with pytest.raises(ValueError):
        parse_line("Oct 21 08:00:01 h sshd[1]: Failed password for a from 192.0.2.1 port 22", year=bad_year)


# --- files -----------------------------------------------------------------

def test_sample_syslog_file():
    summary = parse_file(SAMPLES / "auth.log", year=YEAR)
    assert summary.total_lines == 26
    assert len(summary.events) == 18
    # ignored: 2 Accepted, 1 CRON, 1 "Invalid user", 1 "Connection closed"
    assert summary.ignored == 5
    assert summary.invalid == 3
    assert [line for line, _ in summary.errors] == [23, 24, 25]

    by_ip = {}
    for e in summary.events:
        by_ip.setdefault(e.source_ip, []).append(e)
    assert len(by_ip["203.0.113.50"]) == 6                                  # brute-force pattern
    assert len({e.username for e in by_ip["198.51.100.23"]}) == 6          # spraying pattern
    root_ips = {e.source_ip for e in summary.events if e.username == "root"}
    assert len(root_ips) == 6                                               # account-targeting pattern


def test_sample_iso_file_normalises_timezones():
    summary = parse_file(SAMPLES / "auth_iso.log")
    assert len(summary.events) == 5
    assert summary.ignored == 1
    first, _, third = summary.events[0], summary.events[1], summary.events[2]
    # 09:00:00+05:30 and 03:30:20Z are 20 seconds apart in real time
    assert third.timestamp - first.timestamp == timedelta(seconds=20, microseconds=-123456)


def test_invalid_utf8_does_not_crash(tmp_path):
    log = tmp_path / "bad.log"
    log.write_bytes(
        b"Oct 21 08:00:01 h sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2\n"
        b"Oct 21 08:00:02 h sshd[1]: Failed password for \xff\xfe from 192.0.2.1 port 22 ssh2\n"
    )
    summary = parse_file(log, year=YEAR)
    assert len(summary.events) == 2


def test_empty_file(tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("")
    summary = parse_file(log, year=YEAR)
    assert (summary.total_lines, len(summary.events)) == (0, 0)


def test_missing_file_raises(tmp_path):
    with pytest.raises(LogFileError, match="not found"):
        parse_file(tmp_path / "nope.log")


def test_directory_raises(tmp_path):
    with pytest.raises(LogFileError, match="not a regular file"):
        parse_file(tmp_path)


def test_oversized_file_raises(tmp_path, monkeypatch):
    log = tmp_path / "big.log"
    log.write_text("x" * 100)
    monkeypatch.setattr(parser, "MAX_FILE_BYTES", 10)
    with pytest.raises(LogFileError, match="larger than"):
        parse_file(log)


def test_error_list_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(parser, "MAX_ERRORS_KEPT", 2)
    log = tmp_path / "many_bad.log"
    log.write_text("Oct 21 08:00:01 h sshd[1]: Failed password for a from 999.9.9.9 port 22\n" * 5)
    summary = parse_file(log, year=YEAR)
    assert summary.invalid == 5
    assert len(summary.errors) == 2


# --- CLI -------------------------------------------------------------------

def test_cli_table_output(capsys):
    assert main([str(SAMPLES / "auth.log"), "--year", "2026"]) == 0
    out = capsys.readouterr().out
    assert "203.0.113.50" in out
    assert "18 failed logins" in out


def test_cli_json_output(capsys):
    import json
    assert main([str(SAMPLES / "auth.log"), "--year", "2026", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["parsed"] == 18
    assert data["events"][0]["source_ip"]


def test_cli_missing_file_returns_2(capsys):
    assert main(["does-not-exist.log"]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_rejects_bad_year():
    with pytest.raises(SystemExit) as exc:
        main([str(SAMPLES / "auth.log"), "--year", "abc"])
    assert exc.value.code == 2
