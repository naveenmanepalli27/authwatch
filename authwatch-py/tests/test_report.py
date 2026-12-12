from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from authwatch.detector import DetectionConfig, RuleType, detect
from authwatch.parser import FailedLoginEvent, parse_file
from authwatch.report import (
    DEFAULT_MAX_EVIDENCE, evidence_for, main, md_code, render_report,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_LOG = ROOT / "samples" / "auth.log"
SAMPLE_REPORT = ROOT / "docs" / "sample-incident-report.md"
BASE = datetime(2026, 10, 21, 8, 0, 0, tzinfo=timezone.utc)


def ev(seconds, user="root", ip="203.0.113.50", base=BASE):
    return FailedLoginEvent(timestamp=base + timedelta(seconds=seconds), host="h", username=user,
                            source_ip=ip, port=22, method="password", invalid_user=False, raw_line="raw")


@pytest.fixture(scope="module")
def sample():
    events = parse_file(SAMPLE_LOG, year=2026).events
    return events, detect(events)


def report_for(events, **kwargs):
    return render_report(events, detect(events), source_name="test.log", **kwargs)


# --- content ---------------------------------------------------------------

def test_sample_report_headline_numbers(sample):
    text = render_report(*sample, source_name="auth.log")
    assert text.startswith("# AuthWatch Incident Report")
    assert "**Failed logins analysed:** 18 from 8 source addresses against 8 usernames" in text
    assert "**Incidents detected:** 4 (0 high, 2 medium, 2 low)" in text
    assert "**Period analysed:** 2026-10-21 08:02:30 to 08:24:40 UTC" in text
    for heading in ("### INC-1: Brute force (LOW)", "### INC-2: Brute force (MEDIUM)",
                    "### INC-3: Password spraying (MEDIUM)", "### INC-4: Account targeting (LOW)"):
        assert heading in text


def test_report_lists_rules_actions_and_a_checklist(sample):
    text = render_report(*sample, source_name="auth.log")
    assert "5+ failed logins from one IP within 5m" in text
    assert "3+ different IPs within 10m" in text
    assert "**Recommended actions**" in text and "fail2ban" in text
    assert text.count("- [ ] Confirmed malicious") == 4
    assert "## Limitations" in text


def test_custom_config_is_reflected_in_the_rules_section():
    config = DetectionConfig(brute_force_threshold=3)
    events = [ev(t) for t in (0, 10, 20)]
    text = render_report(events, detect(events, config), source_name="t.log", config=config)
    assert "3+ failed logins from one IP within 5m" in text


def test_report_is_deterministic(sample):
    assert render_report(*sample, source_name="auth.log") == render_report(*sample, source_name="auth.log")


def test_no_incidents():
    text = report_for([ev(0), ev(600)])
    assert "No incidents were detected in this log." in text
    assert "## Incident details" not in text


def test_no_events_at_all():
    text = report_for([])
    assert "**Period analysed:** n/a" in text and "No incidents were detected" in text


def test_period_across_midnight_shows_both_dates():
    midnight = datetime(2026, 10, 21, 23, 59, 0, tzinfo=timezone.utc)
    text = report_for([ev(0, base=midnight), ev(120, base=midnight)])
    assert "2026-10-21 23:59:00 to 2026-10-22 00:01:00 UTC" in text


def test_singular_wording():
    text = report_for([ev(t) for t in range(5)])
    assert "from 1 address against 1 username" in text


# --- evidence --------------------------------------------------------------

def test_evidence_is_exactly_the_incident_events(sample):
    events, incidents = sample
    by_key = {(i.rule, i.subject): i for i in incidents}
    brute = evidence_for(by_key[(RuleType.BRUTE_FORCE, "203.0.113.50")], events)
    assert len(brute) == 6 and {e.source_ip for e in brute} == {"203.0.113.50"}
    targeting = evidence_for(by_key[(RuleType.ACCOUNT_TARGETING, "root")], events)
    assert len(targeting) == 5 and {e.username for e in targeting} == {"root"}
    assert len({e.source_ip for e in targeting}) == 5
    assert [e.timestamp for e in targeting] == sorted(e.timestamp for e in targeting)


def test_evidence_excludes_events_outside_the_window():
    events = [ev(t) for t in (0, 10, 20, 30, 40)] + [ev(4000)]
    incident = detect(events)[0]
    assert len(evidence_for(incident, events)) == 5


def test_evidence_is_truncated_with_a_note():
    events = [ev(t) for t in range(30)]
    text = report_for(events)
    assert f"_Showing the first {DEFAULT_MAX_EVIDENCE} of 30 events._" in text
    assert "_Showing the first 3 of 30 events._" in report_for(events, max_evidence=3)


# --- single incident ---------------------------------------------------------

def test_only_one_incident_in_detail(sample):
    text = render_report(*sample, source_name="auth.log", only=2)
    assert "**Detail shown for:** INC-2 only" in text
    assert "### INC-2" in text and "### INC-1" not in text and "### INC-4" not in text
    assert "| INC-1 |" in text                                   # the summary table still lists everything


def test_unknown_incident_is_an_error(sample):
    with pytest.raises(ValueError, match="no incident with id 99"):
        render_report(*sample, source_name="auth.log", only=99)


# --- untrusted text ------------------------------------------------------------

def test_md_code_neutralises_markdown_and_control_characters():
    assert md_code("a`b|c\nd\x1be") == "`a'b\\|c d e`"
    assert md_code("x" * 200) == "`" + "x" * 80 + "`"
    assert md_code(42) == "`42`"


def test_hostile_usernames_cannot_break_the_report_tables():
    evil = "a`b|c\n## FAKE HEADING"
    text = report_for([ev(t, user=evil) for t in range(5)])
    assert "`a'b\\|c ## FAKE HEADING`" in text
    assert not any(line.startswith("## FAKE") for line in text.splitlines())
    assert all("\x1b" not in line for line in text.splitlines())


# --- command line --------------------------------------------------------------

def test_cli_prints_the_report(capsysbinary):
    assert main([str(SAMPLE_LOG), "--year", "2026"]) == 0
    out = capsysbinary.readouterr().out.decode("utf-8")
    assert out.startswith("# AuthWatch Incident Report") and "INC-4" in out


def test_cli_writes_a_file_with_unix_newlines(tmp_path, capsys):
    target = tmp_path / "report.md"
    assert main([str(SAMPLE_LOG), "--year", "2026", "-o", str(target)]) == 0
    assert "4 incidents" in capsys.readouterr().out
    data = target.read_bytes()
    assert data.startswith(b"# AuthWatch Incident Report") and b"\r\n" not in data and data.endswith(b"\n")


def test_cli_single_incident_and_evidence_limit(tmp_path):
    target = tmp_path / "one.md"
    assert main([str(SAMPLE_LOG), "--year", "2026", "--incident", "1", "--max-evidence", "2", "-o", str(target)]) == 0
    text = target.read_text(encoding="utf-8")
    assert "### INC-1" in text and "### INC-2" not in text and "first 2 of 6" in text


@pytest.mark.parametrize("args, fragment", [
    (["missing.log"], "file not found"),
    ([str(SAMPLE_LOG), "--year", "2026", "--incident", "99"], "no incident with id 99"),
])
def test_cli_errors_exit_with_2(args, fragment, capsys):
    assert main(args) == 2
    assert fragment in capsys.readouterr().err


def test_cli_unwritable_output_exits_with_2(tmp_path, capsys):
    assert main([str(SAMPLE_LOG), "--year", "2026", "-o", str(tmp_path)]) == 2     # a directory
    assert "cannot write" in capsys.readouterr().err


@pytest.mark.parametrize("extra", [["--year", "abc"], ["--year", "1900"], ["--incident", "0"], ["--max-evidence", "x"]])
def test_cli_rejects_bad_arguments(extra):
    with pytest.raises(SystemExit) as exc:
        main([str(SAMPLE_LOG), *extra])
    assert exc.value.code == 2


# --- the committed sample report -------------------------------------------------

def test_committed_sample_report_is_up_to_date(tmp_path):
    """If this fails, regenerate it:
    python -m authwatch.report samples/auth.log --year 2026 -o docs/sample-incident-report.md
    """
    fresh = tmp_path / "fresh.md"
    assert main([str(SAMPLE_LOG), "--year", "2026", "-o", str(fresh)]) == 0
    assert SAMPLE_REPORT.read_bytes() == fresh.read_bytes()
