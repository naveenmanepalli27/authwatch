from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from authwatch.detector import DetectionConfig, RuleType, Severity, detect
from authwatch.parser import FailedLoginEvent, parse_file

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
BASE = datetime(2026, 10, 21, 8, 0, 0, tzinfo=timezone.utc)


def ev(seconds, user="root", ip="203.0.113.50"):
    return FailedLoginEvent(
        timestamp=BASE + timedelta(seconds=seconds), host="h", username=user,
        source_ip=ip, port=22, method="password", invalid_user=False, raw_line="raw",
    )


def rules(incidents):
    return sorted((i.rule, i.subject) for i in incidents)


# --- brute force -----------------------------------------------------------

def test_five_failures_in_five_minutes_is_brute_force():
    incidents = detect([ev(t) for t in (0, 60, 120, 180, 240)])
    assert rules(incidents) == [(RuleType.BRUTE_FORCE, "203.0.113.50")]
    assert incidents[0].event_count == 5
    assert incidents[0].status == "OPEN"


def test_four_failures_is_not_enough():
    assert detect([ev(t) for t in (0, 60, 120, 180)]) == []


def test_window_is_inclusive_at_exactly_five_minutes():
    assert len(detect([ev(t) for t in (0, 60, 120, 180, 300)])) == 1


def test_one_second_past_the_window_does_not_fire():
    # first window holds 4 events (0-180); the next holds 4 (60-301)
    assert detect([ev(t) for t in (0, 60, 120, 180, 301)]) == []


def test_failures_from_different_ips_do_not_combine_for_brute_force():
    events = [ev(t, ip=f"203.0.113.{t // 60 + 1}") for t in (0, 60, 120, 180, 240)]
    assert [i for i in detect(events) if i.rule is RuleType.BRUTE_FORCE] == []


def test_long_attack_is_one_merged_incident():
    incidents = detect([ev(t) for t in range(0, 200, 10)])   # 20 failures in ~3 minutes
    assert len(incidents) == 1
    assert incidents[0].event_count == 20


def test_separate_bursts_make_separate_incidents():
    burst = [0, 10, 20, 30, 40]
    later = [t + 1800 for t in burst]
    incidents = detect([ev(t) for t in burst + later])
    assert len(incidents) == 2
    assert incidents[0].end < incidents[1].start


def test_unsorted_input_is_handled():
    events = [ev(t) for t in (240, 0, 180, 60, 120)]
    assert len(detect(events)) == 1


# --- password spraying -----------------------------------------------------

def test_five_usernames_from_one_ip_is_spraying():
    users = ["admin", "test", "oracle", "git", "guest"]
    events = [ev(i * 100, user=u, ip="198.51.100.23") for i, u in enumerate(users)]   # 400 s span
    incidents = detect(events)
    spraying = [i for i in incidents if i.rule is RuleType.PASSWORD_SPRAYING]
    assert len(spraying) == 1
    assert spraying[0].distinct_usernames == 5


def test_slow_spraying_outside_ten_minutes_is_ignored():
    users = ["a", "b", "c", "d", "e"]
    events = [ev(i * 200, user=u, ip="198.51.100.23") for i, u in enumerate(users)]   # 800 s span
    assert [i for i in detect(events) if i.rule is RuleType.PASSWORD_SPRAYING] == []


def test_same_username_five_times_is_brute_force_not_spraying():
    incidents = detect([ev(t, user="root") for t in (0, 30, 60, 90, 120)])
    assert [i.rule for i in incidents] == [RuleType.BRUTE_FORCE]


# --- account targeting -----------------------------------------------------

def test_one_account_hit_from_several_ips_is_targeting():
    events = [ev(i * 100, user="root", ip=f"192.0.2.{i + 1}") for i in range(5)]
    incidents = detect(events)
    assert rules(incidents) == [(RuleType.ACCOUNT_TARGETING, "root")]
    assert incidents[0].distinct_ips == 5


def test_targeting_needs_the_minimum_number_of_ips():
    events = [ev(i * 60, user="root", ip=f"192.0.2.{i % 2 + 1}") for i in range(6)]   # only 2 IPs
    assert [i for i in detect(events) if i.rule is RuleType.ACCOUNT_TARGETING] == []


def test_targeting_ip_minimum_is_configurable():
    events = [ev(i * 60, user="root", ip=f"192.0.2.{i % 2 + 1}") for i in range(6)]
    config = DetectionConfig(targeting_distinct_ips=2)
    assert any(i.rule is RuleType.ACCOUNT_TARGETING for i in detect(events, config))


def test_targeting_needs_enough_failures():
    events = [ev(i * 60, user="root", ip=f"192.0.2.{i + 1}") for i in range(4)]
    assert detect(events) == []


# --- severity --------------------------------------------------------------

def test_severity_scales_with_volume():
    assert detect([ev(t) for t in range(5)])[0].severity is Severity.LOW
    assert detect([ev(t) for t in range(10)])[0].severity is Severity.MEDIUM
    assert detect([ev(t) for t in range(20)])[0].severity is Severity.HIGH


def test_ip_tripping_two_rules_is_escalated_one_level():
    users = ["a", "b", "c", "d", "e", "f"]
    events = [ev(i * 20, user=u, ip="198.51.100.23") for i, u in enumerate(users)]
    incidents = detect(events)
    assert {i.rule for i in incidents} == {RuleType.BRUTE_FORCE, RuleType.PASSWORD_SPRAYING}
    assert all(i.severity is Severity.MEDIUM for i in incidents)   # LOW escalated once


# --- misc ------------------------------------------------------------------

def test_no_events_no_incidents():
    assert detect([]) == []


def test_incident_ids_are_sequential_by_start_time():
    events = [ev(t + 5000, ip="192.0.2.9") for t in range(5)] + [ev(t) for t in range(5)]
    incidents = detect(events)
    assert [i.id for i in incidents] == [1, 2]
    assert incidents[0].subject == "203.0.113.50"


@pytest.mark.parametrize("kwargs", [
    {"brute_force_threshold": 0},
    {"spraying_usernames": -1},
    {"targeting_distinct_ips": 0},
    {"brute_force_window": timedelta(0)},
    {"targeting_window": timedelta(minutes=-5)},
])
def test_invalid_config_is_rejected(kwargs):
    with pytest.raises(ValueError):
        DetectionConfig(**kwargs)


def test_sample_log_produces_the_four_expected_incidents():
    incidents = detect(parse_file(SAMPLES / "auth.log", year=2026).events)
    assert rules(incidents) == sorted([
        (RuleType.BRUTE_FORCE, "203.0.113.50"),
        (RuleType.BRUTE_FORCE, "198.51.100.23"),
        (RuleType.PASSWORD_SPRAYING, "198.51.100.23"),
        (RuleType.ACCOUNT_TARGETING, "root"),
    ])
    by_key = {(i.rule, i.subject): i for i in incidents}
    assert by_key[(RuleType.BRUTE_FORCE, "203.0.113.50")].event_count == 6
    assert by_key[(RuleType.PASSWORD_SPRAYING, "198.51.100.23")].distinct_usernames == 6
    assert by_key[(RuleType.ACCOUNT_TARGETING, "root")].distinct_ips == 5
    # 198.51.100.23 trips two rules, so both are escalated above the plain LOW
    assert by_key[(RuleType.BRUTE_FORCE, "198.51.100.23")].severity is Severity.MEDIUM
    assert by_key[(RuleType.BRUTE_FORCE, "203.0.113.50")].severity is Severity.LOW
