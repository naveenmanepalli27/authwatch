import io
import logging
import re

import pytest

from authwatch import logging_setup
from authwatch.errors import ConfigError
from authwatch.logging_setup import (
    configure_logging, neutralize, parse_level, redact, reset_logging,
)

# Fake on purpose. The "not-a-real" marker lets tests/test_docs.py's secret scan tell it from a leak.
WEBHOOK = "https://discord.com/api/webhooks/123456789/not-a-real-secretTOKEN_value"


def configured(env=None):
    stream = io.StringIO()
    configure_logging(env or {}, stream=stream)
    return stream


def marked_handlers():
    return [h for h in logging.getLogger().handlers if getattr(h, "_authwatch_handler", False)]


# --- levels ----------------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    (None, logging.INFO), ("", logging.INFO), ("  ", logging.INFO),
    ("debug", logging.DEBUG), (" Warning ", logging.WARNING), ("ERROR", logging.ERROR),
])
def test_parse_level(raw, expected):
    assert parse_level(raw) == expected


def test_bad_level_is_a_config_error_naming_the_variable():
    with pytest.raises(ConfigError, match="AUTHWATCH_LOG_LEVEL"):
        parse_level("loud")


def test_info_is_shown_and_debug_hidden_by_default():
    stream = configured()
    log = logging.getLogger("authwatch.test")
    log.info("hello")
    log.debug("quiet")
    assert "hello" in stream.getvalue() and "quiet" not in stream.getvalue()


def test_debug_level_from_environment():
    stream = configured({"AUTHWATCH_LOG_LEVEL": "debug"})
    logging.getLogger("authwatch.test").debug("detail")
    assert "detail" in stream.getvalue()


def test_third_party_libraries_stay_quiet():
    stream = configured({"AUTHWATCH_LOG_LEVEL": "DEBUG"})
    logging.getLogger("somelibrary").info("chatter")
    logging.getLogger("somelibrary").warning("important")
    assert "chatter" not in stream.getvalue() and "important" in stream.getvalue()


def test_line_format():
    stream = configured()
    logging.getLogger("authwatch.test").info("hello")
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} INFO    authwatch\.test: hello\n",
                        stream.getvalue())


def test_configuring_twice_does_not_duplicate_output():
    configured()
    stream = configured()
    logging.getLogger("authwatch.test").info("once")
    assert stream.getvalue().count("once") == 1
    assert len(marked_handlers()) == 1


def test_reset_removes_only_our_handlers():
    other = logging.NullHandler()
    logging.getLogger().addHandler(other)
    try:
        configured()
        reset_logging()
        assert marked_handlers() == [] and other in logging.getLogger().handlers
    finally:
        logging.getLogger().removeHandler(other)


# --- secret redaction ------------------------------------------------------

def test_redact_removes_webhook_urls_only():
    text = f"posting to {WEBHOOK} and https://example.com/page and http://discordapp.com/api/webhooks/1/abc"
    cleaned = redact(text)
    assert "secretTOKEN" not in cleaned and "abc" not in cleaned
    assert cleaned.count("<redacted-webhook>") == 2
    assert "https://example.com/page" in cleaned


def test_webhook_in_a_log_message_is_redacted():
    stream = configured()
    logging.getLogger("authwatch.test").warning("send to %s failed", WEBHOOK)
    assert "secretTOKEN" not in stream.getvalue() and "<redacted-webhook>" in stream.getvalue()


def test_webhook_in_a_traceback_is_redacted():
    stream = configured()
    try:
        raise ValueError(f"unknown url type: {WEBHOOK}")
    except ValueError:
        logging.getLogger("authwatch.test").exception("send failed")
    output = stream.getvalue()
    assert "ValueError" in output and "Traceback" in output
    assert "secretTOKEN" not in output and "<redacted-webhook>" in output


# --- log injection ---------------------------------------------------------

def test_neutralize_replaces_control_characters():
    assert neutralize("a\r\nb\x1b[31mc\x00d\te") == "a  b [31mc d e"


def test_newlines_in_messages_cannot_forge_log_lines():
    stream = configured()
    logging.getLogger("authwatch.test").info("user %s tried to log in", "bob\n2026-01-01 00:00:00,000 CRITICAL authwatch: FORGED")
    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    assert "FORGED" in lines[0] and not lines[0].startswith("2026-01-01")


# --- file output -----------------------------------------------------------

def test_log_file_is_created_and_written(tmp_path):
    path = tmp_path / "nested" / "authwatch.log"
    stream = configured({"AUTHWATCH_LOG_FILE": str(path)})
    logging.getLogger("authwatch.test").info("to both")
    assert "to both" in stream.getvalue()
    assert "to both" in path.read_text(encoding="utf-8")


def test_file_output_is_also_redacted(tmp_path):
    path = tmp_path / "a.log"
    configured({"AUTHWATCH_LOG_FILE": str(path)})
    logging.getLogger("authwatch.test").error("url %s", WEBHOOK)
    assert "secretTOKEN" not in path.read_text(encoding="utf-8")


def test_unwritable_log_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="AUTHWATCH_LOG_FILE"):
        configure_logging({"AUTHWATCH_LOG_FILE": str(tmp_path)}, stream=io.StringIO())   # a directory
    assert marked_handlers() == []


def test_bad_level_leaves_logging_untouched():
    with pytest.raises(ConfigError):
        configure_logging({"AUTHWATCH_LOG_LEVEL": "nope"}, stream=io.StringIO())
    assert marked_handlers() == []


def test_filter_and_formatter_are_exported_for_reuse():
    assert issubclass(logging_setup.SafeLogFilter, logging.Filter)
    assert issubclass(logging_setup.SafeFormatter, logging.Formatter)
