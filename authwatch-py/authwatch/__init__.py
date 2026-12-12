"""AuthWatch: failed-login detection for local lab SSH logs (phase 1: parser)."""

from authwatch.parser import (
    FailedLoginEvent,
    LogFileError,
    Outcome,
    ParseResult,
    ParseSummary,
    parse_file,
    parse_line,
)

__all__ = [
    "FailedLoginEvent",
    "LogFileError",
    "Outcome",
    "ParseResult",
    "ParseSummary",
    "parse_file",
    "parse_line",
]
