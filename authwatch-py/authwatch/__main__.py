"""Command-line entry point: python -m authwatch <logfile> [--year YYYY] [--json]."""

from __future__ import annotations

import argparse
import json
import sys

from authwatch.parser import LogFileError, parse_file


def _year(value: str) -> int:
    try:
        year = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a year: {value!r}") from None
    if not 1970 <= year <= 9999:
        raise argparse.ArgumentTypeError("year must be between 1970 and 9999")
    return year


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m authwatch",
        description="Parse SSH failed-login lines from a sample auth log (local lab use).",
    )
    parser.add_argument("logfile", help="path to an auth log file, e.g. samples\\auth.log")
    parser.add_argument(
        "--year", type=_year,
        help="year for classic syslog timestamps (default: current year)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        summary = parse_file(args.logfile, year=args.year)
    except LogFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = {"summary": summary.to_dict(), "events": [e.to_dict() for e in summary.events]}
        print(json.dumps(payload, indent=2))
        return 0

    print(f"{'TIMESTAMP':<32} {'USERNAME':<14} {'SOURCE IP':<18} PORT")
    for e in summary.events:
        print(f"{e.timestamp.isoformat():<32} {e.username:<14} {e.source_ip:<18} {e.port}")
    print()
    print(
        f"{summary.source}: {summary.total_lines} lines, {len(summary.events)} failed logins, "
        f"{summary.ignored} ignored, {summary.invalid} invalid"
    )
    for line_no, reason in summary.errors:
        print(f"  line {line_no}: {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
