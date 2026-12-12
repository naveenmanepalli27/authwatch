"""Logging configuration for AuthWatch.

    AUTHWATCH_LOG_LEVEL   DEBUG, INFO (default), WARNING, ERROR or CRITICAL
    AUTHWATCH_LOG_FILE    optional; also write logs to this file (rotated at 1 MB, 3 backups)

Application logs go to stderr. Console alerts (``[ALERT] ...``) go to stdout, so
the two streams can be separated or redirected independently.

Two protections are applied to every log record:

* **Secret redaction**: Discord webhook URLs are replaced by ``<redacted-webhook>``,
  in messages and in tracebacks, even if some library puts one in an error text.
* **Log-injection defence**: log files are attacker-controlled input. Newlines and
  other control characters in a message are replaced with spaces, so a crafted
  username or path can never forge extra log lines.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import re
import sys
from pathlib import Path
from typing import Mapping, TextIO

from authwatch.errors import ConfigError

LEVEL_ENV = "AUTHWATCH_LOG_LEVEL"
FILE_ENV = "AUTHWATCH_LOG_FILE"
LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
MAX_LOG_FILE_BYTES = 1_000_000
LOG_FILE_BACKUPS = 3

_LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARNING": logging.WARNING,
           "ERROR": logging.ERROR, "CRITICAL": logging.CRITICAL}
_WEBHOOK = re.compile(r"https?://[^\s'\"<>]*discord(?:app)?\.com/api/webhooks/[^\s'\"<>]*", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HANDLER_MARK = "_authwatch_handler"


def redact(text: str) -> str:
    """Remove webhook URLs from any text."""
    return _WEBHOOK.sub("<redacted-webhook>", text)


def neutralize(text: str) -> str:
    """Replace control characters (including CR/LF) with a space."""
    return _CONTROL.sub(" ", text)


class SafeLogFilter(logging.Filter):
    """Redacts secrets and flattens control characters in each record's message."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = neutralize(redact(record.getMessage()))
        record.args = ()
        return True


class SafeFormatter(logging.Formatter):
    """Redacts secrets in the whole formatted record, tracebacks included (newlines are kept there).

    The redaction is applied to the final text, not just to the exception step, because Python caches
    a record's traceback text the first time *any* handler formats it. If another handler got there
    first, its unredacted copy would otherwise be reused.
    """

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def parse_level(raw: str | None) -> int:
    """Turn a level name into a logging level; blank means INFO."""
    name = (raw or "").strip().upper()
    if not name:
        return logging.INFO
    if name not in _LEVELS:
        raise ConfigError(f"{LEVEL_ENV} must be one of {', '.join(_LEVELS)}")
    return _LEVELS[name]


def reset_logging() -> None:
    """Remove the handlers installed by ``configure_logging`` (used by tests and re-configuration)."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, _HANDLER_MARK, False):
            root.removeHandler(handler)
            handler.close()


def configure_logging(
    environ: Mapping[str, str] | None = None,
    *,
    stream: TextIO | None = None,
) -> int:
    """Install the AuthWatch log handlers. Safe to call more than once. Returns the level used.

    Raises ``ConfigError`` for a bad level or an unwritable log file.
    """
    env = os.environ if environ is None else environ
    level = parse_level(env.get(LEVEL_ENV))
    file_path = (env.get(FILE_ENV) or "").strip()

    handlers: list[logging.Handler] = [logging.StreamHandler(stream if stream is not None else sys.stderr)]
    if file_path:
        path = Path(file_path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handlers.append(logging.handlers.RotatingFileHandler(
                path, maxBytes=MAX_LOG_FILE_BYTES, backupCount=LOG_FILE_BACKUPS, encoding="utf-8"))
        except OSError as exc:
            for handler in handlers:
                handler.close()
            raise ConfigError(f"{FILE_ENV}: cannot open log file ({exc.strerror or type(exc).__name__})") from None

    reset_logging()
    root = logging.getLogger()
    for handler in handlers:
        handler.setFormatter(SafeFormatter(LOG_FORMAT))
        handler.addFilter(SafeLogFilter())
        setattr(handler, _HANDLER_MARK, True)
        root.addHandler(handler)

    root.setLevel(logging.WARNING)                 # keep third-party libraries quiet
    logging.getLogger("authwatch").setLevel(level)
    logging.getLogger("uvicorn").setLevel(logging.INFO)
    return level
