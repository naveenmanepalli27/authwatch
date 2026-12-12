import logging

import pytest

from authwatch.logging_setup import reset_logging


@pytest.fixture(autouse=True)
def _no_real_alert_settings(monkeypatch):
    """Tests must never pick up (or post to) a developer's real Discord webhook or log settings."""
    for name in ("DISCORD_WEBHOOK_URL", "AUTHWATCH_ALERT_MIN_SEVERITY",
                 "AUTHWATCH_LOG_LEVEL", "AUTHWATCH_LOG_FILE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _restore_logging():
    """Undo anything a test did through configure_logging()."""
    root, authwatch, uvicorn = (logging.getLogger(n) for n in ("", "authwatch", "uvicorn"))
    levels = (root.level, authwatch.level, uvicorn.level)
    yield
    reset_logging()
    root.setLevel(levels[0])
    authwatch.setLevel(levels[1])
    uvicorn.setLevel(levels[2])
