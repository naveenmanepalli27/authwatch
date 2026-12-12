"""FastAPI dashboard for AuthWatch (local lab use).

Run (from the project folder):

    python -m authwatch.web
    # or, with auto-reload while developing:
    python -m uvicorn authwatch.web:create_configured_app --factory --reload

Settings (environment variables, all optional):

    AUTHWATCH_LOG_PATH            log file to analyse      (default: samples/auth.log)
    AUTHWATCH_LOG_YEAR            year for syslog dates    (default: current year)
    AUTHWATCH_HOST                bind address             (default: 127.0.0.1)
    AUTHWATCH_PORT                port                     (default: 8000)
    AUTHWATCH_LOG_LEVEL           DEBUG, INFO, WARNING, ERROR (default: INFO)
    AUTHWATCH_LOG_FILE            also write logs to this file
    DISCORD_WEBHOOK_URL           optional; also send alerts to this Discord webhook
    AUTHWATCH_ALERT_MIN_SEVERITY  LOW (default), MEDIUM or HIGH

The log is read at startup and again when "Reload" is pressed. New incidents are
announced on the console (and on Discord when configured). Nothing is written to
disk (except the optional log file) and no system logs are ever touched.

Failure behaviour: a bad setting stops startup with a one-line message (exit code 2);
a log file that cannot be read shows a banner on the page, and the last successful
data stays visible; an unexpected error returns a generic error page with a short
reference that matches the server log, never a stack trace.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import secrets
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from fastapi import FastAPI, Request
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from authwatch.alerts import AlertService, build_alert_service
from authwatch.analytics import build_dashboard, empty_dashboard
from authwatch.detector import DetectionConfig, detect
from authwatch.errors import ConfigError
from authwatch.logging_setup import configure_logging
from authwatch.parser import LogFileError, parse_file

log = logging.getLogger("authwatch.web")
http_log = logging.getLogger("authwatch.http")

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG = PACKAGE_DIR.parent / "samples" / "auth.log"
templates = Jinja2Templates(directory=PACKAGE_DIR / "templates")

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
# Pages without scripts get the strictest policy. The dashboard gets a per-response nonce
# for its one inline script (no 'unsafe-inline' for scripts or styles).
_BASE_CSP = ("default-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; "
             "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
_ERROR_PAGE_CSP = _BASE_CSP + "; script-src 'none'"
_ERROR_CODES = {404: "not_found", 405: "method_not_allowed"}
_ERROR_TITLES = {404: "Page not found", 405: "Method not allowed"}


def _dashboard_csp(nonce: str) -> str:
    return _BASE_CSP + f"; script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net"


# --- settings ------------------------------------------------------------------

@dataclass(frozen=True)
class ServerSettings:
    host: str = "127.0.0.1"
    port: int = 8000

    @property
    def is_loopback(self) -> bool:
        host = self.host.strip("[]").lower()
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "ServerSettings":
        env = os.environ if environ is None else environ
        host = (env.get("AUTHWATCH_HOST") or "127.0.0.1").strip()
        if not host or any(ch.isspace() for ch in host):
            raise ConfigError("AUTHWATCH_HOST must be a host name or IP address")
        raw_port = (env.get("AUTHWATCH_PORT") or "8000").strip()
        try:
            port = int(raw_port)
        except ValueError:
            raise ConfigError("AUTHWATCH_PORT must be a whole number between 1 and 65535") from None
        if not 1 <= port <= 65535:
            raise ConfigError("AUTHWATCH_PORT must be a whole number between 1 and 65535")
        return cls(host=host, port=port)


def _year_from_env(environ: Mapping[str, str] | None = None) -> int | None:
    env = os.environ if environ is None else environ
    raw = (env.get("AUTHWATCH_LOG_YEAR") or "").strip()
    if not raw:
        return None
    try:
        year = int(raw)
    except ValueError:
        raise ConfigError("AUTHWATCH_LOG_YEAR must be a whole number such as 2026") from None
    if not 1970 <= year <= 9999:
        raise ConfigError("AUTHWATCH_LOG_YEAR must be between 1970 and 9999")
    return year


# --- state ---------------------------------------------------------------------

def _now_label() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S UTC")


@dataclass
class DashboardState:
    log_path: Path
    year: int | None
    config: DetectionConfig
    alerts: AlertService
    data: dict = field(default_factory=empty_dashboard)
    source: dict = field(default_factory=dict)
    error: str | None = None
    loaded_at: str | None = None        # set after the first successful load
    stale: bool = False                 # True when showing old data because the latest reload failed
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)          # guards the fields above
    _reload_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)   # one reload at a time

    def snapshot(self) -> dict:
        """A consistent copy of what the pages show (never blocked by a slow alert send)."""
        with self._lock:
            return {"data": self.data, "source": self.source, "error": self.error,
                    "loaded_at": self.loaded_at, "stale": self.stale}

    def _fail(self, message: str) -> None:
        with self._lock:
            if self.loaded_at is None:                      # nothing good to fall back on
                self.data, self.source, self.stale = empty_dashboard(), {}, False
            else:                                           # keep the last good data visible
                self.stale = True
            self.error = message

    def reload(self) -> None:
        """Re-read the log and re-run detection. Never raises: problems go to the page and the log."""
        with self._reload_lock:
            started = time.perf_counter()
            try:
                summary = parse_file(self.log_path, year=self.year)
                incidents = detect(summary.events, self.config)
                data = build_dashboard(summary.events, incidents)
            except LogFileError as exc:
                log.warning("could not load log: %s", exc)
                self._fail(str(exc))
                return
            except Exception:
                log.exception("unexpected error while analysing the log")
                self._fail("Unexpected error while analysing the log. See the server log for details.")
                return

            source = {"file": summary.source, "lines": summary.total_lines,
                      "ignored": summary.ignored, "invalid": summary.invalid}
            with self._lock:
                self.data, self.source, self.error, self.stale = data, source, None, False
                self.loaded_at = _now_label()
            log.info("loaded %s: %d lines, %d failed logins, %d incidents (%d ignored, %d invalid) in %.0f ms",
                     summary.source, summary.total_lines, len(summary.events), len(incidents),
                     summary.ignored, summary.invalid, (time.perf_counter() - started) * 1000)
            if summary.invalid:
                log.warning("%d line(s) in %s looked like failed logins but were malformed and skipped",
                            summary.invalid, summary.source)
            try:
                self.alerts.dispatch(incidents)             # may take seconds (network): outside the state lock
            except Exception:
                log.exception("alert dispatch failed")


# --- responses, middleware, error handlers ---------------------------------------

def _secure(response: Response) -> Response:
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


async def _request_middleware(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    path = request.url.path[:200]
    if path.startswith("/static/"):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        level = logging.DEBUG
    else:
        _secure(response)
        level = logging.INFO
    http_log.log(level, "%s %s -> %d (%.1f ms)", request.method, path, response.status_code,
                 (time.perf_counter() - started) * 1000)
    return response


def _error_response(request: Request, status: int, title: str, message: str,
                    reference: str | None = None, headers: Mapping[str, str] | None = None) -> Response:
    if request.url.path.startswith("/api/"):
        body = {"error": _ERROR_CODES.get(status, "internal_error" if status >= 500 else "http_error"),
                "message": message}
        if reference:
            body["reference"] = reference
        response: Response = JSONResponse(body, status_code=status, headers=dict(headers or {}))
    else:
        try:
            response = templates.TemplateResponse(
                request, "error.html",
                {"status": status, "title": title, "message": message, "reference": reference},
                status_code=status, headers=dict(headers or {}))
        except Exception:                                   # even the error page must not fail
            response = PlainTextResponse(f"{status} {title}\n{message}\n", status_code=status,
                                         headers=dict(headers or {}))
        response.headers["Content-Security-Policy"] = _ERROR_PAGE_CSP
    return _secure(response)


async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
    status = exc.status_code
    title = _ERROR_TITLES.get(status, "Request could not be completed")
    message = {404: "There is nothing at this address.",
               405: "That action is not allowed on this address."}.get(status, "The request could not be completed.")
    return _error_response(request, status, title, message, headers=getattr(exc, "headers", None))


async def _unhandled_error(request: Request, exc: Exception) -> Response:
    reference = uuid.uuid4().hex[:8]
    log.error("unhandled error (reference %s) on %s %s", reference, request.method,
              request.url.path[:200], exc_info=exc)
    return _error_response(request, 500, "Something went wrong",
                           "The server hit an unexpected problem. Details are in the server log.",
                           reference=reference)


# --- application -----------------------------------------------------------------

def create_app(
    log_path: str | Path | None = None,
    year: int | None = None,
    config: DetectionConfig | None = None,
    alert_service: AlertService | None = None,
) -> FastAPI:
    state = DashboardState(
        log_path=Path(log_path or os.environ.get("AUTHWATCH_LOG_PATH") or DEFAULT_LOG),
        year=year if year is not None else _year_from_env(),
        config=config or DetectionConfig(),
        alerts=alert_service if alert_service is not None else build_alert_service(),
    )
    alerting = state.alerts.describe()
    log.info("AuthWatch starting: log=%s, alert channels=%s, minimum alert severity=%s",
             state.log_path, "+".join(alerting["channels"]), alerting["min_severity"])
    state.reload()

    app = FastAPI(title="AuthWatch", description="Failed-login dashboard (local lab)")
    app.state.authwatch = state
    app.add_middleware(BaseHTTPMiddleware, dispatch=_request_middleware)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(Exception, _unhandled_error)
    app.mount("/static", StaticFiles(directory=PACKAGE_DIR / "static"), name="static")

    @app.get("/")
    def dashboard(request: Request):
        st: DashboardState = request.app.state.authwatch
        snap = st.snapshot()
        nonce = secrets.token_urlsafe(16)
        response = templates.TemplateResponse(request, "dashboard.html", {
            "d": snap["data"], "source": snap["source"], "error": snap["error"],
            "stale": snap["stale"], "loaded_at": snap["loaded_at"],
            "alerting": st.alerts.describe(), "csp_nonce": nonce,
        })
        response.headers["Content-Security-Policy"] = _dashboard_csp(nonce)
        return response

    @app.get("/api/dashboard")
    def api_dashboard(request: Request):
        return JSONResponse(request.app.state.authwatch.snapshot())

    @app.get("/api/alerts")
    def api_alerts(request: Request):
        st: DashboardState = request.app.state.authwatch
        return JSONResponse({**st.alerts.describe(), "alerts": st.alerts.history()})

    @app.get("/api/health")
    def health(request: Request):
        return JSONResponse({"status": "ok"})

    @app.post("/reload")
    def reload(request: Request):
        request.app.state.authwatch.reload()
        return RedirectResponse("/", status_code=303)

    return app


def create_configured_app() -> FastAPI:
    """App factory for ``uvicorn ... --factory``: sets up logging first, then builds the app."""
    configure_logging()
    return create_app()


def main() -> int:
    import uvicorn

    try:
        configure_logging()
        settings = ServerSettings.from_env()
        app = create_app()
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not settings.is_loopback:
        log.warning("listening on %s: AuthWatch has no login, so anyone who can reach this address "
                    "can see the dashboard. Use 127.0.0.1 unless you know what you are doing.", settings.host)
    log.info("dashboard at http://%s:%d  (Ctrl+C to stop)", settings.host, settings.port)
    uvicorn.run(app, host=settings.host, port=settings.port, log_config=None, access_log=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
