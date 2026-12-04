"""Sprint II corrections to the Sprint I Reports service.

Author: Serena Stephan

The Sprint I files (reports_service/app.py, models.py) are not modified.
install() rebinds two module-level names of the Sprint I app, which its
routes look up at call time, and registers one error handler.

C1  Login counts in the activity report.
    Sprint I computes successful_logins = login_attempts - failed_login_attempts,
    where login_attempts counts every LOGIN% audit event. The Users service
    also writes LOGIN_BLOCKED (correct password, but the account is Locked or
    Inactive), so every blocked attempt was reported as a successful login.
    CorrectedReportModel.activity() counts LOGIN_SUCCESS events directly and
    reports blocked attempts in a new field, blocked_login_attempts.

C2  Database errors are classified instead of all being answered with 503.
    Sprint I's run_report() turns every sqlite3.OperationalError into
    "503 ... a required table is missing or the database is busy". That is
    right for a lock, a busy database or a table that its owner service has
    not created yet (retrying later can succeed), but OperationalError is
    also raised for permanent faults such as a stored value that is not
    valid UTF-8 ("Could not decode to UTF-8 column ..."): retrying never
    helps, so that is an internal error (500), logged with an incident id.
"""
import sqlite3
import uuid

from flask import jsonify

from reports_service import models as base
from serena_shared.service_runtime import (error_response, internal_error_response,
                                           register_error_handlers)

SERVICE = "Reports"

# sqlite3.OperationalError messages after which a retry can succeed
TRANSIENT_ERRORS = ("database is locked", "database table is locked",
                    "database is busy", "unable to open database file", "no such table")

_saved = {}


class CorrectedReportModel(base.ReportModel):
    """Sprint I queries, with C1 applied to the activity report."""

    @staticmethod
    def activity():
        return {
            "total_activities": base.scalar("SELECT COUNT(*) FROM logs"),
            "login_attempts": base.scalar(
                "SELECT COUNT(*) FROM logs WHERE action LIKE 'LOGIN%'"),
            "failed_login_attempts": base.scalar(
                "SELECT COUNT(*) FROM logs WHERE action LIKE 'LOGIN%' AND action LIKE '%FAIL%'"),
            "blocked_login_attempts": base.scalar(
                "SELECT COUNT(*) FROM logs WHERE action = 'LOGIN_BLOCKED'"),
            "successful_logins": base.scalar(
                "SELECT COUNT(*) FROM logs WHERE action = 'LOGIN_SUCCESS'"),
            "most_performed_actions": base.rows(
                "SELECT action, COUNT(*) AS count FROM logs "
                "GROUP BY action ORDER BY count DESC, action LIMIT 5"),
            "recent_activities": base.rows(
                "SELECT timestamp, username, action, description, service "
                "FROM logs ORDER BY id DESC LIMIT 5"),
        }


def is_transient(exc):
    """True if the database error is temporary (503), False if it is a fault (500)."""
    message = str(exc).lower()
    return any(marker in message for marker in TRANSIENT_ERRORS)


def database_error_response(app, exc):
    """C2: 503 + Retry-After for temporary database problems, otherwise 500."""
    if not is_transient(exc):
        return internal_error_response(app, SERVICE, exc)
    incident = uuid.uuid4().hex[:12]
    app.logger.error("[%s] 503 incident %s: database unavailable: %s", SERVICE, incident, exc)
    if "no such table" in str(exc).lower():
        message = ("Report data is unavailable: a table this report needs has not been "
                   "created yet by the service that owns it. Please retry later.")
    else:
        message = ("Service temporarily unavailable: the database cannot process requests "
                   "right now (locked or busy). Please retry later.")
    response, code = error_response(message, 503, incident_id=incident)
    response.headers["Retry-After"] = "5"
    return response, code


def make_run_report(reports_app):
    """Sprint I run_report() without its blanket OperationalError -> 503 conversion;
    database errors reach the app's error handler (C2) instead."""
    def run_report(title, builder):
        data = builder()
        reports_app.audit("REPORT_GENERATED", f"{title} report generated")
        return jsonify({"status": "success", "report": title,
                        "generated_at": base.now(), "data": data}), 200
    return run_report


def install(reports_app):
    """Apply C1 and C2 to the Sprint I app module (reports_service.app)."""
    app = reports_app.app
    if not app.config.get("REPORTS_ERROR_CLASSIFIER"):
        register_error_handlers(app, SERVICE)            # JSON 404/405/500 (idempotent)
        app.register_error_handler(sqlite3.OperationalError,
                                   lambda exc: database_error_response(app, exc))
        app.config["REPORTS_ERROR_CLASSIFIER"] = True
    if app.config.get("REPORTS_CORRECTED"):
        return
    _saved.update(model=reports_app.ReportModel, run_report=reports_app.run_report)
    reports_app.ReportModel = CorrectedReportModel
    reports_app.run_report = make_run_report(reports_app)
    app.config["REPORTS_CORRECTED"] = True


def uninstall(reports_app):
    """Restore the Sprint I model and run_report (tests and profiling)."""
    if not reports_app.app.config.get("REPORTS_CORRECTED"):
        return
    reports_app.ReportModel = _saved["model"]
    reports_app.run_report = _saved["run_report"]
    reports_app.app.config["REPORTS_CORRECTED"] = False

