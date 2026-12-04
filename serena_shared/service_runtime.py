"""Runtime configuration and consistent error handling for deployed services.

Author: Serena Stephan (Sprint II). Used by the Threats, Playbooks and
Reports services; Sprint I modules (common/) are not modified.

Sprint I keeps the JWT secret, the internal service key, the Audit URL and
the database path as constants in common/auth.py and common/db.py. For
deployment these values must come from the environment instead of the
image, so configure_from_env() injects them into those modules at start-up
(their functions read the module globals at call time).

register_error_handlers() gives a service one consistent JSON error format
for errors raised outside the route code:
  404/405 etc.  unknown route or wrong method          -> JSON instead of HTML
  503           sqlite3.OperationalError (database locked/unavailable)
  500           any other unexpected exception: generic message + incident
                id; the traceback is only written to the server log.
"""
import os
import sqlite3
import sys
import uuid

from flask import jsonify
from werkzeug.exceptions import HTTPException

import common.auth as auth
import common.db as db

REQUIRED_SECRETS = ("JWT_SECRET", "SERVICE_KEY")


def configure_from_env(service_name):
    """Load secrets and settings from environment variables.

    Exits with a clear message (and no secret values) if a required
    variable is missing, so a misconfigured container fails fast.
    """
    missing = [name for name in REQUIRED_SECRETS if not os.environ.get(name)]
    if missing:
        sys.stderr.write(f"[{service_name}] FATAL: missing required environment "
                         f"variable(s): {', '.join(missing)}. Refusing to start.\n")
        sys.exit(78)  # EX_CONFIG
    auth.SECRET_KEY = os.environ["JWT_SECRET"]
    auth.SERVICE_KEY = os.environ["SERVICE_KEY"]
    auth.AUDIT_URL = os.environ.get("AUDIT_URL", auth.AUDIT_URL)
    db_path = os.environ.get("DB_PATH")
    if db_path:
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        db.DB_PATH = db_path
    sys.stderr.write(f"[{service_name}] configuration loaded from environment: "
                     f"JWT_SECRET=<{len(auth.SECRET_KEY)} chars> SERVICE_KEY=<set> "
                     f"AUDIT_URL={auth.AUDIT_URL} DB_PATH={db.DB_PATH}\n")


def error_response(message, code, **extra):
    """The single JSON error shape used by all of Serena's services."""
    body = {"status": "error", "message": message}
    body.update(extra)
    return jsonify(body), code


def register_error_handlers(app, service_name):
    """Attach JSON error handlers that never expose internal details.
    Idempotent: Flask accepts handlers only before the first request."""
    app.config["PROPAGATE_EXCEPTIONS"] = False
    if app.config.get("SERENA_ERROR_HANDLERS"):
        return app
    app.config["SERENA_ERROR_HANDLERS"] = True

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return error_response(exc.description or exc.name, exc.code)

    @app.errorhandler(sqlite3.OperationalError)
    def database_unavailable(exc):
        incident = uuid.uuid4().hex[:12]
        app.logger.error("[%s] 503 incident %s: database unavailable: %s",
                         service_name, incident, exc)
        response, code = error_response(
            "Service temporarily unavailable: the database cannot process requests "
            "right now. Please retry later.", 503, incident_id=incident)
        response.headers["Retry-After"] = "5"
        return response, code

    @app.errorhandler(Exception)
    def unexpected_error(exc):
        if isinstance(exc, HTTPException):
            return http_error(exc)
        return internal_error_response(app, service_name, exc)

    return app


def internal_error_response(app, service_name, exc):
    """Generic 500: incident id for the client, traceback only in the server log."""
    incident = uuid.uuid4().hex[:12]
    app.logger.error("[%s] 500 incident %s: unhandled %s", service_name, incident,
                     type(exc).__name__, exc_info=(type(exc), exc, exc.__traceback__))
    return error_response("An unexpected internal error occurred. The incident has "
                          "been logged; quote the incident_id when reporting it.",
                          500, incident_id=incident)
