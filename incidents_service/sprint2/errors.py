"""Consistent JSON errors: 400, 404, 405, 500 and 503.

Author: Yasmina Mansour
"""
import logging
import sqlite3
import uuid

import jwt
from flask import jsonify, request
from werkzeug.exceptions import HTTPException

import common.auth
from common.auth import ADMIN, ANALYST, AUDITOR, USER
from incidents_service.sprint2.circuit import breaker

LOG = logging.getLogger("incidents.sprint2")
MAX_ID = 2**63 - 1  # largest integer SQLite can store
# who may use each route that takes input (mirrors the Sprint I decorators)
ALLOWED = {
    "create_incident": (ADMIN, USER),
    "assign_incident": (ADMIN,),
    "update_status": (ADMIN, ANALYST),
    "add_note": (ADMIN, ANALYST),
    "get_incident": (ADMIN, ANALYST, USER, AUDITOR),
}
TEXT_FIELDS = {
    "create_incident": ("title", "description", "category", "severity",
                        "reporter"),
    "update_status": ("status",),
    "add_note": ("content",),
}


def error_response(message, code, **extra):
    """Same error body shape as Sprint I."""
    return jsonify({"status": "error", "message": message, **extra}), code


def role_of_request():
    """Role inside a valid bearer token, or None."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        claims = jwt.decode(header[7:], common.auth.SECRET_KEY,
                            algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None
    return claims.get("role")


def body_problem(endpoint, data):
    """Return why a request body is malformed, or None."""
    if not isinstance(data, dict):
        return "Request body must be a valid JSON object"
    wrong = [f for f in TEXT_FIELDS.get(endpoint, ())
             if f in data and not isinstance(data[f], str)]
    if wrong:
        return f"These fields must be text: {', '.join(wrong)}"
    asset = data.get("affected_asset", "")
    if endpoint == "create_incident" and (
            isinstance(asset, bool) or not isinstance(asset, (str, int))):
        return "affected_asset must be an asset name or id"
    return None


def validate_request():
    """Reject bad input before it reaches a Sprint I route.

    Only for callers who are allowed to use the route, so that 401 and 403
    are still answered first.
    """
    allowed = ALLOWED.get(request.endpoint)
    if not allowed or role_of_request() not in allowed:
        return None
    if (request.view_args or {}).get("incident_id", 0) > MAX_ID:
        return error_response("Incident not found", 404)
    if request.method == "GET":
        return None
    problem = body_problem(request.endpoint, request.get_json(silent=True))
    return error_response(problem, 400) if problem else None


def add_retry_after(response):
    """Tell clients when to retry while the circuit is open."""
    seconds = breaker.retry_after()
    if response.status_code == 503 and request.endpoint == "assign_incident" \
            and seconds:
        response.headers["Retry-After"] = str(seconds)
    return response


def handle_missing_reference(exc):
    """A foreign key points at a record that is not there."""
    LOG.warning("Integrity error: %s", exc)
    return error_response("Referenced record does not exist", 404)


def handle_database_error(exc):
    """The database is a required dependency: report 503, hide details."""
    LOG.error("Database unavailable: %s", exc)
    return error_response("Service temporarily unavailable", 503)


def handle_http_error(exc):
    """Turn Flask's HTML error pages (404, 405, ...) into JSON."""
    return error_response(exc.description, exc.code)


def handle_unexpected_error(exc):
    """Log the details server-side and return only a reference id."""
    reference = uuid.uuid4().hex[:8]
    LOG.error("Unhandled error [%s]", reference, exc_info=exc)
    return error_response("Internal server error", 500, reference=reference)


def register(app):
    """Attach the handlers to the Flask app."""
    app.before_request(validate_request)
    app.after_request(add_retry_after)
    app.register_error_handler(sqlite3.IntegrityError,
                               handle_missing_reference)
    app.register_error_handler(sqlite3.DatabaseError, handle_database_error)
    app.register_error_handler(HTTPException, handle_http_error)
    app.register_error_handler(Exception, handle_unexpected_error)
