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
from common.auth import ADMIN, ANALYST, AUDITOR

LOG = logging.getLogger("vulnerabilities.sprint2")
MAX_ID = 2**63 - 1  # largest integer SQLite can store
# who may use each route that takes input (mirrors the Sprint I decorators)
ALLOWED = {
    "add_vulnerability": (ADMIN,),
    "get_vulnerability": (ADMIN, ANALYST, AUDITOR),
    "update_vulnerability": (ADMIN, ANALYST),
    "delete_vulnerability": (ADMIN,),
}
TEXT_FIELDS = {
    "add_vulnerability": ("title", "description", "cve_id", "severity",
                          "discovery_source"),
    "update_vulnerability": ("description", "severity", "status",
                             "resolved_at"),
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
    if endpoint == "add_vulnerability" and (
            isinstance(asset, bool) or not isinstance(asset, (str, int))):
        return "affected_asset must be an asset name or id"
    score = data.get("cvss_score")
    # an enormous integer cannot be converted to a float
    if isinstance(score, int) and abs(score) > 10:
        return "Invalid CVSS score. It must be a number between 0 and 10"
    return None


def validate_request():
    """Reject bad input before it reaches a Sprint I route.

    Only for callers who are allowed to use the route, so that 401 and 403
    are still answered first.
    """
    allowed = ALLOWED.get(request.endpoint)
    if not allowed or role_of_request() not in allowed:
        return None
    if (request.view_args or {}).get("vuln_id", 0) > MAX_ID:
        return error_response("Vulnerability not found", 404)
    if request.method not in ("POST", "PUT"):
        return None
    problem = body_problem(request.endpoint, request.get_json(silent=True))
    return error_response(problem, 400) if problem else None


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
    app.register_error_handler(sqlite3.IntegrityError,
                               handle_missing_reference)
    app.register_error_handler(sqlite3.DatabaseError, handle_database_error)
    app.register_error_handler(HTTPException, handle_http_error)
    app.register_error_handler(Exception, handle_unexpected_error)
