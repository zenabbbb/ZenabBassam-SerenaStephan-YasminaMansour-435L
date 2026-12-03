"""Consistent JSON error handling (400, 404, 405, 500, 503).

Author: Zenab Bassam
"""
import datetime
import logging
import sqlite3
import uuid

import jwt
from flask import jsonify, request
from werkzeug.exceptions import HTTPException

import audit_service.app as sprint1
import common.auth

LOG = logging.getLogger("audit.sprint2")
TEXT_FIELDS = ("action", "description", "severity", "service")
MAX_ID = 2**63 - 1  # largest integer SQLite can store


def error_response(message, code, **extra):
    """Same error body shape as Sprint I."""
    return jsonify({"status": "error", "message": message, **extra}), code


def _role():
    """Role of a valid bearer token, or None."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        claims = jwt.decode(header[7:], common.auth.SECRET_KEY,
                            algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None
    return claims.get("role")


def valid_id(value):
    """True for a positive whole number SQLite can store."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 < value <= MAX_ID)


def body_problem(data):
    """Return why a log body is malformed, or None."""
    if not isinstance(data, dict):
        return "Request body must be a valid JSON object"
    wrong = [f for f in TEXT_FIELDS
             if f in data and not isinstance(data[f], str)]
    if data.get("username") is not None \
            and not isinstance(data["username"], str):
        wrong.append("username")
    if wrong:
        return f"These fields must be text: {', '.join(wrong)}"
    if data.get("user_id") is not None and not valid_id(data["user_id"]):
        return "user_id must be a positive whole number"
    return None


def valid_date(text):
    """True for a real date written as YYYY-MM-DD."""
    try:
        return datetime.date.fromisoformat(text).isoformat() == text
    except ValueError:
        return False


def validate_request():
    """Reject malformed input with 400, after authentication would pass."""
    endpoint = request.endpoint
    if endpoint == "search_logs":
        date = request.args.get("date")
        allowed = (common.auth.ADMIN, common.auth.AUDITOR,
                   common.auth.ANALYST)
        if date and _role() in allowed and not valid_date(date):
            return error_response("date must be written as YYYY-MM-DD", 400)
        return None
    if endpoint == "create_log":
        if _role() != common.auth.ADMIN:
            return None  # let the route answer 401 or 403
    elif endpoint == "create_internal_log":
        if request.headers.get("X-Service-Key") != sprint1.SERVICE_KEY:
            return None  # let the route answer 401
    else:
        return None
    problem = body_problem(request.get_json(silent=True))
    return error_response(problem, 400) if problem else None


def handle_integrity_error(exc):
    """A log can only point to a user that exists."""
    LOG.warning("Rejected log: %s", exc)
    return error_response("User not found", 404)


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
    app.register_error_handler(sqlite3.IntegrityError, handle_integrity_error)
    app.register_error_handler(sqlite3.OperationalError, handle_database_error)
    app.register_error_handler(sqlite3.DatabaseError, handle_database_error)
    app.register_error_handler(HTTPException, handle_http_error)
    app.register_error_handler(Exception, handle_unexpected_error)
