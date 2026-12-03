"""Consistent JSON error handling (400, 404, 405, 500, 503).

Author: Zenab Bassam
"""
import logging
import sqlite3
import uuid

import jwt
from flask import jsonify, request
from werkzeug.exceptions import HTTPException

import common.auth

LOG = logging.getLogger("assets.sprint2")
TEXT_FIELDS = ("name", "asset_type", "ip_address", "department",
               "criticality", "status")
OPTIONAL_TEXT_FIELDS = ("operating_system", "location")
MAX_ID = 2**63 - 1  # largest integer SQLite can store


def error_response(message, code, **extra):
    """Same error body shape as Sprint I."""
    return jsonify({"status": "error", "message": message, **extra}), code


def _is_admin():
    """True if the request carries a valid administrator token."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    try:
        claims = jwt.decode(header[7:], common.auth.SECRET_KEY,
                            algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return False
    return claims.get("role") == common.auth.ADMIN


def valid_id(value):
    """True for a positive integer, or text made only of digits."""
    if isinstance(value, bool):
        return False
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    return isinstance(value, int) and 0 < value <= MAX_ID


def body_problem(data):
    """Return why an asset body is malformed, or None."""
    if not isinstance(data, dict):
        return "Request body must be a valid JSON object"
    wrong = [f for f in TEXT_FIELDS
             if f in data and not isinstance(data[f], str)]
    wrong += [f for f in OPTIONAL_TEXT_FIELDS
              if data.get(f) is not None and not isinstance(data[f], str)]
    if wrong:
        return f"These fields must be text: {', '.join(wrong)}"
    if "owner_id" in data and not valid_id(data["owner_id"]):
        return "owner_id must be a positive whole number"
    if request.method == "PUT" and "department" in data \
            and not data["department"].strip():
        return "Department cannot be empty"
    return None


def validate_body():
    """Reject malformed bodies with 400 before they reach a route."""
    if request.endpoint not in ("add_asset", "update_asset"):
        return None
    if not _is_admin():
        return None  # let the route answer 401 or 403 first
    problem = body_problem(request.get_json(silent=True))
    return error_response(problem, 400) if problem else None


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
    app.before_request(validate_body)
    app.register_error_handler(sqlite3.OperationalError, handle_database_error)
    app.register_error_handler(sqlite3.DatabaseError, handle_database_error)
    app.register_error_handler(HTTPException, handle_http_error)
    app.register_error_handler(Exception, handle_unexpected_error)
