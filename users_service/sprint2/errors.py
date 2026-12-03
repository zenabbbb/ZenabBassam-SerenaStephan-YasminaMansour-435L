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

LOG = logging.getLogger("users.sprint2")
TEXT_FIELDS = ("full_name", "username", "email", "password", "department",
               "role", "status")


def error_response(message, code, **extra):
    """Same error body shape as Sprint I."""
    return jsonify({"status": "error", "message": message, **extra}), code


def _may_update():
    """True if the request carries a valid token allowed to call PUT."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    try:
        claims = jwt.decode(header[7:], common.auth.SECRET_KEY,
                            algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return False
    return claims.get("role") in (common.auth.ADMIN, common.auth.USER)


def validate_body():
    """Reject malformed bodies with 400 before they reach a route."""
    if request.endpoint not in ("register", "login", "update_user"):
        return None
    if request.endpoint == "update_user" and not _may_update():
        return None  # let the route answer 401 or 403 first
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("Request body must be a valid JSON object", 400)
    wrong = [f for f in TEXT_FIELDS if f in data and not isinstance(data[f], str)]
    if wrong:
        return error_response(f"These fields must be text: {', '.join(wrong)}",
                              400)
    if request.endpoint == "login":
        missing = [f for f in ("username", "password")
                   if not data.get(f, "").strip()]
        if missing:
            return error_response(
                f"Missing required fields: {', '.join(missing)}", 400)
    return None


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
