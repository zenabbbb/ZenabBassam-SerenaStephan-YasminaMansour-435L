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

LOG = logging.getLogger("notifications.sprint2")
MAX_ID = 2**63 - 1  # largest integer SQLite can store
EVERYONE = (ADMIN, ANALYST, USER, AUDITOR)
# who may use each route that takes input (mirrors the Sprint I decorators)
ALLOWED = {
    "create_notification": (ADMIN,),
    "get_user_notifications": EVERYONE,
    "get_notification": EVERYONE,
    "mark_notification_read": (ADMIN, ANALYST, USER),
    "search_notifications": (ADMIN, ANALYST, AUDITOR),
    "delete_notification": (ADMIN,),
}
TEXT_FIELDS = ("title", "message", "notification_type", "severity")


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


def body_problem(data):
    """Return why a request body is malformed, or None."""
    if not isinstance(data, dict):
        return "Request body must be a valid JSON object"
    wrong = [f for f in TEXT_FIELDS
             if f in data and not isinstance(data[f], str)]
    if wrong:
        return f"These fields must be text: {', '.join(wrong)}"
    return None


def search_user_problem(user):
    """Return why the ?user= filter cannot be used, or None."""
    if not user or not user.isdigit():
        return None  # Sprint I answers these itself
    if not user.isascii() or int(user) > MAX_ID:
        return "user must be a numeric user ID"
    return None


def validate_request():
    """Reject bad input before it reaches a Sprint I route.

    Only for callers who are allowed to use the route, so that 401 and 403
    are still answered first.
    """
    allowed = ALLOWED.get(request.endpoint)
    role = role_of_request()
    if not allowed or role not in allowed:
        return None
    args = request.view_args or {}
    if args.get("notification_id", 0) > MAX_ID:
        return error_response("Notification not found", 404)
    # analysts and regular users get 403 from the route for another user
    if args.get("user_id", 0) > MAX_ID and role in (ADMIN, AUDITOR):
        return error_response("User not found", 404)
    problem = None
    if request.endpoint == "create_notification":
        problem = body_problem(request.get_json(silent=True))
    elif request.endpoint == "search_notifications":
        problem = search_user_problem(request.args.get("user"))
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
