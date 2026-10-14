"""Shared authentication and role-based access control (RBAC) helpers.

Used by every service so the JWT check and role rules are written once.
Author: Zenab Bassam
"""
import datetime
from functools import wraps

import jwt
import requests
from flask import g, jsonify, request

SECRET_KEY = "change-this-shared-secret"   # same value in every service
SERVICE_KEY = "change-this-internal-key"   # lets services write to Audit
AUDIT_URL = "http://localhost:5003"

ADMIN = "Security Administrator"
ANALYST = "Security Analyst"
USER = "Regular User"
AUDITOR = "Auditor"
ROLES = [ADMIN, ANALYST, USER, AUDITOR]


def create_token(user_id, username, role):
    """Create a signed JWT valid for 2 hours.

    Args:
        user_id (int): The user's id.
        username (str): The user's username.
        role (str): One of ROLES.

    Returns:
        str: The encoded token.
    """
    payload = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "exp": datetime.datetime.now(datetime.timezone.utc)
        + datetime.timedelta(hours=2),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def log_event(username, role, action, endpoint, status):
    """Send an event to the Audit service. Never raises if Audit is down."""
    try:
        requests.post(
            f"{AUDIT_URL}/logs/internal",
            json={"username": username, "role": role, "action": action,
                  "endpoint": endpoint, "status": status},
            headers={"X-Service-Key": SERVICE_KEY},
            timeout=2,
        )
    except requests.RequestException:
        pass


def roles_required(*allowed_roles):
    """Decorator: authenticate the JWT, then check the role is allowed.

    Returns 401 for a missing/invalid token and 403 for a wrong role.
    Permission violations (403) are logged to the Audit service.
    The decoded user is available as g.user.
    """
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return jsonify({"error": "Missing or invalid token"}), 401
            try:
                g.user = jwt.decode(header[7:], SECRET_KEY,
                                    algorithms=["HS256"])
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid token"}), 401

            if allowed_roles and g.user["role"] not in allowed_roles:
                log_event(g.user["username"], g.user["role"],
                          f"{request.method} {request.path}",
                          request.path, "PERMISSION_DENIED")
                return jsonify({"error": "Forbidden: insufficient "
                                         "permissions"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator