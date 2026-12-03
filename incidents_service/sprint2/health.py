"""Professional enhancement: health (liveness) and readiness checks.

Author: Yasmina Mansour
"""
import sqlite3

import requests
from flask import jsonify

import common.auth
import common.db
from incidents_service.sprint2.base import sprint1
from incidents_service.sprint2.circuit import breaker


def database_ok():
    """True if the incidents table can be read."""
    try:
        conn = common.db.get_connection()
        try:
            conn.execute("SELECT 1 FROM incidents LIMIT 1").fetchall()
        finally:
            conn.close()
        return True
    except sqlite3.Error:
        return False


def reachable(base_url):
    """True if the service answers at all with a non-server-error status."""
    try:
        return requests.get(f"{base_url}/health",
                            timeout=1).status_code < 500
    except requests.RequestException:
        return False


def health():
    """Liveness: the process answers. Route owner: Yasmina Mansour."""
    return jsonify({"status": "alive", "service": "incidents"}), 200


def ready():
    """Readiness of the dependencies. Route owner: Yasmina Mansour.

    The database is required (503 when down). Users (needed only to assign
    analysts) and Audit are optional: the service reports 'degraded'.
    """
    database = database_ok()
    users = reachable(sprint1.USERS_URL)
    audit = reachable(common.auth.AUDIT_URL)
    state = ("unready" if not database
             else "ready" if users and audit else "degraded")
    body = {"status": state,
            "checks": {"database": "up" if database else "down",
                       "users_service": "up" if users else "down",
                       "audit_service": "up" if audit else "down"},
            "users_circuit": breaker.snapshot()["state"]}
    return jsonify(body), 200 if database else 503


def register(app):
    """Add the two routes."""
    app.add_url_rule("/health", "health", health)
    app.add_url_rule("/ready", "ready", ready)
