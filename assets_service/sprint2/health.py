"""Health (liveness) and readiness endpoints.

Author: Zenab Bassam
"""
import sqlite3

import requests
from flask import jsonify

import common.auth
import common.db


def database_ok():
    """True if the assets table can be read."""
    try:
        conn = common.db.get_connection()
        try:
            conn.execute("SELECT 1 FROM assets LIMIT 1").fetchall()
        finally:
            conn.close()
        return True
    except sqlite3.Error:
        return False


def audit_ok():
    """True if the Audit service answers its health check."""
    try:
        return requests.get(f"{common.auth.AUDIT_URL}/health",
                            timeout=1).status_code == 200
    except requests.RequestException:
        return False


def health():
    """Liveness: the process answers. Route owner: Zenab Bassam."""
    return jsonify({"status": "alive", "service": "assets"}), 200


def ready():
    """Readiness: required dependencies work. Route owner: Zenab Bassam.

    The database is required (503 when down). The Audit service is optional
    because Sprint I keeps serving assets without it ('degraded').
    """
    database, audit = database_ok(), audit_ok()
    state = "unready" if not database else "ready" if audit else "degraded"
    body = {"status": state,
            "checks": {"database": "up" if database else "down",
                       "audit_service": "up" if audit else "down"}}
    return jsonify(body), 200 if database else 503


def register(app):
    """Add the two routes."""
    app.add_url_rule("/health", "health", health)
    app.add_url_rule("/ready", "ready", ready)
