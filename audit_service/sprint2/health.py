"""Health (liveness) and readiness endpoints, used by Docker.

Author: Zenab Bassam
"""
import sqlite3

from flask import jsonify

import common.db


def database_ok():
    """True if the logs table can be read."""
    try:
        conn = common.db.get_connection()
        try:
            conn.execute("SELECT 1 FROM logs LIMIT 1").fetchall()
        finally:
            conn.close()
        return True
    except sqlite3.Error:
        return False


def health():
    """Liveness: the process answers. Route owner: Zenab Bassam."""
    return jsonify({"status": "alive", "service": "audit"}), 200


def ready():
    """Readiness: the database, the only dependency. Owner: Zenab Bassam."""
    database = database_ok()
    body = {"status": "ready" if database else "unready",
            "checks": {"database": "up" if database else "down"}}
    return jsonify(body), 200 if database else 503


def register(app):
    """Add the two routes."""
    app.add_url_rule("/health", "health", health)
    app.add_url_rule("/ready", "ready", ready)
