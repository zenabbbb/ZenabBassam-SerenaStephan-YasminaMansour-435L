"""Three optimizations that can be switched on and off for before/after runs.

Author: Zenab Bassam

1. Each worker thread reuses one database connection.
2. GET /logs lets SQLite build the JSON, so no per-log Python objects.
3. The service records its own 403 events directly, not over HTTP to itself.
"""
import logging
import sqlite3
import threading

from flask import Response

import audit_service.app as sprint1
import audit_service.models as models
import common.auth
import common.db

LOG = logging.getLogger("audit.sprint2")
_ORIGINAL_LOG_EVENT = common.auth.log_event
_ORIGINAL_LIST_VIEW = sprint1.app.view_functions["get_all_logs"]
COLUMNS = ("action", "description", "id", "service", "severity",
           "timestamp", "user_id", "username")


class ReusableConnection(sqlite3.Connection):
    """A connection whose close() keeps it open for the next caller."""

    def close(self):
        """Discard anything not committed, as a real close would."""
        if self.in_transaction:
            self.rollback()


_local = threading.local()


def get_reused_connection():
    """Return this thread's connection to the current database."""
    path = common.db.DB_PATH
    if getattr(_local, "path", None) != path:
        conn = sqlite3.connect(path, timeout=10, factory=ReusableConnection)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        _local.conn, _local.path = conn, path
    _local.conn.close()  # drop a transaction left by a failed request
    return _local.conn


def release(_error=None):
    """After each request, never leave a transaction (and its lock) open."""
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()


def log_event_directly(user_id, username, action, description,
                       severity="Information", service="Users"):
    """Same arguments as common.auth.log_event, written to our own table.

    Like the original, it never raises: a failed log must not change the
    answer to the request.
    """
    try:
        models.LogModel.create(user_id, username, action, description,
                               severity, service)
    except sqlite3.Error as exc:
        LOG.warning("Audit event not recorded: %s", exc)


def list_logs_json():
    """Return (count, JSON array text) built by SQLite, newest first."""
    pairs = ", ".join(f"'{c}', {c}" for c in COLUMNS)
    conn = models.get_connection()
    try:
        row = conn.execute(
            f"SELECT COUNT(*), json_group_array(json_object({pairs})) "
            "FROM (SELECT * FROM logs ORDER BY id DESC)").fetchone()
        return row[0], row[1]
    finally:
        conn.close()


@common.auth.roles_required(common.auth.ADMIN, common.auth.AUDITOR)
def optimized_get_all_logs():
    """GET /logs. Route owner: Zenab Bassam."""
    count, logs = list_logs_json()
    body = '{"count":%d,"logs":%s,"status":"success"}' % (count, logs)
    return Response(body, mimetype="application/json")


def apply(enabled):
    """Switch the optimizations on, or restore the Sprint I behaviour."""
    models.get_connection = (get_reused_connection if enabled
                             else common.db.get_connection)
    common.auth.log_event = (log_event_directly if enabled
                             else _ORIGINAL_LOG_EVENT)
    sprint1.app.view_functions["get_all_logs"] = (
        optimized_get_all_logs if enabled else _ORIGINAL_LIST_VIEW)
