"""Three optimizations that can be switched on and off for before/after runs.

Author: Yasmina Mansour

1. Indexed lookups: notifications by user, and by severity/status.
2. A user's list and the search let SQLite build the JSON.
3. Audit events are delivered by a background thread.
"""
import logging
import queue
import sqlite3
import threading

from flask import Response, g, jsonify, request

import common.auth
import common.db
from notifications_service.models import (SEVERITIES, STATUSES, TYPES,
                                          match_choice)
from notifications_service.sprint2.base import sprint1

LOG = logging.getLogger("notifications.sprint2")
_ORIGINAL_LOG_EVENT = common.auth.log_event
_ORIGINAL_VIEWS = {name: sprint1.app.view_functions[name] for name in
                   ("get_user_notifications", "search_notifications")}
INDEXES = {"idx_notifications_user": "notifications(user_id)",
           "idx_notifications_severity_status":
               "notifications(severity, status)"}
COLUMNS = ("created_at", "id", "message", "notification_type", "read_at",
           "severity", "status", "title", "user_id")


class AuditDispatcher:
    """Deliver audit events from a bounded queue on one worker thread."""

    def __init__(self, maxsize=1000):
        self._queue = queue.Queue(maxsize)
        self._thread = None
        self._lock = threading.Lock()

    def submit(self, *args, **kwargs):
        """Queue an event; drop it with a warning if the queue is full."""
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, daemon=True)
                self._thread.start()
        try:
            self._queue.put_nowait((args, kwargs))
        except queue.Full:
            LOG.warning("Audit queue full, event dropped")

    def flush(self):
        """Block until every queued event has been processed."""
        self._queue.join()

    def _run(self):
        while True:
            args, kwargs = self._queue.get()
            try:
                _ORIGINAL_LOG_EVENT(*args, **kwargs)
            except Exception:  # the worker must survive any failure
                LOG.exception("Audit delivery failed")
            finally:
                self._queue.task_done()


dispatcher = AuditDispatcher()


def notifications_json(user_id=None, notification_type=None, severity=None,
                       status=None):
    """Return (count, JSON array text) built by SQLite, ordered by id.

    Applies the same filters as Sprint I NotificationModel.search.
    """
    clauses, params = ["1=1"], []
    for column, value in (("user_id", user_id),
                          ("notification_type", notification_type),
                          ("severity", severity), ("status", status)):
        if value is not None and value != "":
            clauses.append(f"{column} = ?")
            params.append(value)
    pairs = ", ".join(f"'{c}', {c}" for c in COLUMNS)
    conn = common.db.get_connection()
    try:
        row = conn.execute(
            f"SELECT COUNT(*), json_group_array(json_object({pairs})) "
            "FROM (SELECT * FROM notifications WHERE "
            f"{' AND '.join(clauses)} ORDER BY id)", params).fetchone()
        return row[0], row[1]
    finally:
        conn.close()


def error(message, code):
    """Same error body as Sprint I."""
    return jsonify({"status": "error", "message": message}), code


@common.auth.roles_required(common.auth.ADMIN, common.auth.ANALYST,
                            common.auth.USER, common.auth.AUDITOR)
def optimized_get_user_notifications(user_id):
    """GET /notifications/user/<id>. Route owner: Yasmina Mansour."""
    denied = sprint1.deny_other_user(user_id)
    if denied:
        return denied
    count, notifications = notifications_json(user_id=user_id)
    body = '{"count":%d,"notifications":%s,"status":"success",' \
           '"user_id":%d}' % (count, notifications, user_id)
    return Response(body, mimetype="application/json")


@common.auth.roles_required(common.auth.ADMIN, common.auth.ANALYST,
                            common.auth.AUDITOR)
def optimized_search_notifications():
    """GET /notifications/search. Route owner: Yasmina Mansour."""
    user = request.args.get("user")
    user_id = None
    if user not in (None, ""):
        if not user.isdigit():
            return error("user must be a numeric user ID", 400)
        user_id = int(user)
    filters = {}
    for name, key, choices in (("type", "notification_type", TYPES),
                               ("severity", "severity", SEVERITIES),
                               ("status", "status", STATUSES)):
        value = request.args.get(name)
        if value:
            value = match_choice(value, choices)
            if not value:
                return error(f"{name} must be one of: {', '.join(choices)}",
                             400)
        filters[key] = value
    # analysts can only search their own notifications
    if g.user["role"] == common.auth.ANALYST:
        user_id = g.user["user_id"]
    count, notifications = notifications_json(user_id=user_id, **filters)
    body = '{"count":%d,"notifications":%s,"status":"success"}' % (
        count, notifications)
    return Response(body, mimetype="application/json")


def set_indexes(enabled):
    """Create or drop the indexes so before and after runs are fair."""
    try:
        conn = common.db.get_connection()
        try:
            for name, target in INDEXES.items():
                conn.execute(
                    f"CREATE INDEX IF NOT EXISTS {name} ON {target}"
                    if enabled else f"DROP INDEX IF EXISTS {name}")
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        LOG.error("Indexes not updated: %s", exc)


def apply(enabled):
    """Switch the optimizations on, or restore the Sprint I behaviour."""
    set_indexes(enabled)
    send = dispatcher.submit if enabled else _ORIGINAL_LOG_EVENT
    common.auth.log_event = send
    sprint1.log_event = send
    views = sprint1.app.view_functions
    if enabled:
        views["get_user_notifications"] = optimized_get_user_notifications
        views["search_notifications"] = optimized_search_notifications
    else:
        views.update(_ORIGINAL_VIEWS)
