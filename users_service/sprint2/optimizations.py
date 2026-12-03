"""Three optimizations that can be switched on and off for before/after runs.

Author: Zenab Bassam

1. Login by email uses indexed lookups instead of loading every user.
2. Audit events are sent by a background thread, not inside the request.
3. GET /users lets SQLite build the JSON, so no per-user Python objects.
"""
import logging
import queue
import threading

from flask import Response, jsonify

import common.auth
import users_service.app as sprint1
from users_service.database import get_connection
from users_service.models import UserModel

LOG = logging.getLogger("users.sprint2")
_ORIGINAL_LOG_EVENT = common.auth.log_event
_ORIGINAL_VIEWS = {name: sprint1.app.view_functions[name]
                   for name in ("login", "get_all_users")}
PUBLIC_COLUMNS = ("created_at", "department", "email", "full_name", "id",
                  "last_login", "role", "status", "username")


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


def find_by_login(login_id):
    """Find a user by username, then by email, using the unique indexes."""
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE username=?",
                           (login_id,)).fetchone()
        if row is None:
            row = conn.execute("SELECT * FROM users WHERE email=?",
                               (login_id,)).fetchone()
        return row
    finally:
        conn.close()


def optimized_login():
    """Same behaviour as Sprint I login. Route owner: Zenab Bassam."""
    data = sprint1.request.get_json(silent=True) or {}
    login_id = str(data.get("username", "")).strip()
    user = find_by_login(login_id)

    if user is None or not UserModel.check_password(user,
                                                    data.get("password", "")):
        sprint1.audit(user["id"] if user else None, login_id or "unknown",
                      "LOGIN_FAILED", f"Failed login attempt for '{login_id}'",
                      "Warning")
        return sprint1.error("Invalid username/email or password", 401)
    if user["status"] != "Active":
        sprint1.audit(user["id"], user["username"], "LOGIN_BLOCKED",
                      f"Login blocked: account is {user['status']}", "Warning")
        return sprint1.error(f"Account is {user['status']}", 403)

    UserModel.touch_login(user["id"])
    sprint1.audit(user["id"], user["username"], "LOGIN_SUCCESS",
                  "User logged in successfully")
    token = sprint1.create_token(user["id"], user["username"], user["role"])
    return jsonify({"status": "success", "message": "Login successful",
                    "token": token, "role": user["role"]}), 200


def list_public_users_json():
    """Return (count, JSON array text) built by SQLite, without hashes."""
    pairs = ", ".join(f"'{c}', {c}" for c in PUBLIC_COLUMNS)
    conn = get_connection()
    try:
        row = conn.execute(f"SELECT COUNT(*), json_group_array("
                           f"json_object({pairs})) FROM users").fetchone()
        return row[0], row[1]
    finally:
        conn.close()


@common.auth.roles_required(common.auth.ADMIN, common.auth.AUDITOR)
def optimized_get_all_users():
    """GET /users. Route owner: Zenab Bassam."""
    count, users = list_public_users_json()
    body = '{"count":%d,"status":"success","users":%s}' % (count, users)
    return Response(body, mimetype="application/json")


def apply(enabled):
    """Switch the optimizations on, or restore the Sprint I behaviour."""
    log_event = dispatcher.submit if enabled else _ORIGINAL_LOG_EVENT
    common.auth.log_event = log_event
    sprint1.log_event = log_event
    views = sprint1.app.view_functions
    if enabled:
        views["login"] = optimized_login
        views["get_all_users"] = optimized_get_all_users
    else:
        views.update(_ORIGINAL_VIEWS)
