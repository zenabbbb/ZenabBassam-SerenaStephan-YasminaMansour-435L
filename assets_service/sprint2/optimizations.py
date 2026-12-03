"""Three optimizations that can be switched on and off for before/after runs.

Author: Zenab Bassam

1. Each worker thread reuses one database connection.
2. GET /assets lets SQLite build the JSON, so no per-asset Python objects.
3. Audit events (403 attempts) are sent by a background thread.
"""
import logging
import queue
import sqlite3
import threading

from flask import Response

import assets_service.app as sprint1
import assets_service.models as models
import common.auth
import common.db

LOG = logging.getLogger("assets.sprint2")
_ORIGINAL_LOG_EVENT = common.auth.log_event
_ORIGINAL_LIST_VIEW = sprint1.app.view_functions["get_all_assets"]
COLUMNS = ("asset_type", "created_at", "criticality", "department", "id",
           "ip_address", "location", "name", "operating_system", "owner",
           "owner_id", "status", "updated_at")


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


def list_assets_json():
    """Return (count, JSON array text) built by SQLite, ordered by id."""
    pairs = ", ".join(f"'{c}', {c}" for c in COLUMNS)
    conn = models.get_connection()
    try:
        row = conn.execute(
            f"SELECT COUNT(*), json_group_array(json_object({pairs})) "
            "FROM (SELECT * FROM assets ORDER BY id)").fetchone()
        return row[0], row[1]
    finally:
        conn.close()


@common.auth.roles_required(common.auth.ADMIN, common.auth.AUDITOR)
def optimized_get_all_assets():
    """GET /assets. Route owner: Zenab Bassam."""
    count, assets = list_assets_json()
    body = '{"assets":%s,"count":%d,"status":"success"}' % (assets, count)
    return Response(body, mimetype="application/json")


def apply(enabled):
    """Switch the optimizations on, or restore the Sprint I behaviour."""
    get_connection = (get_reused_connection if enabled
                      else common.db.get_connection)
    models.get_connection = get_connection
    sprint1.get_connection = get_connection
    common.auth.log_event = (dispatcher.submit if enabled
                             else _ORIGINAL_LOG_EVENT)
    sprint1.app.view_functions["get_all_assets"] = (
        optimized_get_all_assets if enabled else _ORIGINAL_LIST_VIEW)
