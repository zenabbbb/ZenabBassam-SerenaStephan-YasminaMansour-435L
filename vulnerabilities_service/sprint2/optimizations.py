"""Three optimizations that can be switched on and off for before/after runs.

Author: Yasmina Mansour

1. Indexed lookups: asset by name or id, vulnerabilities by severity/status.
2. List and search let SQLite build the JSON (no per-record objects).
3. Audit events are delivered by a background thread.
"""
import logging
import queue
import sqlite3
import threading

from flask import Response, jsonify, request

import common.auth
import common.db
from vulnerabilities_service.models import (SEVERITIES, STATUS_FLOW,
                                            VulnerabilityModel, match_choice)
from vulnerabilities_service.sprint2.base import sprint1

LOG = logging.getLogger("vulnerabilities.sprint2")
MAX_ID = 2**63 - 1
_ORIGINAL_LOG_EVENT = common.auth.log_event
_ORIGINAL_VIEWS = {name: sprint1.app.view_functions[name] for name in
                   ("get_vulnerabilities", "search_vulnerabilities")}
_ORIGINAL_FIND_ASSET = VulnerabilityModel.__dict__["find_asset_id"]
INDEXES = {"idx_assets_name": "assets(name)",
           "idx_vuln_severity_status": "vulnerabilities(severity, status)"}
COLUMNS = ("affected_asset", "asset_id", "created_at", "cve_id", "cvss_score",
           "description", "discovery_source", "id", "resolved_at",
           "severity", "status", "title")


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


def asset_id_value(text):
    """The id a text can match exactly ('7', not '07'), else None."""
    if text.isascii() and text.isdigit() and str(int(text)) == text \
            and int(text) <= MAX_ID:
        return int(text)
    return None


def find_asset_id_indexed(affected_asset):
    """Same result as Sprint I (lowest matching id) using two indexes."""
    conn = common.db.get_connection()
    try:
        return conn.execute(
            "SELECT MIN(id) FROM (SELECT id FROM assets WHERE name = ? "
            "UNION ALL SELECT id FROM assets WHERE id = ?)",
            (affected_asset, asset_id_value(affected_asset))).fetchone()[0]
    finally:
        conn.close()


def vulnerabilities_json(cve=None, severity=None, asset=None, status=None):
    """Return (count, JSON array text) built by SQLite, ordered by id.

    Applies the same filters as Sprint I VulnerabilityModel.search.
    """
    clauses, params = ["1=1"], []
    for clause, value, like in (("cve_id LIKE ?", cve, True),
                                ("severity = ?", severity, False),
                                ("affected_asset LIKE ?", asset, True),
                                ("status = ?", status, False)):
        if value:
            clauses.append(clause)
            params.append(f"%{value}%" if like else value)
    pairs = ", ".join(f"'{c}', {c}" for c in COLUMNS)
    conn = common.db.get_connection()
    try:
        row = conn.execute(
            f"SELECT COUNT(*), json_group_array(json_object({pairs})) "
            "FROM (SELECT * FROM vulnerabilities WHERE "
            f"{' AND '.join(clauses)} ORDER BY id)", params).fetchone()
        return row[0], row[1]
    finally:
        conn.close()


def json_list(count, vulnerabilities):
    """Wrap the array in the same body as Sprint I."""
    body = '{"count":%d,"status":"success","vulnerabilities":%s}' % (
        count, vulnerabilities)
    return Response(body, mimetype="application/json")


@common.auth.roles_required(common.auth.ADMIN, common.auth.ANALYST,
                            common.auth.AUDITOR)
def optimized_get_vulnerabilities():
    """GET /vulnerabilities. Route owner: Yasmina Mansour."""
    return json_list(*vulnerabilities_json())


@common.auth.roles_required(common.auth.ADMIN, common.auth.ANALYST,
                            common.auth.AUDITOR)
def optimized_search_vulnerabilities():
    """GET /vulnerabilities/search. Route owner: Yasmina Mansour."""
    filters = {name: request.args.get(name, "").strip()
               for name in ("cve", "severity", "asset", "status")}
    for name, choices in (("severity", SEVERITIES), ("status", STATUS_FLOW)):
        if filters[name]:
            filters[name] = match_choice(filters[name], choices)
            if not filters[name]:
                return jsonify({"status": "error", "message":
                                f"Invalid {name}. Allowed: "
                                f"{', '.join(choices)}"}), 400
    return json_list(*vulnerabilities_json(**filters))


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
    VulnerabilityModel.find_asset_id = (
        staticmethod(find_asset_id_indexed) if enabled
        else _ORIGINAL_FIND_ASSET)
    send = dispatcher.submit if enabled else _ORIGINAL_LOG_EVENT
    common.auth.log_event = send
    sprint1.log_event = send
    views = sprint1.app.view_functions
    if enabled:
        views["get_vulnerabilities"] = optimized_get_vulnerabilities
        views["search_vulnerabilities"] = optimized_search_vulnerabilities
    else:
        views.update(_ORIGINAL_VIEWS)
