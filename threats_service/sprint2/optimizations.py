"""Sprint II performance optimisations for the Threat Intelligence service.

Author: Serena Stephan

The Sprint I files (threats_service/app.py, models.py) are not modified.
install() switches the running app to the optimised code paths below; the
Sprint II entry point (serve.py) calls it, and the profiling scripts call it
for the "after" measurements. uninstall() restores the Sprint I behaviour.

Three optimisations, each justified by the Sprint I profiles
(cProfile + line_profiler, see the report):

  O1  Connection reuse. Sprint I opens and closes a new SQLite connection for
      every model call. On the shared WAL-mode database the close of the last
      connection checkpoints the WAL file, so conn.close() alone was 54% of
      get_by_id/find_duplicate and 13.3 s of a 31.2 s workload. A connection
      is now kept per thread and process (and per database path), so each
      gunicorn worker opens it once.
  O2  No redundant duplicate pre-check on POST /threats. Sprint I runs
      find_duplicate() before every insert although the table already has
      UNIQUE(threat_type, threat_value) and the route already handles
      sqlite3.IntegrityError. The insert is now attempted directly; the
      existing row is looked up only in the (rare) duplicate case, so the
      409 message still contains the existing ID.
  O3  One round trip per write. Sprint I's create()/update() commit, close,
      and then call get_by_id() which opens another connection to read the
      row back. INSERT/UPDATE ... RETURNING * now returns the stored row in
      the same statement.
"""
import os
import sqlite3
import threading

from flask import jsonify, request

import common.db as shared_db
from common.auth import ADMIN, roles_required
from threats_service import models as base

_local = threading.local()


def connection():
    """O1: one long-lived connection per (process, thread, database path)."""
    key = (os.getpid(), shared_db.DB_PATH)
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "key", None) != key:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        conn = shared_db.get_connection()
        _local.conn, _local.key = conn, key
    return conn


def close_connection():
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
        _local.conn = None


def _one(sql, params=()):
    row = connection().execute(sql, params).fetchone()
    return dict(row) if row else None


class OptimizedThreatModel:
    """Same interface and results as threats_service.models.ThreatModel."""

    @staticmethod
    def create(threat_type, threat_value, description, severity, source):
        conn = connection()
        with conn:  # commits, or rolls back on error (e.g. IntegrityError)
            rows = conn.execute(
                "INSERT INTO threats (threat_type, threat_value, description, "
                "severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?) RETURNING *",
                (threat_type, threat_value, description, severity, source,
                 base.now())).fetchall()                                  # O3
        return dict(rows[0])

    @staticmethod
    def get_by_id(threat_id):
        return _one("SELECT * FROM threats WHERE id = ?", (threat_id,))

    @staticmethod
    def find_duplicate(threat_type, threat_value):
        return _one("SELECT * FROM threats WHERE threat_type = ? AND threat_value = ?",
                    (threat_type, threat_value))

    @staticmethod
    def get_all():
        rows = connection().execute("SELECT * FROM threats ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def search(threat_type=None, value=None, severity=None, source=None):
        query = "SELECT * FROM threats WHERE 1=1"
        params = []
        if threat_type:
            query += " AND threat_type = ?"
            params.append(threat_type)
        if value:
            query += " AND LOWER(threat_value) LIKE LOWER(?) ESCAPE '\\'"
            params.append(base.like_pattern(value))
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if source:
            query += " AND LOWER(source) LIKE LOWER(?) ESCAPE '\\'"
            params.append(base.like_pattern(source))
        rows = connection().execute(query + " ORDER BY id", params).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def update(threat_id, fields):
        columns = [c for c in base.UPDATABLE if c in fields]   # whitelist, as in Sprint I
        if not columns:
            return OptimizedThreatModel.get_by_id(threat_id)
        sets = ", ".join(f"{c} = ?" for c in columns)
        conn = connection()
        with conn:
            rows = conn.execute(f"UPDATE threats SET {sets} WHERE id = ? RETURNING *",
                                [fields[c] for c in columns] + [threat_id]).fetchall()  # O3
        return dict(rows[0]) if rows else None

    @staticmethod
    def delete(threat_id):
        conn = connection()
        with conn:
            conn.execute("DELETE FROM threats WHERE id = ?", (threat_id,))


def _optimized_add_threat():
    """POST /threats with the same validation and responses as Sprint I (O2)."""
    import threats_service.app as sprint1
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return sprint1.error("Request body must be a non-empty JSON object", 400)
    required = ["threat_type", "threat_value", "description", "severity", "source"]
    missing = [f for f in required
               if data.get(f) is None or str(data.get(f)).strip() == ""]
    if missing:
        return sprint1.error(f"Missing required fields: {', '.join(missing)}", 400)
    not_text = [f for f in required if not isinstance(data[f], str)]
    if not_text:
        return sprint1.error(f"These fields must be text: {', '.join(not_text)}", 400)
    threat_type = base.match_choice(data["threat_type"], base.TYPES)
    if not threat_type:
        return sprint1.error(f"Invalid threat type. Allowed: {', '.join(base.TYPES)}", 400)
    severity = base.match_choice(data["severity"], base.SEVERITIES)
    if not severity:
        return sprint1.error(f"Invalid severity. Allowed: {', '.join(base.SEVERITIES)}", 400)
    value, problem = base.clean_value(threat_type, data["threat_value"])
    if problem:
        return sprint1.error(problem, 400)
    try:
        threat = OptimizedThreatModel.create(threat_type, value, data["description"].strip(),
                                             severity, data["source"].strip())
    except sqlite3.IntegrityError:                     # UNIQUE(threat_type, threat_value)
        existing = OptimizedThreatModel.find_duplicate(threat_type, value)
        if existing:
            return sprint1.error(f"This threat indicator already exists (ID {existing['id']})", 409)
        return sprint1.error("This threat indicator already exists", 409)
    sprint1.audit("THREAT_CREATED",
                  f"Threat {threat['id']} ({threat_type}: {value}, {severity}) added")
    return jsonify({"status": "success", "message": "Threat indicator added",
                    "threat": threat}), 201


_saved = {}


def install(app_module):
    """Switch the Sprint I app to the optimised model and POST route."""
    if app_module.app.config.get("THREATS_OPTIMIZED"):
        return
    _saved["model"] = app_module.ThreatModel
    _saved["add_threat"] = app_module.app.view_functions["add_threat"]
    app_module.ThreatModel = OptimizedThreatModel     # routes resolve this name at call time
    app_module.app.view_functions["add_threat"] = roles_required(ADMIN)(_optimized_add_threat)
    app_module.app.config["THREATS_OPTIMIZED"] = True


def uninstall(app_module):
    """Restore the Sprint I code paths (used by tests and profiling)."""
    if not app_module.app.config.get("THREATS_OPTIMIZED"):
        return
    app_module.ThreatModel = _saved["model"]
    app_module.app.view_functions["add_threat"] = _saved["add_threat"]
    app_module.app.config["THREATS_OPTIMIZED"] = False
    close_connection()
