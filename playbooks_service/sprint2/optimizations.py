"""Sprint II performance optimisations for the Playbooks service.

Author: Serena Stephan

The Sprint I files (playbooks_service/app.py, models.py) are not modified.
install() switches the running app to the optimised code paths below; the
Sprint II entry point (serve.py) calls it, and the profiling scripts call it
for the "after" measurements. uninstall() restores the Sprint I behaviour.

Measured on the Sprint I code first (cProfile, workload of 200 playbooks and
2000 actions): 11,168 SQLite connections were opened and Connection.close
alone took 19.3 s of 42.2 s. POST /playbooks/<id>/actions opens 3 to 5
connections per request (get_by_id, next_step, user_exists, step_exists,
add_action) and GET /playbooks/<id> opens 2 (get_by_id, get_actions).

  O1  Connection reuse. One long-lived connection per (process, thread,
      database path) replaces the open/close around every model call.
  O2  No redundant step_exists() pre-check on POST /playbooks/<id>/actions.
      The table already has UNIQUE(playbook_id, step_number); the insert is
      attempted directly and a UNIQUE violation is turned into the same 409.
      Auto-numbering (no step_number given) computes MAX(step_number)+1
      inside the INSERT itself, so next_step() is no longer a separate query.
  O3  One statement per write. Sprint I's create()/add_action()/
      update_action_status() write, then read the row back (create and
      update_action_status on a second connection). INSERT/UPDATE ...
      RETURNING * returns the stored row in the same statement.
"""
import os
import sqlite3
import threading

from flask import g, jsonify, request

import common.db as shared_db
from common.auth import ADMIN, ANALYST, roles_required
from playbooks_service import models as base
from playbooks_service.sprint2.input_guard import strict_int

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


def _all(sql, params=()):
    return [dict(r) for r in connection().execute(sql, params).fetchall()]


class OptimizedPlaybookModel:
    """Same interface and results as playbooks_service.models.PlaybookModel."""

    @staticmethod
    def create(name, description, category, severity, created_by):
        conn = connection()
        with conn:  # commits, or rolls back on error (e.g. IntegrityError)
            rows = conn.execute(
                "INSERT INTO playbooks (name, description, incident_category, severity, "
                "created_by, creation_date) VALUES (?, ?, ?, ?, ?, ?) RETURNING *",
                (name, description, category, severity, created_by, base.now())).fetchall()  # O3
        return dict(rows[0])

    @staticmethod
    def get_by_id(playbook_id):
        return _one("SELECT * FROM playbooks WHERE id = ?", (playbook_id,))

    @staticmethod
    def find_by_name(name):
        return _one("SELECT id FROM playbooks WHERE LOWER(name) = LOWER(?)", (name,))

    @staticmethod
    def get_all():
        return _all("SELECT * FROM playbooks ORDER BY id")

    @staticmethod
    def get_actions(playbook_id):
        return _all("SELECT * FROM response_actions WHERE playbook_id = ? ORDER BY step_number",
                    (playbook_id,))

    @staticmethod
    def user_exists(user_id):
        return _one("SELECT id FROM users WHERE id = ?", (user_id,)) is not None

    @staticmethod
    def step_exists(playbook_id, step_number):
        return _one("SELECT id FROM response_actions WHERE playbook_id = ? AND step_number = ?",
                    (playbook_id, step_number)) is not None

    @staticmethod
    def next_step(playbook_id):
        return _one("SELECT COALESCE(MAX(step_number), 0) + 1 AS n FROM response_actions "
                    "WHERE playbook_id = ?", (playbook_id,))["n"]

    @staticmethod
    def add_action(playbook_id, description, step_number, user_id):
        """Insert and return the action. step_number None = next free step (O2)."""
        conn = connection()
        with conn:
            if step_number is None:
                rows = conn.execute(
                    "INSERT INTO response_actions (playbook_id, description, step_number, "
                    "status, assigned_user_id) SELECT ?, ?, COALESCE(MAX(step_number), 0) + 1, "
                    "'Pending', ? FROM response_actions WHERE playbook_id = ? RETURNING *",
                    (playbook_id, description, user_id, playbook_id)).fetchall()
            else:
                rows = conn.execute(
                    "INSERT INTO response_actions (playbook_id, description, step_number, "
                    "status, assigned_user_id) VALUES (?, ?, ?, 'Pending', ?) RETURNING *",
                    (playbook_id, description, step_number, user_id)).fetchall()   # O3
        return dict(rows[0])

    @staticmethod
    def get_action(action_id):
        return _one("SELECT * FROM response_actions WHERE id = ?", (action_id,))

    @staticmethod
    def update_action_status(action_id, status):
        completion = base.now() if status == "Completed" else None
        conn = connection()
        with conn:
            rows = conn.execute("UPDATE response_actions SET status = ?, completion_date = ? "
                                "WHERE id = ? RETURNING *",
                                (status, completion, action_id)).fetchall()          # O3
        return dict(rows[0]) if rows else None

    @staticmethod
    def delete(playbook_id):
        conn = connection()
        with conn:
            conn.execute("DELETE FROM playbooks WHERE id = ?", (playbook_id,))


def _optimized_add_playbook():
    """POST /playbooks: same validation and responses as Sprint I, plus a 409
    (instead of an uncaught IntegrityError) when two requests race on a name."""
    import playbooks_service.app as sprint1
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return sprint1.error("Request body must be valid JSON", 400)
    name, description, category = (data.get("name"), data.get("description"),
                                    data.get("incident_category"))
    for label, val in (("name", name), ("description", description),
                       ("incident_category", category)):
        if not isinstance(val, str) or not val.strip():
            return sprint1.error(f"{label} is required", 400)
    name, description, category = name.strip(), description.strip(), category.strip()
    if len(name) > 100 or len(category) > 100:
        return sprint1.error("name and incident_category must be at most 100 characters", 400)
    if len(description) > 1000:
        return sprint1.error("description must be at most 1000 characters", 400)
    severity = base.match_choice(data.get("severity"), base.SEVERITIES)
    if not severity:
        return sprint1.error(f"severity must be one of: {', '.join(base.SEVERITIES)}", 400)
    # The pre-check stays: it is case-insensitive, the UNIQUE constraint is not.
    if OptimizedPlaybookModel.find_by_name(name):
        return sprint1.error("A playbook with this name already exists", 409)
    try:
        playbook = OptimizedPlaybookModel.create(name, description, category, severity,
                                                 g.user["user_id"])
    except sqlite3.IntegrityError as exc:
        if "UNIQUE" not in str(exc):        # e.g. FOREIGN KEY(created_by): not a conflict
            raise
        return sprint1.error("A playbook with this name already exists", 409)  # concurrent request
    sprint1.audit("PLAYBOOK_CREATED", f"Playbook {playbook['id']} '{name}' created")
    return jsonify({"status": "success", "message": "Playbook created",
                    "playbook": playbook}), 201


def _optimized_add_action(playbook_id):
    """POST /playbooks/<id>/actions with one connection and no step_exists (O1-O3)."""
    import playbooks_service.app as sprint1
    if not OptimizedPlaybookModel.get_by_id(playbook_id):
        return sprint1.error("Playbook not found", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return sprint1.error("Request body must be valid JSON", 400)
    description = data.get("description")
    if not isinstance(description, str) or not description.strip():
        return sprint1.error("description is required", 400)
    description = description.strip()
    if len(description) > 500:
        return sprint1.error("description must be at most 500 characters", 400)

    step = None
    if data.get("step_number") is not None:
        step = strict_int(data["step_number"])
        if step is None or step < 1:
            return sprint1.error("step_number must be a positive integer", 400)
    user_id = None
    if data.get("assigned_user_id") is not None:
        user_id = strict_int(data["assigned_user_id"])
        if user_id is None or not OptimizedPlaybookModel.user_exists(user_id):
            return sprint1.error("assigned_user_id does not match an existing user", 400)

    try:
        action = OptimizedPlaybookModel.add_action(playbook_id, description, step, user_id)
    except sqlite3.IntegrityError as exc:
        if "UNIQUE" in str(exc):                                                    # O2
            return sprint1.error(f"Step {step} already exists in this playbook", 409)
        # FOREIGN KEY: the playbook or the user was deleted by a concurrent request
        if not OptimizedPlaybookModel.get_by_id(playbook_id):
            return sprint1.error("Playbook not found", 404)
        return sprint1.error("assigned_user_id does not match an existing user", 400)

    sprint1.audit("ACTION_ADDED", f"Action {action['id']} (step {action['step_number']}) "
                                  f"added to playbook {playbook_id}")
    return jsonify({"status": "success", "message": "Response action added",
                    "action": action}), 201


_saved = {}


def install(app_module):
    """Switch the Sprint I app to the optimised model and POST routes."""
    if app_module.app.config.get("PLAYBOOKS_OPTIMIZED"):
        return
    views = app_module.app.view_functions
    _saved.update(model=app_module.PlaybookModel, add_playbook=views["add_playbook"],
                  add_action=views["add_action"])
    app_module.PlaybookModel = OptimizedPlaybookModel   # routes resolve this name at call time
    views["add_playbook"] = roles_required(ADMIN)(_optimized_add_playbook)
    views["add_action"] = roles_required(ADMIN, ANALYST)(_optimized_add_action)
    app_module.app.config["PLAYBOOKS_OPTIMIZED"] = True


def uninstall(app_module):
    """Restore the Sprint I code paths (used by tests and profiling)."""
    if not app_module.app.config.get("PLAYBOOKS_OPTIMIZED"):
        return
    views = app_module.app.view_functions
    app_module.PlaybookModel = _saved["model"]
    views["add_playbook"], views["add_action"] = _saved["add_playbook"], _saved["add_action"]
    app_module.app.config["PLAYBOOKS_OPTIMIZED"] = False
    close_connection()
