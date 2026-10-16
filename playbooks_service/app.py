"""Playbooks service (port 5006). Route owner: Serena Stephan"""
import sqlite3
from flask import Flask, g, jsonify, request

from common.auth import ADMIN, ANALYST, AUDITOR, log_event, roles_required
from playbooks_service.database import init_db
from playbooks_service.models import (SEVERITIES, STATUSES, PlaybookModel, match_choice)

app = Flask(__name__)
init_db()


def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Playbooks")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code

def to_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


@app.route("/playbooks", methods=["POST"])
@roles_required(ADMIN)
def add_playbook():
    """Route owner: Serena Stephan. Create a playbook (Admin only)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Request body must be valid JSON", 400)

    name = data.get("name")
    description = data.get("description")
    category = data.get("incident_category")
    for label, val in (("name", name), ("description", description),
                       ("incident_category", category)):
        if not isinstance(val, str) or not val.strip():
            return error(f"{label} is required", 400)
    name, description, category = name.strip(), description.strip(), category.strip()
    if len(name) > 100 or len(category) > 100:
        return error("name and incident_category must be at most 100 characters", 400)
    if len(description) > 1000:
        return error("description must be at most 1000 characters", 400)

    severity = match_choice(data.get("severity"), SEVERITIES)
    if not severity:
        return error(f"severity must be one of: {', '.join(SEVERITIES)}", 400)

    if PlaybookModel.find_by_name(name):
        return error("A playbook with this name already exists", 409)

    playbook = PlaybookModel.create(name, description, category, severity,
                                    g.user["user_id"])
    audit("PLAYBOOK_CREATED", f"Playbook {playbook['id']} '{name}' created")
    return jsonify({"status": "success", "message": "Playbook created",
                    "playbook": playbook}), 201

@app.route("/playbooks", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_playbooks():
    """Route owner: Serena Stephan. List all playbooks."""
    playbooks = PlaybookModel.get_all()
    return jsonify({"status": "success", "count": len(playbooks),
                    "playbooks": playbooks}), 200

@app.route("/playbooks/<int:playbook_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_playbook(playbook_id):
    """Route owner: Serena Stephan. Get one playbook with its actions."""
    playbook = PlaybookModel.get_by_id(playbook_id)
    if not playbook:
        return error("Playbook not found", 404)
    playbook["actions"] = PlaybookModel.get_actions(playbook_id)
    return jsonify({"status": "success", "playbook": playbook}), 200

@app.route("/playbooks/<int:playbook_id>/actions", methods=["POST"])
@roles_required(ADMIN, ANALYST)
def add_action(playbook_id):
    """Route owner: Serena Stephan. Add a response action to a playbook."""
    if not PlaybookModel.get_by_id(playbook_id):
        return error("Playbook not found", 404)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Request body must be valid JSON", 400)

    description = data.get("description")
    if not isinstance(description, str) or not description.strip():
        return error("description is required", 400)
    description = description.strip()
    if len(description) > 500:
        return error("description must be at most 500 characters", 400)

    if data.get("step_number") is None:
        step = PlaybookModel.next_step(playbook_id)
    else:
        step = to_int(data["step_number"])
        if step is None or step < 1:
            return error("step_number must be a positive integer", 400)

    user_id = None
    if data.get("assigned_user_id") is not None:
        user_id = to_int(data["assigned_user_id"])
        if user_id is None or not PlaybookModel.user_exists(user_id):
            return error("assigned_user_id does not match an existing user", 400)

    if PlaybookModel.step_exists(playbook_id, step):
        return error(f"Step {step} already exists in this playbook", 409)

    try:
        action = PlaybookModel.add_action(playbook_id, description, step, user_id)
    except sqlite3.IntegrityError:
        return error(f"Step {step} already exists in this playbook", 409)

    audit("ACTION_ADDED", f"Action {action['id']} (step {step}) added to playbook {playbook_id}")
    return jsonify({"status": "success", "message": "Response action added",
                    "action": action}), 201

@app.route("/actions/<int:action_id>/status", methods=["PUT"])
@roles_required(ADMIN, ANALYST)
def update_action_status(action_id):
    """Route owner: Serena Stephan. Update a response action's status."""
    action = PlaybookModel.get_action(action_id)
    if not action:
        return error("Response action not found", 404)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Request body must be valid JSON", 400)

    status = match_choice(data.get("status"), STATUSES)
    if not status:
        return error(f"status must be one of: {', '.join(STATUSES)}", 400)

    old = action["status"]
    updated = PlaybookModel.update_action_status(action_id, status)
    audit("ACTION_STATUS_UPDATED",
          f"Action {action_id} status changed from {old} to {status}")
    return jsonify({"status": "success", "message": "Action status updated",
                    "action": updated}), 200

@app.route("/playbooks/<int:playbook_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_playbook(playbook_id):
    """Route owner: Serena Stephan. Delete a playbook and its actions."""
    playbook = PlaybookModel.get_by_id(playbook_id)
    if not playbook:
        return error("Playbook not found", 404)
    removed = len(PlaybookModel.get_actions(playbook_id))
    PlaybookModel.delete(playbook_id)
    audit("PLAYBOOK_DELETED",
          f"Playbook {playbook_id} '{playbook['name']}' deleted with {removed} action(s)",
          "Warning")
    return jsonify({"status": "success",
                    "message": f"Playbook {playbook_id} deleted",
                    "actions_deleted": removed}), 200


if __name__ == "__main__":
    app.run(port=5006, debug=True)