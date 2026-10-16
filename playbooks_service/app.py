"""Playbooks service (port 5006). Route owner: Serena Stephan"""
from flask import Flask, g, jsonify, request

from common.auth import ADMIN, ANALYST, AUDITOR, log_event, roles_required
from playbooks_service.database import init_db
from playbooks_service.models import SEVERITIES, PlaybookModel, match_choice

app = Flask(__name__)
init_db()


def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Playbooks")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code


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


if __name__ == "__main__":
    app.run(port=5006, debug=True)