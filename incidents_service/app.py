"""Incident Management Service (port 5004).

Author: Yasmina Mansour
"""
from flask import Flask, g, jsonify, request

from common.auth import ADMIN, ANALYST,AUDITOR, USER, log_event, roles_required
from incidents_service.database import init_db
from incidents_service.models import (CATEGORIES, SEVERITIES, IncidentModel,
                                      match_choice)

app = Flask(__name__)
init_db()


def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Incidents")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code


@app.route("/incidents", methods=["POST"])
@roles_required(ADMIN, USER)
def create_incident():
    """Create an incident.

    Route owner: Yasmina Mansour
    """
    data = request.get_json(silent=True) or {}
    required = ["title", "description", "category", "severity", "affected_asset"]
    missing = [f for f in required if not str(data.get(f, "")).strip()]
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)

    severity = match_choice(data["severity"], SEVERITIES)
    if not severity:
        return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)
    category = match_choice(data["category"], CATEGORIES)
    if not category:
        return error(f"Invalid category. Allowed: {', '.join(CATEGORIES)}", 400)

    reporter = str(data.get("reporter") or g.user["username"]).strip()
    incident = IncidentModel.create(data["title"].strip(),
                                    data["description"].strip(), category,
                                    severity, reporter,
                                    str(data["affected_asset"]).strip())
    audit("INCIDENT_CREATED",
          f"Incident {incident['id']} '{incident['title']}' created "
          f"(severity {severity})",
          "Critical" if severity == "Critical" else "Information")
    return jsonify({"status": "success", "message": "Incident created",
                    "incident": incident}), 201

@app.route("/incidents", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def get_incidents():
    """Return all incidents.

    Route owner: Yasmina Mansour
    """
    incidents = IncidentModel.get_all()
    return jsonify({"status": "success", "count": len(incidents),
                       "incidents": incidents}), 200



@app.route("/incidents/<int:incident_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, USER, AUDITOR)
def get_incident(incident_id):
    """Return one incident with its investigation notes.

    Route owner: Yasmina Mansour
    """
    incident = IncidentModel.get_by_id(incident_id)
    if not incident:
        return error("Incident not found", 404)
    incident["notes"] = IncidentModel.get_notes(incident_id)
    return jsonify({"status": "success", "incident": incident}), 200



if __name__ == "__main__":
    app.run(port=5004, debug=False)