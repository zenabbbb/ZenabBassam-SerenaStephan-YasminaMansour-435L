"""Incident Management Service (port 5004).

Author: Yasmina Mansour
"""

import requests
from flask import Flask, g, jsonify, request

from common.auth import ADMIN, ANALYST,AUDITOR, USER, log_event, roles_required
from incidents_service.database import init_db
from incidents_service.models import (CATEGORIES, SEVERITIES, STATUS_FLOW,
                                           IncidentModel, match_choice)

app = Flask(__name__)
init_db()
USERS_URL = "http://localhost:5001"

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
    affected_asset = str(data["affected_asset"]).strip()
    incident = IncidentModel.create(data["title"].strip(),
                                    data["description"].strip(), category,
                                    severity, reporter, affected_asset,
                                    reporter_id=g.user["user_id"],
                                    asset_id=IncidentModel.find_asset_id(affected_asset))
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

@app.route("/incidents/<int:incident_id>/assign", methods=["PUT"])
@roles_required(ADMIN)
def assign_incident(incident_id):
    """Assign an incident to a Security Analyst.

    Route owner: Yasmina Mansour
    """
    incident = IncidentModel.get_by_id(incident_id)
    if not incident:
        return error("Incident not found", 404)

    data = request.get_json(silent=True) or {}
    analyst_id = data.get("analyst_id")
    if not isinstance(analyst_id, int) or isinstance(analyst_id, bool):
        return error("analyst_id (integer) is required", 400)

       # Look the user up in the Users service using the admin's own token.
    try:
        resp = requests.get(f"{USERS_URL}/users",
                               headers={"Authorization":
                                        request.headers.get("Authorization", "")},
                               timeout=3)
        body = resp.json() if resp.status_code == 200 else None
        users = body if isinstance(body, list) else (
               body.get("users") if isinstance(body, dict) else None)
    except (requests.RequestException, ValueError):
           users = None
    if users is None:
        return error("Users service unavailable", 503)

    analyst = next((u for u in users if u.get("id") == analyst_id), None)
    if not analyst:
        return error("Analyst not found", 404)
    if analyst.get("role") != ANALYST:
        return error("The assigned user must have the Security Analyst role", 400)

    updated = IncidentModel.assign(incident_id, analyst_id, analyst["username"])
    audit("INCIDENT_ASSIGNED",
             f"Incident {incident_id} assigned to analyst "
             f"{analyst['username']} (id {analyst_id})")
    return jsonify({"status": "success", "message": "Incident assigned",
                       "incident": updated}), 200
@app.route("/incidents/<int:incident_id>/status", methods=["PUT"])
@roles_required(ADMIN, ANALYST)
def update_status(incident_id):
    """Move an incident to its next lifecycle status.

    Route owner: Yasmina Mansour
    """
    incident = IncidentModel.get_by_id(incident_id)
    if not incident:
        return error("Incident not found", 404)

    data = request.get_json(silent=True) or {}
    new_status = match_choice(data.get("status", ""), STATUS_FLOW)
    if not new_status:
        return error(f"Invalid status. Allowed: {', '.join(STATUS_FLOW)}", 400)

    expected = IncidentModel.next_status(incident["status"])
    if new_status != expected:
        if expected:
            msg = (f"Invalid transition: {incident['status']} -> {new_status}. "
                      f"Next allowed status is {expected}")
        else:
            msg = f"Incident is {incident['status']} and cannot change further"
        return error(msg, 400)

    updated = IncidentModel.update_status(incident_id, new_status)
    audit("INCIDENT_STATUS_CHANGED",
             f"Incident {incident_id} status {incident['status']} -> {new_status}")
    return jsonify({"status": "success", "message": "Status updated",
                       "incident": updated}), 200
@app.route("/incidents/<int:incident_id>/notes", methods=["POST"])
@roles_required(ADMIN, ANALYST)
def add_note(incident_id):
    """Add an investigation note to an incident.

    Route owner: Yasmina Mansour
    """
    incident = IncidentModel.get_by_id(incident_id)
    if not incident:
        return error("Incident not found", 404)

    data = request.get_json(silent=True) or {}
    content = str(data.get("content", "")).strip()
    if not content:
        return error("Note content is required", 400)

    note = IncidentModel.add_note(incident_id, g.user["user_id"],
                                     g.user["username"], content)
    audit("INCIDENT_NOTE_ADDED",
             f"Note {note['id']} added to incident {incident_id}")
    return jsonify({"status": "success", "message": "Note added",
                       "note": note}), 201


if __name__ == "__main__":
    app.run(port=5004, debug=False)
