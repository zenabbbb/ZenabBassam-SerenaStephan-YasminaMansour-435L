"""Threat Intelligence Service (port 5005).

Author: Serena Stephan
"""
import sqlite3

from flask import Flask, g, jsonify, request

from common.auth import ADMIN, ANALYST, AUDITOR, log_event, roles_required
from threats_service.database import init_db
from threats_service.models import (SEVERITIES, TYPES, UPDATABLE, ThreatModel, clean_value, match_choice)

app = Flask(__name__)
init_db()


def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Threats")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code


@app.route("/threats", methods=["POST"])
@roles_required(ADMIN)
def add_threat():
    """Add a threat indicator.

    Route owner: Serena Stephan
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return error("Request body must be a non-empty JSON object", 400)
    required = ["threat_type", "threat_value", "description", "severity", "source"]
    missing = [f for f in required
               if data.get(f) is None or str(data.get(f)).strip() == ""]
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)
    not_text = [f for f in required if not isinstance(data[f], str)]
    if not_text:
        return error(f"These fields must be text: {', '.join(not_text)}", 400)

    threat_type = match_choice(data["threat_type"], TYPES)
    if not threat_type:
        return error(f"Invalid threat type. Allowed: {', '.join(TYPES)}", 400)
    severity = match_choice(data["severity"], SEVERITIES)
    if not severity:
        return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)
    value, problem = clean_value(threat_type, data["threat_value"])
    if problem:
        return error(problem, 400)

    existing = ThreatModel.find_duplicate(threat_type, value)
    if existing:
        return error(f"This threat indicator already exists (ID {existing['id']})", 409)
    try:
        threat = ThreatModel.create(threat_type, value, data["description"].strip(),
                                    severity, data["source"].strip())
    except sqlite3.IntegrityError:
        return error("This threat indicator already exists", 409)
    audit("THREAT_CREATED",
          f"Threat {threat['id']} ({threat_type}: {value}, {severity}) added")
    return jsonify({"status": "success", "message": "Threat indicator added",
                    "threat": threat}), 201


@app.route("/threats", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_threats():
       """Return all threat indicators.

       Route owner: Serena Stephan
       """
       threats = ThreatModel.get_all()
       return jsonify({"status": "success", "count": len(threats),
                       "threats": threats}), 200

@app.route("/threats/<int:threat_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_threat(threat_id):
       """Return one threat indicator.

       Route owner: Serena Stephan
       """
       threat = ThreatModel.get_by_id(threat_id)
       if not threat:
           return error("Threat indicator not found", 404)
       return jsonify({"status": "success", "threat": threat}), 200

@app.route("/threats/search", methods=["GET"])
@roles_required(ADMIN, ANALYST)
def search_threats():
       """Search threat indicators by type, value, severity and source.

       Route owner: Serena Stephan
       """
       threat_type = request.args.get("type")
       value = request.args.get("value")
       severity = request.args.get("severity")
       source = request.args.get("source")
       if threat_type:
           threat_type = match_choice(threat_type, TYPES)
           if not threat_type:
               return error(f"type must be one of: {', '.join(TYPES)}", 400)
       if severity:
           severity = match_choice(severity, SEVERITIES)
           if not severity:
               return error(f"severity must be one of: {', '.join(SEVERITIES)}", 400)
       results = ThreatModel.search(threat_type, value and value.strip(), severity,
                                    source and source.strip())
       return jsonify({"status": "success", "count": len(results),
                       "threats": results}), 200

@app.route("/threats/<int:threat_id>", methods=["PUT"])
@roles_required(ADMIN)
def update_threat(threat_id):
       """Update a threat's description, severity or source.

       Route owner: Serena Stephan
       """
       data = request.get_json(silent=True)
       if not isinstance(data, dict) or not data:
           return error("Request body must be a non-empty JSON object", 400)
       threat = ThreatModel.get_by_id(threat_id)
       if not threat:
           return error("Threat indicator not found", 404)
       locked = [f for f in ("threat_type", "threat_value") if f in data]
       if locked:
           return error("threat_type and threat_value cannot be changed", 400)
       changes = {f: data[f] for f in UPDATABLE if f in data}
       if not changes:
           return error(f"Provide at least one of: {', '.join(UPDATABLE)}", 400)
       for field, val in changes.items():
           if not isinstance(val, str) or not val.strip():
               return error(f"{field} must be non-empty text", 400)
           changes[field] = val.strip()
       if "severity" in changes:
           severity = match_choice(changes["severity"], SEVERITIES)
           if not severity:
               return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)
           changes["severity"] = severity
       updated = ThreatModel.update(threat_id, changes)
       audit("THREAT_UPDATED",
             f"Threat {threat_id} updated ({', '.join(changes)})")
       return jsonify({"status": "success", "message": "Threat indicator updated",
                       "threat": updated}), 200

@app.route("/threats/<int:threat_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_threat(threat_id):
       """Delete a threat indicator.

       Route owner: Serena Stephan
       """
       threat = ThreatModel.get_by_id(threat_id)
       if not threat:
           return error("Threat indicator not found", 404)
       ThreatModel.delete(threat_id)
       audit("THREAT_DELETED",
             f"Threat {threat_id} ({threat['threat_type']}: "
             f"{threat['threat_value']}) deleted", "Warning")
       return jsonify({"status": "success",
                       "message": f"Threat indicator {threat_id} deleted"}), 200

if __name__ == "__main__":
    app.run(port=5005, debug=False)