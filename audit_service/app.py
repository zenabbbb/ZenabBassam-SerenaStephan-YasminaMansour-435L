"""Security Audit Logging Service (port 5003).

Logs are immutable: there is no update endpoint. Only administrators can
delete them.
Author: Zenab Bassam
"""
from flask import Flask, g, jsonify, request

from audit_service.database import init_db
from audit_service.models import SEVERITIES, LogModel
from common.auth import (ADMIN, ANALYST, AUDITOR, SERVICE_KEY,
                         roles_required)

app = Flask(__name__)


def error(message, code):
    """Build a standard error response."""
    return jsonify({"status": "error", "message": message}), code


@app.route("/logs/internal", methods=["POST"])
def create_internal_log():
    """Used by the other services to write logs (needs the service key).

    Route owner: Zenab Bassam.
    """
    if request.headers.get("X-Service-Key") != SERVICE_KEY:
        return error("Invalid service key", 401)
    data = request.get_json(silent=True) or {}
    severity = data.get("severity", "Information")
    if severity not in SEVERITIES:
        severity = "Information"
    log_id = LogModel.create(data.get("user_id"), data.get("username"),
                             data.get("action", "UNKNOWN"),
                             data.get("description", ""), severity,
                             data.get("service", "Unknown"))
    return jsonify({"status": "success", "id": log_id}), 201


@app.route("/logs", methods=["POST"])
@roles_required(ADMIN)
def create_log():
    """Create a log record manually (Admin). Route owner: Zenab Bassam."""
    data = request.get_json(silent=True) or {}
    required = ["action", "description", "severity", "service"]
    missing = [f for f in required if not str(data.get(f, "")).strip()]
    if not data.get("user_id") and not data.get("username"):
        missing.append("user_id or username")
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)
    if data["severity"] not in SEVERITIES:
        return error(f"Invalid severity. Choose from: {SEVERITIES}", 400)
    log_id = LogModel.create(data.get("user_id"), data.get("username"),
                             data["action"], data["description"],
                             data["severity"], data["service"])
    return jsonify({"status": "success", "message": "Log created",
                    "log": LogModel.get_by_id(log_id)}), 201


@app.route("/logs", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def get_all_logs():
    """Return all logs (Admin, Auditor). Route owner: Zenab Bassam."""
    logs = LogModel.get_all()
    return jsonify({"status": "success", "count": len(logs),
                    "logs": logs}), 200


@app.route("/logs/search", methods=["GET"])
@roles_required(ADMIN, AUDITOR, ANALYST)
def search_logs():
    """Search logs by user, date, action, severity, service.

    Example: /logs/search?severity=Warning&service=Users&date=2026-10-14
    Route owner: Zenab Bassam.
    """
    logs = LogModel.search(request.args.get("user"),
                           request.args.get("date"),
                           request.args.get("action"),
                           request.args.get("severity"),
                           request.args.get("service"))
    return jsonify({"status": "success", "count": len(logs),
                    "logs": logs}), 200


@app.route("/logs/user/<int:user_id>", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def logs_by_user(user_id):
    """Return all logs of one user (Admin, Auditor). Owner: Zenab Bassam."""
    logs = LogModel.get_by_user(user_id)
    message = "OK" if logs else "No logs found for this user"
    return jsonify({"status": "success", "message": message,
                    "count": len(logs), "logs": logs}), 200


@app.route("/logs/<int:log_id>", methods=["GET"])
@roles_required(ADMIN, AUDITOR, ANALYST)
def get_log(log_id):
    """Return one log (Admin, Auditor, Analyst). Route owner: Zenab Bassam."""
    log = LogModel.get_by_id(log_id)
    if log is None:
        return error("Log not found", 404)
    return jsonify({"status": "success", "log": log}), 200


@app.route("/logs/<int:log_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_log(log_id):
    """Delete a log (Admin only). Route owner: Zenab Bassam."""
    if LogModel.get_by_id(log_id) is None:
        return error("Log not found", 404)
    LogModel.delete(log_id)
    LogModel.create(g.user["user_id"], g.user["username"], "LOG_DELETED",
                    f"Deleted audit log {log_id}", "Warning", "Audit")
    return jsonify({"status": "success", "message": "Log deleted"}), 200


if __name__ == "__main__":
    init_db()
    app.run(port=5003, debug=True)