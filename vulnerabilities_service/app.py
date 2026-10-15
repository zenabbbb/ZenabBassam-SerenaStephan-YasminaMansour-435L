"""Vulnerability Management Service (port 5007).

Author: Yasmina Mansour
"""
from flask import Flask, g, jsonify, request
import datetime
from common.auth import ADMIN, ANALYST, AUDITOR, log_event, roles_required
from vulnerabilities_service.database import init_db
from vulnerabilities_service.models import (SEVERITIES, STATUS_FLOW,
                                                 VulnerabilityModel, match_choice,
                                                 parse_cvss, valid_cve, valid_date)

app = Flask(__name__)
init_db()


def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Vulnerabilities")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code


@app.route("/vulnerabilities", methods=["POST"])
@roles_required(ADMIN)
def add_vulnerability():
    """Add a new vulnerability.

    Route owner: Yasmina Mansour
    """
    data = request.get_json(silent=True) or {}
    required = ["title", "description", "cve_id", "cvss_score", "severity",
                "affected_asset", "discovery_source"]
    missing = [f for f in required if not str(data.get(f, "")).strip()]
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)

    if not valid_cve(data["cve_id"]):
        return error("Invalid CVE identifier. Expected format: CVE-YYYY-NNNN", 400)
    cvss = parse_cvss(data["cvss_score"])
    if cvss is None:
        return error("Invalid CVSS score. It must be a number between 0 and 10", 400)
    severity = match_choice(data["severity"], SEVERITIES)
    if not severity:
        return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)

    vuln = VulnerabilityModel.create(
        data["title"].strip(), data["description"].strip(),
        data["cve_id"].strip(), cvss, severity,
        str(data["affected_asset"]).strip(), data["discovery_source"].strip())
    audit("VULNERABILITY_CREATED",
          f"Vulnerability {vuln['id']} {vuln['cve_id']} added "
          f"(severity {severity})",
          "Critical" if severity == "Critical" else "Information")
    return jsonify({"status": "success", "message": "Vulnerability created",
                    "vulnerability": vuln}), 201


@app.route("/vulnerabilities", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_vulnerabilities():
    """Return all vulnerabilities.

    Route owner: Yasmina Mansour
    """
    vulns = VulnerabilityModel.get_all()
    return jsonify({"status": "success", "count": len(vulns),
                       "vulnerabilities": vulns}), 200
@app.route("/vulnerabilities/<int:vuln_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_vulnerability(vuln_id):
    """Return one vulnerability.

    Route owner: Yasmina Mansour
    """
    vuln = VulnerabilityModel.get_by_id(vuln_id)
    if not vuln:
        return error("Vulnerability not found", 404)
    return jsonify({"status": "success", "vulnerability": vuln}), 200


@app.route("/vulnerabilities/<int:vuln_id>", methods=["PUT"])
@roles_required(ADMIN, ANALYST)
def update_vulnerability(vuln_id):
    """Update a vulnerability.

    Route owner: Yasmina Mansour
    """
    vuln = VulnerabilityModel.get_by_id(vuln_id)
    if not vuln:
        return error("Vulnerability not found", 404)

    data = request.get_json(silent=True) or {}
    changes = {}

    if "description" in data:
        if not str(data["description"]).strip():
            return error("Description cannot be empty", 400)
        changes["description"] = str(data["description"]).strip()

    if "severity" in data:
        severity = match_choice(data["severity"], SEVERITIES)
        if not severity:
            return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)
        changes["severity"] = severity

    if "cvss_score" in data:
        cvss = parse_cvss(data["cvss_score"])
        if cvss is None:
            return error("Invalid CVSS score. It must be a number between 0 and 10", 400)
        changes["cvss_score"] = cvss

    if "status" in data:
        new_status = match_choice(data["status"], STATUS_FLOW)
        if not new_status:
            return error(f"Invalid status. Allowed: {', '.join(STATUS_FLOW)}", 400)
        expected = VulnerabilityModel.next_status(vuln["status"])
        if new_status != expected:
            if expected:
                msg = (f"Invalid transition: {vuln['status']} -> {new_status}. "
                          f"Next allowed status is {expected}")
            else:
                msg = f"Vulnerability is {vuln['status']} and cannot change further"
            return error(msg, 400)
        changes["status"] = new_status
        if new_status == "Resolved" and "resolved_at" not in data:
            changes["resolved_at"] = datetime.date.today().isoformat()

    if "resolved_at" in data:
        if not valid_date(data["resolved_at"]):
            return error("Invalid resolution date. Expected format: YYYY-MM-DD", 400)
        changes["resolved_at"] = str(data["resolved_at"])

    if not changes:
        return error("No valid fields to update", 400)

    updated = VulnerabilityModel.update(vuln_id, changes)
    audit("VULNERABILITY_UPDATED",
             f"Vulnerability {vuln_id} updated: {', '.join(changes)}")
    return jsonify({"status": "success", "message": "Vulnerability updated",
                       "vulnerability": updated}), 200



@app.route("/vulnerabilities/search", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def search_vulnerabilities():
    """Search vulnerabilities by CVE, severity, asset and/or status.
       Route owner: Yasmina Mansour
    """
    cve = request.args.get("cve", "").strip()
    asset = request.args.get("asset", "").strip()
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()

    if severity:
        severity = match_choice(severity, SEVERITIES)
        if not severity:
            return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)
    if status:
        status = match_choice(status, STATUS_FLOW)
        if not status:
            return error(f"Invalid status. Allowed: {', '.join(STATUS_FLOW)}", 400)

    results = VulnerabilityModel.search(cve or None, severity or None,
                                           asset or None, status or None)
    return jsonify({"status": "success", "count": len(results),
                       "vulnerabilities": results}), 200


@app.route("/vulnerabilities/<int:vuln_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_vulnerability(vuln_id):
    """Delete a vulnerability.

    Route owner: Yasmina Mansour
    """
    vuln = VulnerabilityModel.get_by_id(vuln_id)
    if not vuln:
        return error("Vulnerability not found", 404)

    VulnerabilityModel.delete(vuln_id)
    audit("VULNERABILITY_DELETED",
        f"Vulnerability {vuln_id} {vuln['cve_id']} deleted", "Warning")
    return jsonify({"status": "success",
                       "message": "Vulnerability deleted"}), 200


if __name__ == "__main__":
    app.run(port=5007, debug=False)