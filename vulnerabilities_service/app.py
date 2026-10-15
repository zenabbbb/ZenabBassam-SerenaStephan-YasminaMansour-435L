"""Vulnerability Management Service (port 5007).

Author: Yasmina Mansour
"""
from flask import Flask, g, jsonify, request

from common.auth import ADMIN, ANALYST, AUDITOR, log_event, roles_required
from vulnerabilities_service.database import init_db
from vulnerabilities_service.models import (SEVERITIES, VulnerabilityModel,
                                            match_choice, parse_cvss, valid_cve)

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


if __name__ == "__main__":
    app.run(port=5007, debug=False)