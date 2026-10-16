"""Reports service (port 5009). Route owner: Serena Stephan"""
import sqlite3

from flask import Flask, g, jsonify

from common.auth import ADMIN, AUDITOR, log_event, roles_required
from reports_service.models import ReportModel, now

app = Flask(__name__)


def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Reports")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code


def run_report(title, builder):
    """Build a report from the shared database and wrap it in the response."""
    try:
        data = builder()
    except sqlite3.OperationalError:
        return error("Report data is unavailable: a required table is missing "
                     "or the database is busy", 503)
    audit("REPORT_GENERATED", f"{title} report generated")
    return jsonify({"status": "success", "report": title,
                    "generated_at": now(), "data": data}), 200


@app.route("/reports/summary", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def summary_report():
    """Route owner: Serena Stephan. Security summary report."""
    return run_report("Security Summary", ReportModel.summary)


@app.route("/reports/incidents", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def incident_report():
    """Route owner: Serena Stephan. Incident statistics report."""
    return run_report("Incident", ReportModel.incidents)


@app.route("/reports/assets", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def asset_report():
    """Route owner: Serena Stephan. Asset statistics report."""
    return run_report("Asset", ReportModel.assets)


@app.route("/reports/threats", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def threat_report():
    """Route owner: Serena Stephan. Threat intelligence statistics report."""
    return run_report("Threat", ReportModel.threats)


@app.route("/reports/vulnerabilities", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def vulnerability_report():
    """Route owner: Serena Stephan. Vulnerability statistics report."""
    return run_report("Vulnerability", ReportModel.vulnerabilities)


@app.route("/reports/activity", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def activity_report():
    """Route owner: Serena Stephan. Security activity report from audit logs."""
    return run_report("Activity", ReportModel.activity)


if __name__ == "__main__":
    app.run(port=5009, debug=True)