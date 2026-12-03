"""Professional enhancement: security data analytics over the incidents.

Author: Yasmina Mansour

For administrators, analysts and auditors. All numbers are aggregated by
SQLite from the incidents table; an optional ?since=YYYY-MM-DD limits them.
"""
import datetime

from flask import jsonify, request

import common.db
from common.auth import ADMIN, ANALYST, AUDITOR, roles_required
from incidents_service.models import CATEGORIES, SEVERITIES, STATUS_FLOW


def valid_since(text):
    """True for a real date written as YYYY-MM-DD."""
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        return False
    return parsed.strftime("%Y-%m-%d") == text


def build_report(since=None):
    """Return the aggregated figures for incidents created since a date."""
    where, args = "", ()
    if since:
        where, args = " WHERE created_at >= ?", (since,)
    conn = common.db.get_connection()
    try:
        def counts(column, choices):
            result = dict.fromkeys(choices, 0)
            for key, number in conn.execute(
                    f"SELECT {column}, COUNT(*) FROM incidents{where} "
                    f"GROUP BY {column}", args):
                result[key] = number
            return result

        by_status = counts("status", STATUS_FLOW)
        by_severity = counts("severity", SEVERITIES)
        top_assets = [
            {"affected_asset": name, "incidents": number}
            for name, number in conn.execute(
                f"SELECT affected_asset, COUNT(*) AS n FROM incidents{where} "
                "GROUP BY affected_asset ORDER BY n DESC, affected_asset "
                "LIMIT 5", args)]
        per_day = [
            {"date": day, "incidents": number}
            for day, number in conn.execute(
                f"SELECT substr(created_at, 1, 10) AS d, COUNT(*) "
                f"FROM incidents{where} GROUP BY d ORDER BY d DESC LIMIT 30",
                args)]
        hours, resolved = conn.execute(
            "SELECT AVG((julianday(resolved_at) - julianday(created_at)) * 24)"
            f", COUNT(resolved_at) FROM incidents{where}", args).fetchone()
        return {
            "total": sum(by_status.values()),
            "unresolved": sum(by_status[s] for s in STATUS_FLOW[:3]),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_category": counts("category", CATEGORIES),
            "top_affected_assets": top_assets,
            "incidents_per_day": per_day,
            "resolved_count": resolved,
            "average_resolution_hours":
                None if hours is None else round(hours, 2),
        }
    finally:
        conn.close()


@roles_required(ADMIN, ANALYST, AUDITOR)
def incident_analytics():
    """GET /incidents/analytics. Route owner: Yasmina Mansour."""
    since = request.args.get("since")
    if since is not None and not valid_since(since):
        return jsonify({"status": "error", "message":
                        "since must be written as YYYY-MM-DD"}), 400
    return jsonify({"status": "success", "since": since,
                    "analytics": build_report(since)}), 200


def register(app):
    """Add the route."""
    app.add_url_rule("/incidents/analytics", "incident_analytics",
                     incident_analytics)
