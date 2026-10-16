"""Queries used by the Reports service. Author: Serena Stephan

Reports are built by reading the shared security.db tables that the other
services own (users, assets, incidents, threats, vulnerabilities, logs).
"""
from datetime import datetime

from common.db import get_connection

DONE = ("Resolved", "Closed")
SEVERITIES = ["Low", "Medium", "High", "Critical"]
INCIDENT_STATUSES = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]
VULN_STATUSES = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
THREAT_TYPES = ["IP Address", "Domain", "File Hash", "Malware Signature", "Other"]


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def scalar(sql, params=()):
    conn = get_connection()
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


def rows(sql, params=()):
    conn = get_connection()
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def group_counts(table, column, known=()):
    """Count rows per value of a column; values in `known` appear even at 0.

    table and column come from the constants below, never from user input.
    """
    result = {value: 0 for value in known}
    for r in rows(f"SELECT {column} AS k, COUNT(*) AS n FROM {table} GROUP BY {column}"):
        result[r["k"]] = r["n"]
    return result


class ReportModel:
    @staticmethod
    def summary():
        return {
            "users": scalar("SELECT COUNT(*) FROM users"),
            "assets": scalar("SELECT COUNT(*) FROM assets"),
            "total_incidents": scalar("SELECT COUNT(*) FROM incidents"),
            "open_incidents": scalar(
                "SELECT COUNT(*) FROM incidents WHERE status NOT IN (?, ?)", DONE),
            "total_threats": scalar("SELECT COUNT(*) FROM threats"),
            "critical_threats": scalar(
                "SELECT COUNT(*) FROM threats WHERE severity = 'Critical'"),
            "open_vulnerabilities": scalar(
                "SELECT COUNT(*) FROM vulnerabilities WHERE status NOT IN (?, ?)", DONE),
        }

    @staticmethod
    def incidents():
        return {
            "total_incidents": scalar("SELECT COUNT(*) FROM incidents"),
            "by_severity": group_counts("incidents", "severity", SEVERITIES),
            "by_status": group_counts("incidents", "status", INCIDENT_STATUSES),
        }

    @staticmethod
    def assets():
        return {
            "total_assets": scalar("SELECT COUNT(*) FROM assets"),
            "critical_assets": scalar(
                "SELECT COUNT(*) FROM assets WHERE criticality = 'Critical'"),
            "by_type": group_counts("assets", "asset_type"),
        }

    @staticmethod
    def threats():
        return {
            "total_threats": scalar("SELECT COUNT(*) FROM threats"),
            "by_severity": group_counts("threats", "severity", SEVERITIES),
            "by_type": group_counts("threats", "threat_type", THREAT_TYPES),
            "recent_threats": rows(
                "SELECT id, threat_type, threat_value, severity, source, date_added "
                "FROM threats ORDER BY id DESC LIMIT 5"),
        }

    @staticmethod
    def vulnerabilities():
        return {
            "total_vulnerabilities": scalar("SELECT COUNT(*) FROM vulnerabilities"),
            "by_severity": group_counts("vulnerabilities", "severity", SEVERITIES),
            "by_status": group_counts("vulnerabilities", "status", VULN_STATUSES),
            "critical_count": scalar(
                "SELECT COUNT(*) FROM vulnerabilities WHERE severity = 'Critical'"),
            "critical_vulnerabilities": rows(
                "SELECT id, title, cve_id, cvss_score, affected_asset, status "
                "FROM vulnerabilities WHERE severity = 'Critical' "
                "ORDER BY cvss_score DESC LIMIT 10"),
        }

    @staticmethod
    def activity():
        attempts = scalar("SELECT COUNT(*) FROM logs WHERE action LIKE 'LOGIN%'")
        failed = scalar("SELECT COUNT(*) FROM logs "
                        "WHERE action LIKE 'LOGIN%' AND action LIKE '%FAIL%'")
        return {
            "total_activities": scalar("SELECT COUNT(*) FROM logs"),
            "login_attempts": attempts,
            "failed_login_attempts": failed,
            "successful_logins": attempts - failed,
            "most_performed_actions": rows(
                "SELECT action, COUNT(*) AS count FROM logs "
                "GROUP BY action ORDER BY count DESC, action LIMIT 5"),
            "recent_activities": rows(
                "SELECT timestamp, username, action, description, service "
                "FROM logs ORDER BY id DESC LIMIT 5"),
        }