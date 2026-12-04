"""Tests for the Sprint I data layer reports_service/models.py.

Author: Serena Stephan
Every expected number is worked out by hand from the `seeded` data set in
conftest.py. These tests call the Sprint I ReportModel directly, so they
document the Sprint I behaviour, including the login-count bug fixed in
Sprint II (see test_sprint2_corrections.py).
"""
import sqlite3

import pytest

import common.db as shared_db
from reports_service import models
from reports_service.models import ReportModel


def test_summary_counts_every_table(seeded):
    assert ReportModel.summary() == {
        "users": 4, "assets": 3, "total_incidents": 5, "open_incidents": 3,
        "total_threats": 3, "critical_threats": 2, "open_vulnerabilities": 3}


def test_incident_report_breakdowns(seeded):
    data = ReportModel.incidents()
    assert data["total_incidents"] == 5
    assert data["by_severity"] == {"Low": 1, "Medium": 1, "High": 1, "Critical": 2}
    assert data["by_status"] == {"Open": 1, "Under Investigation": 1, "Mitigated": 1,
                                 "Resolved": 1, "Closed": 1}


def test_asset_report(seeded):
    assert ReportModel.assets() == {"total_assets": 3, "critical_assets": 1,
                                    "by_type": {"Database": 1, "Laptop": 1, "Server": 1}}


def test_threat_report_lists_most_recent_first(seeded):
    data = ReportModel.threats()
    assert data["total_threats"] == 3
    assert data["by_severity"] == {"Low": 0, "Medium": 0, "High": 1, "Critical": 2}
    assert data["by_type"] == {"IP Address": 1, "Domain": 1, "File Hash": 1,
                               "Malware Signature": 0, "Other": 0}
    assert [t["id"] for t in data["recent_threats"]] == [3, 2, 1]


def test_vulnerability_report_orders_critical_by_cvss(seeded):
    data = ReportModel.vulnerabilities()
    assert data["total_vulnerabilities"] == 4 and data["critical_count"] == 2
    assert data["by_severity"] == {"Low": 1, "Medium": 0, "High": 1, "Critical": 2}
    assert data["by_status"] == {"Open": 2, "Under Investigation": 0, "In Progress": 1,
                                 "Resolved": 1, "Closed": 0}
    assert [v["cvss_score"] for v in data["critical_vulnerabilities"]] == [9.8, 9.1]


def test_activity_report_counts_and_lists(seeded):
    data = ReportModel.activity()
    assert data["total_activities"] == 9
    assert data["login_attempts"] == 7 and data["failed_login_attempts"] == 2
    assert data["most_performed_actions"] == [
        {"action": "LOGIN_SUCCESS", "count": 3}, {"action": "LOGIN_BLOCKED", "count": 2},
        {"action": "LOGIN_FAILED", "count": 2}, {"action": "REPORT_GENERATED", "count": 1},
        {"action": "UNAUTHORIZED_ACCESS", "count": 1}]
    assert data["recent_activities"][0]["action"] == "UNAUTHORIZED_ACCESS"
    assert len(data["recent_activities"]) == 5


def test_sprint1_bug_counts_blocked_logins_as_successful(seeded):
    """3 LOGIN_SUCCESS events, but Sprint I reports 7 - 2 = 5 (the 2 LOGIN_BLOCKED)."""
    assert ReportModel.activity()["successful_logins"] == 5


def test_reports_on_empty_tables_are_zero():
    data = ReportModel.summary()
    assert data["users"] == 4 and all(v == 0 for k, v in data.items() if k != "users")
    assert ReportModel.incidents()["by_severity"] == {s: 0 for s in models.SEVERITIES}
    assert ReportModel.activity()["most_performed_actions"] == []


def test_group_counts_keeps_unknown_values():
    conn = shared_db.get_connection()
    conn.execute("INSERT INTO threats (threat_type, threat_value, description, severity, source, "
                 "date_added) VALUES ('URL', 'http://x', 'd', 'Severe', 'feed', '2026-03-01')")
    conn.commit()
    conn.close()
    assert models.group_counts("threats", "severity", models.SEVERITIES) == {
        "Low": 0, "Medium": 0, "High": 0, "Critical": 0, "Severe": 1}


def test_missing_table_raises_operational_error(test_db):
    conn = shared_db.get_connection()
    conn.execute("DROP TABLE logs")
    conn.commit()
    conn.close()
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        ReportModel.activity()


def test_now_format():
    assert len(models.now()) == 19 and models.now()[10] == " "
