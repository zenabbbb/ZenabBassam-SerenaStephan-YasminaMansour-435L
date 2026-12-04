"""Tests for the Sprint I routes of reports_service/app.py.

Author: Serena Stephan
Authentication (401), role-based access (403, logged to Audit), the response
envelope and the audit event of every report. The `sprint1_code` tests run
the unchanged Sprint I model and run_report(), so they document Sprint I.
"""
import pytest

REPORTS = [("summary", "Security Summary"), ("incidents", "Incident"), ("assets", "Asset"),
           ("threats", "Threat"), ("vulnerabilities", "Vulnerability"), ("activity", "Activity")]


@pytest.mark.parametrize("path,title", REPORTS)
def test_admin_gets_every_report(client, seeded, admin_headers, audit_log, path, title):
    resp = client.get(f"/reports/{path}", headers=admin_headers)
    body = resp.get_json()
    assert resp.status_code == 200 and body["status"] == "success"
    assert body["report"] == title and len(body["generated_at"]) == 19
    assert audit_log[-1]["action"] == "REPORT_GENERATED"
    assert audit_log[-1]["description"] == f"{title} report generated"
    assert audit_log[-1]["service"] == "Reports"


@pytest.mark.parametrize("path,title", REPORTS)
def test_auditor_gets_every_report(client, seeded, auditor_headers, path, title):
    assert client.get(f"/reports/{path}", headers=auditor_headers).status_code == 200


@pytest.mark.parametrize("path", [p for p, _ in REPORTS])
def test_analyst_and_regular_user_are_forbidden(client, analyst_headers, user_headers,
                                                audit_log, path):
    for headers in (analyst_headers, user_headers):
        resp = client.get(f"/reports/{path}", headers=headers)
        assert resp.status_code == 403
    assert [e["action"] for e in audit_log] == ["UNAUTHORIZED_ACCESS"] * 2


def test_missing_invalid_and_expired_tokens_are_401(client, expired_headers):
    assert client.get("/reports/summary").status_code == 401
    resp = client.get("/reports/summary", headers={"Authorization": "Bearer not-a-jwt"})
    assert resp.status_code == 401 and resp.get_json()["message"] == "Invalid token"
    resp = client.get("/reports/summary", headers=expired_headers)
    assert resp.status_code == 401 and resp.get_json()["message"] == "Token expired"


def test_report_data_is_in_the_envelope(client, seeded, admin_headers):
    data = client.get("/reports/summary", headers=admin_headers).get_json()["data"]
    assert data["total_incidents"] == 5 and data["open_vulnerabilities"] == 3


def test_sprint1_missing_table_is_503(client, admin_headers, sprint1_code, test_db):
    import common.db as shared_db
    conn = shared_db.get_connection()
    conn.execute("DROP TABLE vulnerabilities")
    conn.commit()
    conn.close()
    resp = client.get("/reports/vulnerabilities", headers=admin_headers)
    assert resp.status_code == 503
    assert "required table is missing" in resp.get_json()["message"]


def test_sprint1_activity_route_reports_blocked_logins_as_successful(client, seeded,
                                                                     admin_headers,
                                                                     sprint1_code):
    data = client.get("/reports/activity", headers=admin_headers).get_json()["data"]
    assert data["successful_logins"] == 5 and "blocked_login_attempts" not in data
