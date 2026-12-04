"""Tests for the Sprint II corrections (reports_service/sprint2/corrections.py).

Author: Serena Stephan
  C1  successful_logins counts LOGIN_SUCCESS only; blocked attempts are reported
      separately (Sprint I counted them as successful).
  C2  database errors: lock / busy / missing table -> 503 + Retry-After;
      a permanent fault such as text that is not valid UTF-8 -> generic 500.
Each fix is shown against the Sprint I behaviour on the same data.
"""
import sqlite3

import pytest

import common.db as shared_db
import reports_service.app as reports_app
from reports_service import models
from reports_service.sprint2 import corrections
from reports_service.sprint2.corrections import CorrectedReportModel


# ---------------------------------------------------------------- C1
def test_c1_successful_logins_counts_login_success_only(seeded):
    data = CorrectedReportModel.activity()
    assert data["successful_logins"] == 3              # Sprint I: 5
    assert data["blocked_login_attempts"] == 2
    assert data["failed_login_attempts"] == 2 and data["login_attempts"] == 7
    assert models.ReportModel.activity()["successful_logins"] == 5   # the Sprint I bug


def test_c1_other_reports_are_unchanged(seeded):
    for name in ("summary", "incidents", "assets", "threats", "vulnerabilities"):
        assert getattr(CorrectedReportModel, name)() == getattr(models.ReportModel, name)()
    sprint1 = models.ReportModel.activity()
    corrected = CorrectedReportModel.activity()
    for key in ("total_activities", "login_attempts", "failed_login_attempts",
                "most_performed_actions", "recent_activities"):
        assert corrected[key] == sprint1[key]


def test_c1_through_the_api(client, seeded, auditor_headers):
    data = client.get("/reports/activity", headers=auditor_headers).get_json()["data"]
    assert data["successful_logins"] == 3 and data["blocked_login_attempts"] == 2


def test_c1_only_blocked_logins(client, auditor_headers):
    conn = shared_db.get_connection()
    conn.executemany("INSERT INTO logs (username, action, description, severity, service) "
                     "VALUES ('locked.user', 'LOGIN_BLOCKED', 'account Locked', 'Warning', "
                     "'Users')", [()] * 4)
    conn.commit()
    conn.close()
    data = client.get("/reports/activity", headers=auditor_headers).get_json()["data"]
    assert data["successful_logins"] == 0 and data["blocked_login_attempts"] == 4


def test_install_and_uninstall_switch_model_and_run_report():
    assert reports_app.ReportModel is CorrectedReportModel
    corrections.uninstall(reports_app)
    try:
        assert reports_app.ReportModel is models.ReportModel
        corrections.uninstall(reports_app)                  # second call is a no-op
    finally:
        corrections.install(reports_app)
    corrections.install(reports_app)                        # idempotent
    assert reports_app.ReportModel is CorrectedReportModel


# ---------------------------------------------------------------- C2
@pytest.mark.parametrize("message,transient", [
    ("database is locked", True), ("database table is locked", True),
    ("unable to open database file", True), ("no such table: logs", True),
    ("Could not decode to UTF-8 column 'asset_type' with text 'x'", False),
    ("no such column: foo", False), ("integer overflow", False)])
def test_c2_classification(message, transient):
    assert corrections.is_transient(sqlite3.OperationalError(message)) is transient


def _short_busy_timeout(monkeypatch):
    real = shared_db.get_connection

    def short():                                # Sprint I waits 10 s; 0.2 s for the tests
        conn = real()
        conn.execute("PRAGMA busy_timeout = 200")
        return conn
    monkeypatch.setattr(shared_db, "get_connection", short)
    monkeypatch.setattr(models, "get_connection", short)


@pytest.fixture
def exclusive_lock(seeded):
    """Another process holds an exclusive lock: in WAL mode even readers wait."""
    holder = sqlite3.connect(shared_db.DB_PATH, isolation_level=None)
    holder.execute("PRAGMA locking_mode = EXCLUSIVE")
    holder.execute("BEGIN EXCLUSIVE")
    holder.execute("UPDATE assets SET status = status WHERE id = 1")
    yield
    holder.execute("ROLLBACK")
    holder.close()


def test_c2_database_locked_is_503_with_retry_after(client, auditor_headers, monkeypatch,
                                                    exclusive_lock):
    _short_busy_timeout(monkeypatch)
    resp = client.get("/reports/summary", headers=auditor_headers)
    body = resp.get_json()
    assert resp.status_code == 503 and resp.headers["Retry-After"] == "5"
    assert "locked or busy" in body["message"] and len(body["incident_id"]) == 12
    assert "database is locked" not in resp.get_data(as_text=True)


def test_c2_missing_table_is_503_with_explanation(client, auditor_headers):
    conn = shared_db.get_connection()
    conn.execute("DROP TABLE threats")
    conn.commit()
    conn.close()
    resp = client.get("/reports/threats", headers=auditor_headers)
    assert resp.status_code == 503 and resp.headers["Retry-After"] == "5"
    assert "has not been created yet" in resp.get_json()["message"]


def insert_legacy_asset(asset_type_bytes=b"\xc9quipement r\xe9seau"):
    """An asset imported with Windows-1252 text: the bytes are not valid UTF-8."""
    conn = shared_db.get_connection()
    conn.execute("INSERT INTO assets (name, asset_type, ip_address, department, owner, "
                 "criticality) VALUES ('legacy-switch', CAST(? AS TEXT), '10.9.9.9', 'IT', "
                 "'it', 'Medium')", (asset_type_bytes,))
    conn.commit()
    conn.close()


def test_c2_undecodable_text_is_generic_500(client, seeded, admin_headers, caplog):
    insert_legacy_asset()
    resp = client.get("/reports/assets", headers=admin_headers)
    body = resp.get_json()
    assert resp.status_code == 500 and len(body["incident_id"]) == 12
    assert "Retry-After" not in resp.headers
    text = resp.get_data(as_text=True)
    assert "UTF-8" not in text and "OperationalError" not in text and "Traceback" not in text
    assert body["incident_id"] in caplog.text and "OperationalError" in caplog.text


def test_c2_sprint1_answered_the_same_fault_with_a_misleading_503(client, seeded,
                                                                  admin_headers, sprint1_code):
    insert_legacy_asset()
    resp = client.get("/reports/assets", headers=admin_headers)
    assert resp.status_code == 503
    assert "missing or the database is busy" in resp.get_json()["message"]


def test_c2_other_reports_still_work_with_the_legacy_row(client, seeded, admin_headers):
    insert_legacy_asset()
    resp = client.get("/reports/summary", headers=admin_headers)
    assert resp.status_code == 200 and resp.get_json()["data"]["assets"] == 4


def test_c2_no_report_audit_event_when_the_report_fails(client, seeded, admin_headers,
                                                        audit_log):
    insert_legacy_asset()
    client.get("/reports/assets", headers=admin_headers)
    assert "REPORT_GENERATED" not in [e["action"] for e in audit_log]
