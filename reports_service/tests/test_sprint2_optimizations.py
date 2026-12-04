"""Tests for the Sprint II optimisations (reports_service/sprint2/optimizations.py).

Author: Serena Stephan
The optimised model must return exactly what the Sprint I model (with the C1
correction) returns, on the same data, for every report - including empty
tables and values outside the known lists - while using one connection.
"""
import sqlite3

import pytest

import common.db as shared_db
import reports_service.app as reports_app
from reports_service.sprint2 import optimizations
from reports_service.sprint2.corrections import CorrectedReportModel
from reports_service.sprint2.optimizations import OptimizedReportModel

REPORTS = ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"]


@pytest.fixture(autouse=True)
def fresh_connection():
    optimizations.close_connection()
    yield
    optimizations.close_connection()


@pytest.mark.parametrize("name", REPORTS)
def test_same_results_as_sprint1_on_the_seeded_data(seeded, name):
    assert getattr(OptimizedReportModel, name)() == getattr(CorrectedReportModel, name)()


@pytest.mark.parametrize("name", REPORTS)
def test_same_results_on_empty_tables(name):
    assert getattr(OptimizedReportModel, name)() == getattr(CorrectedReportModel, name)()


def test_same_results_with_values_outside_the_known_lists(seeded):
    conn = shared_db.get_connection()
    with conn:
        conn.execute("INSERT INTO incidents (title, description, category, severity, reporter, "
                     "affected_asset, status, created_at) VALUES ('x', 'd', 'Other', 'Severe', "
                     "'a', 'web-01', 'Escalated', '2026-03-01 00:00:00')")
        conn.execute("INSERT INTO threats (threat_type, threat_value, description, severity, "
                     "source, date_added) VALUES ('URL', 'u', 'd', 'Severe', 'f', '2026-03-01')")
        conn.executemany("INSERT INTO logs (username, action, description, severity, service) "
                         "VALUES ('x', ?, 'd', 'Information', 'Users')",
                         [("login_failed",), ("Login_Success",), ("LOGIN_FAILURE_ALERT",),
                          ("ʟOGIN_SUCCESS",)])
    conn.close()
    for name in REPORTS:
        assert getattr(OptimizedReportModel, name)() == getattr(CorrectedReportModel, name)()


def test_activity_login_matching_mirrors_sqlite_like(seeded):
    """LIKE is case-insensitive for ASCII letters only: 'login_failed' matches,
    U+029F (a small-capital L) does not."""
    conn = shared_db.get_connection()
    with conn:
        conn.executemany("INSERT INTO logs (username, action, description, severity, service) "
                         "VALUES ('x', ?, 'd', 'Information', 'Users')",
                         [("login_failed",), ("ʟOGIN_FAILED",)])
    conn.close()
    data = OptimizedReportModel.activity()
    assert data["login_attempts"] == 8 and data["failed_login_attempts"] == 3


def test_one_connection_is_reused_across_reports(seeded, monkeypatch):
    opened = []
    real = shared_db.get_connection

    def counting():
        opened.append(1)
        return real()
    monkeypatch.setattr(shared_db, "get_connection", counting)
    for name in REPORTS * 3:
        getattr(OptimizedReportModel, name)()
    assert len(opened) == 1


def test_new_connection_when_the_database_path_changes(seeded, tmp_path, monkeypatch):
    first = optimizations.connection()
    assert optimizations.connection() is first
    other = tmp_path / "other.db"
    sqlite3.connect(other).close()
    monkeypatch.setattr(shared_db, "DB_PATH", str(other))
    assert optimizations.connection() is not first


def test_install_routes_requests_through_the_optimised_model(client, seeded, auditor_headers,
                                                             optimized):
    assert reports_app.ReportModel is OptimizedReportModel
    resp = client.get("/reports/summary", headers=auditor_headers)
    assert resp.status_code == 200 and resp.get_json()["data"]["total_incidents"] == 5
    optimizations.install(reports_app)                      # idempotent


def test_uninstall_restores_the_previous_model():
    optimizations.install(reports_app)
    optimizations.uninstall(reports_app)
    assert reports_app.ReportModel is CorrectedReportModel
    optimizations.uninstall(reports_app)                    # no-op when not installed


def test_api_results_identical_before_and_after(client, seeded, auditor_headers):
    before = {n: client.get(f"/reports/{n}", headers=auditor_headers).get_json()["data"]
              for n in REPORTS}
    optimizations.install(reports_app)
    try:
        after = {n: client.get(f"/reports/{n}", headers=auditor_headers).get_json()["data"]
                 for n in REPORTS}
    finally:
        optimizations.uninstall(reports_app)
    assert after == before


def test_optimised_missing_table_still_503(client, auditor_headers, optimized):
    conn = shared_db.get_connection()
    conn.execute("DROP TABLE logs")
    conn.commit()
    conn.close()
    assert client.get("/reports/activity", headers=auditor_headers).status_code == 503
