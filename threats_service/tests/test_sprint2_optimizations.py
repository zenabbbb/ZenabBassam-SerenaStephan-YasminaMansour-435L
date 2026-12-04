"""Tests for the Sprint II optimised code paths (threats_service/sprint2/optimizations.py).

Author: Serena Stephan

The optimised model and POST route must behave exactly like Sprint I; these
tests run the important API scenarios with the optimisations installed and
check the optimisation mechanisms themselves.
"""
import sqlite3

import pytest

import threats_service.app as threats_app
from threats_service.models import ThreatModel
from threats_service.sprint2 import optimizations
from threats_service.sprint2.optimizations import OptimizedThreatModel


@pytest.fixture(autouse=True)
def close_cached_connection():
    yield
    optimizations.close_connection()   # do not leave the per-thread connection open


@pytest.fixture
def optimized():
    optimizations.install(threats_app)
    yield
    optimizations.uninstall(threats_app)


def test_install_and_uninstall_switch_code_paths():
    original_view = threats_app.app.view_functions["add_threat"]
    optimizations.install(threats_app)
    assert threats_app.ThreatModel is OptimizedThreatModel
    assert threats_app.app.view_functions["add_threat"] is not original_view
    optimizations.install(threats_app)   # idempotent
    optimizations.uninstall(threats_app)
    assert threats_app.ThreatModel is ThreatModel
    assert threats_app.app.view_functions["add_threat"] is original_view


def test_o1_connection_is_reused_within_a_thread():
    assert optimizations.connection() is optimizations.connection()


def test_o1_new_connection_when_database_path_changes(tmp_path, monkeypatch):
    import common.db as shared_db
    first = optimizations.connection()
    monkeypatch.setattr(shared_db, "DB_PATH", str(tmp_path / "other.db"))
    assert optimizations.connection() is not first


def test_o3_create_returns_stored_row_in_one_statement():
    row = OptimizedThreatModel.create("Domain", "o3.example.com", "d", "Low", "s")
    assert row == ThreatModel.get_by_id(row["id"])     # same data as Sprint I read-back


def test_o2_duplicate_still_raises_and_rolls_back():
    OptimizedThreatModel.create("Domain", "dup.example.com", "d", "Low", "s")
    with pytest.raises(sqlite3.IntegrityError):
        OptimizedThreatModel.create("Domain", "dup.example.com", "x", "High", "s")
    assert len(OptimizedThreatModel.get_all()) == 1
    # the connection is usable after the failed insert (transaction rolled back)
    assert OptimizedThreatModel.create("Domain", "next.example.com", "d", "Low", "s")["id"] == 2


def test_update_whitelist_and_missing_row():
    row = OptimizedThreatModel.create("Domain", "u.example.com", "old", "Low", "s")
    updated = OptimizedThreatModel.update(row["id"], {"description": "new", "threat_value": "x"})
    assert updated["description"] == "new" and updated["threat_value"] == "u.example.com"
    assert OptimizedThreatModel.update(999, {"description": "x"}) is None


def test_search_matches_sprint1_results(seeded):
    for kwargs in ({"value": "198.51"}, {"source": "phish"}, {"threat_type": "File Hash"},
                   {"severity": "Critical"}, {}):
        assert OptimizedThreatModel.search(**kwargs) == ThreatModel.search(**kwargs)


# ---- API behaviour with the optimisations installed -------------------------
def test_api_create_and_duplicate_409_with_existing_id(optimized, client, admin_headers,
                                                       valid_threat, audit_log):
    assert client.post("/threats", json=valid_threat, headers=admin_headers).status_code == 201
    assert audit_log[-1]["action"] == "THREAT_CREATED"
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 409
    assert resp.get_json()["message"] == "This threat indicator already exists (ID 1)"


@pytest.mark.parametrize("body, fragment", [
    ({}, "non-empty JSON object"),
    ({"threat_type": "IP Address"}, "Missing required fields"),
    ({"threat_type": "URL", "threat_value": "x", "description": "d", "severity": "Low",
      "source": "s"}, "Invalid threat type"),
    ({"threat_type": "IP Address", "threat_value": "1.2.3", "description": "d",
      "severity": "Low", "source": "s"}, "Invalid IP address format")])
def test_api_validation_unchanged(optimized, client, admin_headers, body, fragment):
    resp = client.post("/threats", json=body, headers=admin_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


def test_api_roles_still_enforced(optimized, client, analyst_headers, valid_threat):
    assert client.post("/threats", json=valid_threat).status_code == 401
    assert client.post("/threats", json=valid_threat, headers=analyst_headers).status_code == 403


def test_api_read_update_delete_cycle(optimized, client, admin_headers, seeded):
    assert client.get("/threats", headers=admin_headers).get_json()["count"] == 3
    resp = client.put("/threats/2", json={"severity": "low"}, headers=admin_headers)
    assert resp.status_code == 200 and resp.get_json()["threat"]["severity"] == "Low"
    assert client.delete("/threats/2", headers=admin_headers).status_code == 200
    assert client.get("/threats/2", headers=admin_headers).status_code == 404
