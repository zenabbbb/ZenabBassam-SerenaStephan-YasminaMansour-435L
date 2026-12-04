"""Tests for the Sprint II optimised code paths (playbooks_service/sprint2/optimizations.py).

Author: Serena Stephan

The optimised model and POST routes must behave exactly like Sprint I; these
tests check the optimisation mechanisms and rerun the important API
scenarios with the optimisations installed.
"""
import sqlite3

import pytest

import common.db as shared_db
import playbooks_service.app as playbooks_app
from playbooks_service.models import PlaybookModel
from playbooks_service.sprint2 import optimizations
from playbooks_service.sprint2.optimizations import OptimizedPlaybookModel as Opt


@pytest.fixture(autouse=True)
def close_cached_connection():
    yield
    optimizations.close_connection()   # do not leave the per-thread connection open


@pytest.fixture
def optimized():
    optimizations.install(playbooks_app)
    yield
    optimizations.uninstall(playbooks_app)


def test_install_and_uninstall_switch_code_paths():
    views = playbooks_app.app.view_functions
    originals = views["add_playbook"], views["add_action"]
    optimizations.install(playbooks_app)
    assert playbooks_app.PlaybookModel is Opt
    assert views["add_playbook"] is not originals[0] and views["add_action"] is not originals[1]
    optimizations.install(playbooks_app)   # idempotent
    optimizations.uninstall(playbooks_app)
    assert playbooks_app.PlaybookModel is PlaybookModel
    assert (views["add_playbook"], views["add_action"]) == originals


def test_o1_connection_reused_and_renewed_when_database_changes(tmp_path, monkeypatch):
    first = optimizations.connection()
    assert optimizations.connection() is first
    monkeypatch.setattr(shared_db, "DB_PATH", str(tmp_path / "other.db"))
    assert optimizations.connection() is not first


def test_o1_add_action_request_opens_one_connection(optimized, client, seeded, analyst_headers,
                                                    monkeypatch):
    optimizations.close_connection()
    opened = []
    real = shared_db.get_connection
    monkeypatch.setattr(shared_db, "get_connection", lambda: opened.append(1) or real())
    for body in ({"description": "a"}, {"description": "b", "step_number": 9,
                                         "assigned_user_id": 2}):
        assert client.post("/playbooks/2/actions", json=body,
                           headers=analyst_headers).status_code == 201
    assert len(opened) == 1          # Sprint I: 3 to 5 per request


def test_o3_create_and_add_action_return_stored_rows():
    pb = Opt.create("P", "d", "Phishing", "High", 1)
    assert pb == PlaybookModel.get_by_id(pb["id"])
    action = Opt.add_action(pb["id"], "a", 3, 2)
    assert action == PlaybookModel.get_action(action["id"])


def test_o2_auto_numbering_inside_insert():
    pb = Opt.create("P", "d", "Phishing", "High", 1)
    assert Opt.add_action(pb["id"], "first", None, None)["step_number"] == 1
    Opt.add_action(pb["id"], "fifth", 5, None)
    assert Opt.add_action(pb["id"], "next", None, None)["step_number"] == 6


def test_o2_duplicate_step_raises_and_rolls_back():
    pb = Opt.create("P", "d", "Phishing", "High", 1)
    Opt.add_action(pb["id"], "a", 1, None)
    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
        Opt.add_action(pb["id"], "b", 1, None)
    assert len(Opt.get_actions(pb["id"])) == 1
    assert Opt.add_action(pb["id"], "c", 2, None)["step_number"] == 2   # connection still usable


def test_read_methods_match_sprint1(seeded):
    assert Opt.get_all() == PlaybookModel.get_all()
    assert Opt.get_actions(1) == PlaybookModel.get_actions(1)
    assert Opt.find_by_name("PHISHING RESPONSE") == PlaybookModel.find_by_name("phishing response")
    assert Opt.next_step(1) == PlaybookModel.next_step(1) == 4
    assert Opt.step_exists(1, 2) and not Opt.step_exists(1, 9)
    assert Opt.user_exists(1) and not Opt.user_exists(50)


def test_update_status_and_delete(seeded):
    assert Opt.update_action_status(1, "Completed")["completion_date"]
    assert Opt.update_action_status(999, "Completed") is None
    Opt.delete(1)
    assert Opt.get_by_id(1) is None and Opt.get_actions(1) == []


# ---- API behaviour with the optimisations installed -------------------------
def test_api_full_cycle(optimized, client, seeded, admin_headers, analyst_headers, audit_log):
    resp = client.post("/playbooks/1/actions", json={"description": "Notify users"},
                       headers=analyst_headers)
    assert resp.status_code == 201 and resp.get_json()["action"]["step_number"] == 4
    assert audit_log[-1]["description"] == "Action 4 (step 4) added to playbook 1"
    assert len(client.get("/playbooks/1", headers=analyst_headers).get_json()
               ["playbook"]["actions"]) == 4
    assert client.put("/actions/4/status", json={"status": "Completed"},
                      headers=analyst_headers).status_code == 200
    assert client.delete("/playbooks/1", headers=admin_headers).get_json()["actions_deleted"] == 4


def test_api_duplicate_step_409_same_message(optimized, client, seeded, analyst_headers):
    resp = client.post("/playbooks/1/actions", json={"description": "x", "step_number": "2"},
                       headers=analyst_headers)
    assert resp.status_code == 409
    assert resp.get_json()["message"] == "Step 2 already exists in this playbook"


@pytest.mark.parametrize("body, code", [
    ({"description": "x", "step_number": 0}, 400),
    ({"description": "x", "assigned_user_id": 999}, 400),
    ({"description": ""}, 400),
    ({"description": "d" * 501}, 400)])
def test_api_action_validation_unchanged(optimized, client, seeded, analyst_headers, body, code):
    assert client.post("/playbooks/1/actions", json=body,
                       headers=analyst_headers).status_code == code


def test_api_create_playbook_and_duplicate(optimized, client, admin_headers, valid_playbook,
                                           audit_log):
    assert client.post("/playbooks", json=valid_playbook, headers=admin_headers).status_code == 201
    assert audit_log[-1]["action"] == "PLAYBOOK_CREATED"
    valid_playbook["name"] = valid_playbook["name"].upper()
    assert client.post("/playbooks", json=valid_playbook, headers=admin_headers).status_code == 409
    assert client.post("/playbooks", json={"name": "x"}, headers=admin_headers).status_code == 400


def test_api_name_race_is_409(optimized, client, admin_headers, valid_playbook, monkeypatch):
    client.post("/playbooks", json=valid_playbook, headers=admin_headers)
    # simulate the race: the pre-check does not see the row the other request inserted
    monkeypatch.setattr(Opt, "find_by_name", staticmethod(lambda name: None))
    resp = client.post("/playbooks", json=valid_playbook, headers=admin_headers)
    assert resp.status_code == 409


def test_api_missing_playbook_and_roles(optimized, client, analyst_headers, auditor_headers):
    assert client.post("/playbooks/5/actions", json={"description": "x"},
                       headers=analyst_headers).status_code == 404
    assert client.post("/playbooks/5/actions", json={"description": "x"},
                       headers=auditor_headers).status_code == 403
    assert client.post("/playbooks", json={}, headers=analyst_headers).status_code == 403
