"""Tests for the Sprint II input guard (playbooks_service/sprint2/input_guard.py).

Author: Serena Stephan

Each Sprint I bug is shown twice: with the guard switched off the request
ends in a 500 (the generic handler hides the exception), with the guard on
(as deployed by serve.py) it is a 400 or 409 with a clear message.
"""
import pytest

import playbooks_service.app as playbooks_app
from playbooks_service.models import PlaybookModel
from playbooks_service.sprint2.input_guard import SQLITE_MAX_INT, strict_int

HUGE = 10 ** 20


@pytest.fixture
def guard_off():
    playbooks_app.app.config["PLAYBOOKS_INPUT_GUARD"] = False


@pytest.mark.parametrize("value, expected", [
    (3, 3), ("12", 12), (" 4 ", 4), ("²", None), ("①", None), (True, None),
    (HUGE, None), (str(HUGE), None), (SQLITE_MAX_INT, SQLITE_MAX_INT), ("x", None), (1.0, None)])
def test_strict_int(value, expected):
    assert strict_int(value) == expected


# ---- B1: superscript digits ---------------------------------------------------
@pytest.mark.parametrize("field", ["step_number", "assigned_user_id"])
def test_b1_sprint1_returns_500(guard_off, client, seeded, analyst_headers, field):
    resp = client.post("/playbooks/1/actions", json={"description": "x", field: "²"},
                       headers=analyst_headers)
    assert resp.status_code == 500 and "incident_id" in resp.get_json()


@pytest.mark.parametrize("field", ["step_number", "assigned_user_id"])
def test_b1_guard_returns_400(client, seeded, analyst_headers, field):
    resp = client.post("/playbooks/1/actions", json={"description": "x", field: "²"},
                       headers=analyst_headers)
    assert resp.status_code == 400
    assert resp.get_json()["message"] == f"{field} must be a positive integer written with the digits 0-9"


# ---- B2: numbers beyond SQLite's INTEGER range --------------------------------
@pytest.mark.parametrize("method, url", [
    ("get", "/playbooks/99999999999999999999"),
    ("delete", "/playbooks/99999999999999999999"),
    ("put", "/actions/99999999999999999999/status")])
def test_b2_url_id_sprint1_500_guard_400(client, admin_headers, method, url):
    playbooks_app.app.config["PLAYBOOKS_INPUT_GUARD"] = False
    kwargs = {"headers": admin_headers, "json": {"status": "Completed"}}
    assert getattr(client, method)(url, **kwargs).status_code == 500
    playbooks_app.app.config["PLAYBOOKS_INPUT_GUARD"] = True
    resp = getattr(client, method)(url, **kwargs)
    assert resp.status_code == 400 and "out of range" in resp.get_json()["message"]


@pytest.mark.parametrize("value", [HUGE, str(HUGE)])
def test_b2_huge_step_number(client, seeded, analyst_headers, value):
    playbooks_app.app.config["PLAYBOOKS_INPUT_GUARD"] = False
    body = {"description": "x", "step_number": value}
    assert client.post("/playbooks/1/actions", json=body,
                       headers=analyst_headers).status_code == 500
    playbooks_app.app.config["PLAYBOOKS_INPUT_GUARD"] = True
    resp = client.post("/playbooks/1/actions", json=body, headers=analyst_headers)
    assert resp.status_code == 400
    assert resp.get_json()["message"] == f"step_number is out of range (maximum {SQLITE_MAX_INT})"


def test_b2_huge_assigned_user(client, seeded, analyst_headers):
    resp = client.post("/playbooks/1/actions", json={"description": "x", "assigned_user_id": HUGE},
                       headers=analyst_headers)
    assert resp.status_code == 400 and "assigned_user_id is out of range" in resp.get_json()["message"]


def test_guard_leaves_valid_and_sprint1_invalid_input_alone(client, seeded, analyst_headers):
    ok = client.post("/playbooks/1/actions", json={"description": "x", "step_number": SQLITE_MAX_INT},
                     headers=analyst_headers)
    assert ok.status_code == 201
    resp = client.post("/playbooks/1/actions", json={"description": "x", "step_number": "abc"},
                       headers=analyst_headers)
    assert resp.get_json()["message"] == "step_number must be a positive integer"  # Sprint I text


# ---- B3: duplicate-name race on the Sprint I route -----------------------------
def test_b3_name_race_is_409_not_500(client, admin_headers, valid_playbook, monkeypatch):
    assert client.post("/playbooks", json=valid_playbook, headers=admin_headers).status_code == 201
    # the other request's row is not yet visible to find_by_name: Sprint I INSERT fails on UNIQUE
    monkeypatch.setattr(PlaybookModel, "find_by_name", staticmethod(lambda name: None))
    resp = client.post("/playbooks", json=valid_playbook, headers=admin_headers)
    assert resp.status_code == 409
    assert "conflicts with an existing record" in resp.get_json()["message"]
