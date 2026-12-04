"""API tests for the Sprint I Playbooks routes (Flask test client).

Author: Serena Stephan
Every endpoint is exercised with success and error scenarios: validation
(400), authentication (401), role checks (403), missing records (404),
conflicts (409) and the audit events written on success.
"""
import pytest


# ---- POST /playbooks ----------------------------------------------------------
def test_create_playbook_201(client, admin_headers, valid_playbook, audit_log):
    resp = client.post("/playbooks", json=valid_playbook, headers=admin_headers)
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["playbook"]["name"] == "Phishing Response" and body["playbook"]["created_by"] == 1
    assert audit_log[-1]["action"] == "PLAYBOOK_CREATED"
    assert audit_log[-1]["service"] == "Playbooks"


def test_create_playbook_normalises_severity_and_trims(client, admin_headers, valid_playbook):
    valid_playbook.update(name="  Spaced  ", severity="critical")
    pb = client.post("/playbooks", json=valid_playbook, headers=admin_headers).get_json()["playbook"]
    assert pb["name"] == "Spaced" and pb["severity"] == "Critical"


@pytest.mark.parametrize("change, fragment", [
    ({"name": ""}, "name is required"),
    ({"name": None}, "name is required"),
    ({"description": "   "}, "description is required"),
    ({"incident_category": 5}, "incident_category is required"),
    ({"name": "x" * 101}, "at most 100 characters"),
    ({"incident_category": "c" * 101}, "at most 100 characters"),
    ({"description": "d" * 1001}, "at most 1000 characters"),
    ({"severity": "urgent"}, "severity must be one of"),
    ({"severity": None}, "severity must be one of")])
def test_create_playbook_validation_400(client, admin_headers, valid_playbook, change, fragment):
    valid_playbook.update(change)
    resp = client.post("/playbooks", json=valid_playbook, headers=admin_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


@pytest.mark.parametrize("raw", ["not json", "[1, 2]", ""])
def test_create_playbook_invalid_json_400(client, admin_headers, raw):
    resp = client.post("/playbooks", data=raw, content_type="application/json",
                       headers=admin_headers)
    assert resp.status_code == 400 and "valid JSON" in resp.get_json()["message"]


def test_create_playbook_duplicate_name_409_case_insensitive(client, admin_headers, valid_playbook):
    assert client.post("/playbooks", json=valid_playbook, headers=admin_headers).status_code == 201
    valid_playbook["name"] = "PHISHING response"
    resp = client.post("/playbooks", json=valid_playbook, headers=admin_headers)
    assert resp.status_code == 409 and "already exists" in resp.get_json()["message"]


def test_create_playbook_roles(client, analyst_headers, auditor_headers, user_headers,
                               valid_playbook, audit_log):
    assert client.post("/playbooks", json=valid_playbook).status_code == 401
    for headers in (analyst_headers, auditor_headers, user_headers):
        assert client.post("/playbooks", json=valid_playbook, headers=headers).status_code == 403
    assert audit_log[-1]["action"] == "UNAUTHORIZED_ACCESS"


def test_invalid_and_expired_tokens_401(client, expired_headers):
    resp = client.get("/playbooks", headers={"Authorization": "Bearer not.a.jwt"})
    assert resp.status_code == 401 and resp.get_json()["message"] == "Invalid token"
    resp = client.get("/playbooks", headers=expired_headers)
    assert resp.status_code == 401 and resp.get_json()["message"] == "Token expired"
    resp = client.get("/playbooks", headers={"Authorization": "Basic abc"})
    assert resp.status_code == 401


# ---- GET /playbooks, GET /playbooks/<id> -----------------------------------------
def test_list_playbooks_all_read_roles(client, seeded, admin_headers, analyst_headers,
                                       auditor_headers):
    for headers in (admin_headers, analyst_headers, auditor_headers):
        body = client.get("/playbooks", headers=headers).get_json()
        assert body["count"] == 3 and [p["id"] for p in body["playbooks"]] == [1, 2, 3]


def test_list_playbooks_regular_user_403(client, user_headers):
    assert client.get("/playbooks", headers=user_headers).status_code == 403


def test_list_playbooks_empty(client, analyst_headers):
    assert client.get("/playbooks", headers=analyst_headers).get_json() == {
        "status": "success", "count": 0, "playbooks": []}


def test_get_playbook_with_actions_in_order(client, seeded, auditor_headers):
    pb = client.get("/playbooks/1", headers=auditor_headers).get_json()["playbook"]
    assert [a["step_number"] for a in pb["actions"]] == [1, 2, 3]
    assert pb["actions"][0]["description"] == "Block sender domain"


def test_get_playbook_404(client, analyst_headers):
    resp = client.get("/playbooks/42", headers=analyst_headers)
    assert resp.status_code == 404 and resp.get_json()["message"] == "Playbook not found"


# ---- POST /playbooks/<id>/actions ------------------------------------------------
def test_add_action_auto_numbers_steps(client, seeded, analyst_headers, audit_log):
    resp = client.post("/playbooks/1/actions", json={"description": "Notify users"},
                       headers=analyst_headers)
    assert resp.status_code == 201 and resp.get_json()["action"]["step_number"] == 4
    assert audit_log[-1]["action"] == "ACTION_ADDED"


@pytest.mark.parametrize("step", [7, "7", " 7 "])
def test_add_action_explicit_step(client, seeded, admin_headers, step):
    resp = client.post("/playbooks/2/actions", json={"description": "x", "step_number": step},
                       headers=admin_headers)
    assert resp.status_code == 201 and resp.get_json()["action"]["step_number"] == 7


def test_add_action_assigned_user(client, seeded, analyst_headers):
    resp = client.post("/playbooks/2/actions", json={"description": "x", "assigned_user_id": "2"},
                       headers=analyst_headers)
    assert resp.status_code == 201 and resp.get_json()["action"]["assigned_user_id"] == 2


@pytest.mark.parametrize("body, fragment", [
    ({}, "description is required"),
    ({"description": " "}, "description is required"),
    ({"description": "d" * 501}, "at most 500 characters"),
    ({"description": "x", "step_number": 0}, "positive integer"),
    ({"description": "x", "step_number": "-1"}, "positive integer"),
    ({"description": "x", "step_number": "two"}, "positive integer"),
    ({"description": "x", "step_number": True}, "positive integer"),
    ({"description": "x", "step_number": 1.5}, "positive integer"),
    ({"description": "x", "assigned_user_id": 999}, "existing user"),
    ({"description": "x", "assigned_user_id": "abc"}, "existing user")])
def test_add_action_validation_400(client, seeded, analyst_headers, body, fragment):
    resp = client.post("/playbooks/2/actions", json=body, headers=analyst_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


def test_add_action_invalid_json_400(client, seeded, analyst_headers):
    resp = client.post("/playbooks/2/actions", data="{bad", content_type="application/json",
                       headers=analyst_headers)
    assert resp.status_code == 400


def test_add_action_duplicate_step_409(client, seeded, analyst_headers):
    resp = client.post("/playbooks/1/actions", json={"description": "x", "step_number": 2},
                       headers=analyst_headers)
    assert resp.status_code == 409 and resp.get_json()["message"] == \
        "Step 2 already exists in this playbook"


def test_add_action_missing_playbook_404(client, analyst_headers):
    resp = client.post("/playbooks/9/actions", json={"description": "x"}, headers=analyst_headers)
    assert resp.status_code == 404


def test_add_action_roles(client, seeded, auditor_headers, user_headers):
    for headers in (auditor_headers, user_headers):
        assert client.post("/playbooks/1/actions", json={"description": "x"},
                           headers=headers).status_code == 403


# ---- PUT /actions/<id>/status ----------------------------------------------------
def test_update_status_completed_then_back(client, seeded, analyst_headers, audit_log):
    resp = client.put("/actions/1/status", json={"status": "completed"}, headers=analyst_headers)
    action = resp.get_json()["action"]
    assert resp.status_code == 200 and action["status"] == "Completed"
    assert action["completion_date"]
    assert "from Pending to Completed" in audit_log[-1]["description"]
    action = client.put("/actions/1/status", json={"status": "In Progress"},
                        headers=analyst_headers).get_json()["action"]
    assert action["completion_date"] is None


@pytest.mark.parametrize("body", [{"status": "Done"}, {}, {"status": 1}])
def test_update_status_invalid_400(client, seeded, analyst_headers, body):
    assert client.put("/actions/1/status", json=body, headers=analyst_headers).status_code == 400


def test_update_status_not_json_400(client, seeded, analyst_headers):
    assert client.put("/actions/1/status", data="x", content_type="application/json",
                      headers=analyst_headers).status_code == 400


def test_update_status_missing_action_404(client, analyst_headers):
    assert client.put("/actions/77/status", json={"status": "Completed"},
                      headers=analyst_headers).status_code == 404


def test_update_status_auditor_403(client, seeded, auditor_headers):
    assert client.put("/actions/1/status", json={"status": "Completed"},
                      headers=auditor_headers).status_code == 403


# ---- DELETE /playbooks/<id> ------------------------------------------------------
def test_delete_playbook_with_actions(client, seeded, admin_headers, analyst_headers, audit_log):
    resp = client.delete("/playbooks/1", headers=admin_headers)
    assert resp.status_code == 200 and resp.get_json()["actions_deleted"] == 3
    assert audit_log[-1]["action"] == "PLAYBOOK_DELETED" and audit_log[-1]["severity"] == "Warning"
    assert client.get("/playbooks/1", headers=analyst_headers).status_code == 404
    assert client.put("/actions/1/status", json={"status": "Completed"},
                      headers=analyst_headers).status_code == 404     # cascaded


def test_delete_playbook_404_and_403(client, seeded, admin_headers, analyst_headers):
    assert client.delete("/playbooks/99", headers=admin_headers).status_code == 404
    assert client.delete("/playbooks/2", headers=analyst_headers).status_code == 403
