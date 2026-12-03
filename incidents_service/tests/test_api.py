"""API tests: every Sprint I route, role and error case.

Author: Yasmina Mansour
"""
import pytest
import requests

from incidents_service.models import STATUS_FLOW, IncidentModel
from incidents_service.sprint2.optimizations import dispatcher
from incidents_service.tests.conftest import add_asset, incident_body


@pytest.mark.parametrize("who", ["admin", "alice"])
def test_create_incident(client, accounts, events, who):
    asset = add_asset("web-01")
    response = client.post("/incidents", headers=accounts[who][1],
                           json=incident_body(severity="critical"))
    created = response.get_json()["incident"]
    assert response.status_code == 201
    assert (created["severity"], created["asset_id"], created["reporter"]) == (
        "Critical", asset, who)
    dispatcher.flush()
    assert events[-1]["action"] == "INCIDENT_CREATED"
    assert events[-1]["severity"] == "Critical"


@pytest.mark.parametrize("change", [
    {"title": ""}, {"description": " "}, {"severity": "Huge"},
    {"category": "Gossip"}, {"title": None}, {"title": 5},
    {"description": {"a": 1}}, {"affected_asset": ["a"]},
    {"affected_asset": ""},
])
def test_create_invalid_is_400(client, accounts, change):
    response = client.post("/incidents", headers=accounts["admin"][1],
                           json=incident_body(**change))
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


@pytest.mark.parametrize("raw", ["not json", "[1]", ""])
def test_malformed_body_is_400(client, accounts, incident, raw):
    for method, path in (("post", "/incidents"),
                         ("put", f"/incidents/{incident['id']}/status"),
                         ("put", f"/incidents/{incident['id']}/assign"),
                         ("post", f"/incidents/{incident['id']}/notes")):
        response = getattr(client, method)(
            path, headers=accounts["admin"][1], data=raw,
            content_type="application/json")
        assert response.status_code == 400, path


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer bad"])
@pytest.mark.parametrize("method,path", [
    ("get", "/incidents"), ("post", "/incidents"), ("get", "/incidents/1"),
    ("put", "/incidents/1/assign"), ("put", "/incidents/1/status"),
    ("post", "/incidents/1/notes"), ("get", "/incidents/analytics"),
    ("get", "/incidents/circuit"),
])
def test_no_valid_token_is_401(client, method, path, header):
    headers = {"Authorization": header} if header else {}
    assert getattr(client, method)(path, headers=headers).status_code == 401


@pytest.mark.parametrize("method,path,allowed", [
    ("get", "/incidents", {"admin", "auditor"}),
    ("get", "/incidents/{id}", {"admin", "analyst", "auditor", "alice"}),
    ("post", "/incidents", {"admin", "alice"}),
    ("put", "/incidents/{id}/assign", {"admin"}),
    ("put", "/incidents/{id}/status", {"admin", "analyst"}),
    ("post", "/incidents/{id}/notes", {"admin", "analyst"}),
    ("get", "/incidents/analytics", {"admin", "analyst", "auditor"}),
    ("get", "/incidents/circuit", {"admin"}),
])
def test_role_permissions(client, accounts, incident, method, path, allowed):
    for who in accounts:
        status = getattr(client, method)(
            path.format(id=incident["id"]),
            headers=accounts[who][1]).status_code
        assert (status == 403) is (who not in allowed), (who, status)


def test_forbidden_attempt_is_audited(client, accounts, events):
    assert client.get("/incidents",
                      headers=accounts["alice"][1]).status_code == 403
    dispatcher.flush()
    assert events[-1]["action"] == "UNAUTHORIZED_ACCESS"


def test_list_returns_every_field(client, accounts, incident):
    second = client.post("/incidents", headers=accounts["admin"][1],
                         json=incident_body(title='"q" \\ Zöé')).get_json()
    body = client.get("/incidents", headers=accounts["auditor"][1]).get_json()
    assert body == {"status": "success", "count": 2,
                    "incidents": [incident, second["incident"]]}


def test_list_empty(client, accounts):
    body = client.get("/incidents", headers=accounts["admin"][1]).get_json()
    assert (body["count"], body["incidents"]) == (0, [])


@pytest.mark.parametrize("method,suffix,body", [
    ("get", "", None), ("put", "/assign", {"analyst_id": 1}),
    ("put", "/status", {"status": "Mitigated"}),
    ("post", "/notes", {"content": "x"}),
])
@pytest.mark.parametrize("incident_id", [999, 2**64])
def test_missing_incident_is_404(client, accounts, method, suffix, body,
                                 incident_id):
    response = getattr(client, method)(f"/incidents/{incident_id}{suffix}",
                                       headers=accounts["admin"][1],
                                       json=body)
    assert response.status_code == 404


def test_assign_to_analyst(client, accounts, incident):
    response = client.put(f"/incidents/{incident['id']}/assign",
                          headers=accounts["admin"][1],
                          json={"analyst_id": accounts["analyst"][0]})
    assert response.status_code == 200
    assert response.get_json()["incident"]["assigned_analyst"] == "analyst"


@pytest.mark.parametrize("who,code", [(None, 400), ("alice", 400),
                                      (999, 404), ("1", 400), (True, 400)])
def test_assign_rejects_wrong_analyst(client, accounts, incident, who, code):
    value = accounts[who][0] if who == "alice" else who
    response = client.put(f"/incidents/{incident['id']}/assign",
                          headers=accounts["admin"][1],
                          json={"analyst_id": value})
    assert response.status_code == code


@pytest.mark.parametrize("failure,status", [
    (requests.ConnectionError("down"), 200), (requests.Timeout("slow"), 200),
    (None, 500),
])
def test_assign_with_users_service_down_is_503(client, accounts, incident,
                                               users, failure, status):
    users.failure, users.status = failure, status
    response = client.put(f"/incidents/{incident['id']}/assign",
                          headers=accounts["admin"][1],
                          json={"analyst_id": accounts["analyst"][0]})
    assert response.status_code == 503
    assert response.get_json() == {"status": "error",
                                   "message": "Users service unavailable"}


def test_status_moves_one_step_at_a_time(client, accounts, incident):
    path = f"/incidents/{incident['id']}/status"
    for step in STATUS_FLOW[1:]:
        response = client.put(path, headers=accounts["analyst"][1],
                              json={"status": step})
        assert response.status_code == 200, step
    response = client.put(path, headers=accounts["admin"][1],
                          json={"status": "Open"})
    assert response.status_code == 400
    assert "cannot change" in response.get_json()["message"]


@pytest.mark.parametrize("status", ["Closed", "Open", "Unknown", ""])
def test_invalid_transition_is_400(client, accounts, incident, status):
    response = client.put(f"/incidents/{incident['id']}/status",
                          headers=accounts["admin"][1],
                          json={"status": status})
    assert response.status_code == 400
    assert IncidentModel.get_by_id(incident["id"])["status"] == "Open"


def test_notes_are_returned_with_the_incident(client, accounts, incident):
    for text in ("first", "second"):
        assert client.post(f"/incidents/{incident['id']}/notes",
                           headers=accounts["analyst"][1],
                           json={"content": text}).status_code == 201
    body = client.get(f"/incidents/{incident['id']}",
                      headers=accounts["alice"][1]).get_json()
    assert [n["content"] for n in body["incident"]["notes"]] == ["first",
                                                                 "second"]


def test_empty_note_is_400(client, accounts, incident):
    response = client.post(f"/incidents/{incident['id']}/notes",
                           headers=accounts["analyst"][1],
                           json={"content": "  "})
    assert response.status_code == 400


def test_token_of_deleted_user_cannot_create(client, accounts):
    import common.auth
    token = common.auth.create_token(4242, "gone", common.auth.USER)
    response = client.post("/incidents", json=incident_body(),
                           headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 404
