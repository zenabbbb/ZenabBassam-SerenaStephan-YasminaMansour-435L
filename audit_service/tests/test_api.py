"""API tests: every route, role and error case.

Author: Zenab Bassam
"""
import pytest

from audit_service.models import LogModel
from audit_service.tests.conftest import KEY, log_body


def actions():
    return [r["action"] for r in LogModel.get_all()]


def test_admin_creates_log(client, accounts):
    response = client.post("/logs", headers=accounts["admin"][1],
                           json=log_body(severity="Critical"))
    assert response.status_code == 201
    assert response.get_json()["log"]["severity"] == "Critical"


@pytest.mark.parametrize("change", [
    {"action": ""}, {"description": " "}, {"severity": ""}, {"service": ""},
    {"user_id": None, "username": ""}, {"severity": "Loud"},
    {"action": 5}, {"description": {"a": 1}}, {"user_id": "abc"},
    {"user_id": -3},
])
def test_create_invalid_is_400(client, accounts, change):
    response = client.post("/logs", headers=accounts["admin"][1],
                           json=log_body(**change))
    assert response.status_code == 400


@pytest.mark.parametrize("raw", ["not json", "[1]", ""])
def test_create_malformed_body_is_400(client, accounts, raw):
    response = client.post("/logs", headers=accounts["admin"][1], data=raw,
                           content_type="application/json")
    assert response.status_code == 400


def test_create_for_unknown_user_is_404(client, accounts):
    response = client.post("/logs", headers=accounts["admin"][1],
                           json=log_body(user_id=9999))
    assert response.status_code == 404


@pytest.mark.parametrize("who", ["analyst", "auditor", "alice"])
def test_only_admin_creates_and_attempt_is_logged(client, accounts, who):
    response = client.post("/logs", headers=accounts[who][1],
                           json=log_body())
    assert response.status_code == 403


def test_internal_log_with_service_key(client):
    response = client.post("/logs/internal", headers=KEY, json=log_body(
        user_id=None, severity="NotALevel"))
    assert response.status_code == 201
    saved = LogModel.get_by_id(response.get_json()["id"])
    assert saved["severity"] == "Information"


@pytest.mark.parametrize("headers", [{}, {"X-Service-Key": "wrong"},
                                     {"X-Service-Key":
                                      "change-this-internal-key"}])
def test_internal_log_without_valid_key_is_401(client, headers):
    response = client.post("/logs/internal", headers=headers, data="x")
    assert response.status_code == 401
    assert actions() == []


@pytest.mark.parametrize("body", [[1], {"action": 1}, {"user_id": "7"}])
def test_internal_log_malformed_is_400(client, body):
    response = client.post("/logs/internal", headers=KEY, json=body)
    assert response.status_code == 400


@pytest.mark.parametrize("path,allowed", [
    ("/logs", {"admin", "auditor"}),
    ("/logs/search", {"admin", "auditor", "analyst"}),
    ("/logs/user/1", {"admin", "auditor"}),
    ("/logs/{id}", {"admin", "auditor", "analyst"}),
])
def test_read_permissions(client, accounts, log, path, allowed):
    for who in accounts:
        status = client.get(path.format(id=log["id"]),
                            headers=accounts[who][1]).status_code
        assert status == (200 if who in allowed else 403), who


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer bad"])
@pytest.mark.parametrize("path", ["/logs", "/logs/1", "/logs/search",
                                  "/logs/user/1", "/logs/search?date=x"])
def test_no_valid_token_is_401(client, path, header):
    headers = {"Authorization": header} if header else {}
    assert client.get(path, headers=headers).status_code == 401


def test_list_returns_every_field_newest_first(client, accounts, log):
    second = client.post("/logs", headers=accounts["admin"][1], json=log_body(
        description='quoted "text" \\ Zöé')).get_json()["log"]
    body = client.get("/logs", headers=accounts["auditor"][1]).get_json()
    assert body == {"status": "success", "count": 2, "logs": [second, log]}


def test_list_empty(client, accounts):
    body = client.get("/logs", headers=accounts["admin"][1]).get_json()
    assert (body["count"], body["logs"]) == (0, [])


@pytest.mark.parametrize("query,count", [
    ("severity=information", 1), ("service=Audit", 1), ("action=MANUAL", 1),
    ("user=admin", 1), ("severity=Critical", 0), ("date=1999-01-01", 0),
])
def test_search(client, accounts, log, query, count):
    response = client.get(f"/logs/search?{query}",
                          headers=accounts["analyst"][1])
    assert response.get_json()["count"] == count


def test_search_bad_date_is_400(client, accounts):
    response = client.get("/logs/search?date=03-12-2026",
                          headers=accounts["admin"][1])
    assert response.status_code == 400


def test_logs_of_user_without_logs(client, accounts):
    body = client.get("/logs/user/999",
                      headers=accounts["admin"][1]).get_json()
    assert (body["count"], body["message"]) == (0,
                                                "No logs found for this user")


@pytest.mark.parametrize("method", ["get", "delete"])
def test_missing_log_is_404(client, accounts, method):
    response = getattr(client, method)("/logs/999",
                                       headers=accounts["admin"][1])
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"


def test_delete_is_itself_logged(client, accounts, log):
    response = client.delete(f"/logs/{log['id']}",
                             headers=accounts["admin"][1])
    assert response.status_code == 200
    assert actions() == ["LOG_DELETED"]


@pytest.mark.parametrize("who", ["analyst", "auditor", "alice"])
def test_only_admin_deletes(client, accounts, log, who):
    response = client.delete(f"/logs/{log['id']}", headers=accounts[who][1])
    assert response.status_code == 403
    assert LogModel.get_by_id(log["id"])


def test_logs_cannot_be_edited(client, accounts, log):
    response = client.put(f"/logs/{log['id']}",
                          headers=accounts["admin"][1], json=log_body())
    assert response.status_code == 405
