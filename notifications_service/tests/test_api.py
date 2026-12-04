"""API tests: every Sprint I route, role and error case.

Author: Yasmina Mansour
"""
import pytest
import requests

from notifications_service.sprint2.optimizations import dispatcher
from notifications_service.tests.conftest import (FakeResponse,
                                                  notification_body)


def create(client, accounts, who="alice", **changes):
    return client.post("/notifications", headers=accounts["admin"][1],
                       json=notification_body(accounts[who][0], **changes))


def test_create_notification(client, accounts, events):
    response = create(client, accounts, severity="critical",
                      notification_type="security alert")
    made = response.get_json()["notification"]
    assert response.status_code == 201
    assert (made["severity"], made["notification_type"], made["status"]) == (
        "Critical", "Security Alert", "Unread")
    dispatcher.flush()
    assert events[-1]["action"] == "NOTIFICATION_CREATED"


@pytest.mark.parametrize("change", [
    {"title": ""}, {"message": " "}, {"severity": "Huge"},
    {"notification_type": "Gossip"}, {"user_id": "1"}, {"user_id": True},
    {"title": None}, {"title": 5}, {"message": ["a"]},
])
def test_create_invalid_is_400(client, accounts, change):
    body = {**notification_body(accounts["alice"][0]), **change}
    response = client.post("/notifications", headers=accounts["admin"][1],
                           json=body)
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


@pytest.mark.parametrize("raw", ["not json", "[1]", "5", ""])
def test_malformed_body_is_400(client, accounts, raw):
    response = client.post("/notifications", headers=accounts["admin"][1],
                           data=raw, content_type="application/json")
    assert response.status_code == 400


@pytest.mark.parametrize("user_id", [999, 2 ** 70])
def test_create_for_unknown_user_is_404(client, accounts, user_id):
    response = client.post("/notifications", headers=accounts["admin"][1],
                           json=notification_body(user_id))
    assert response.status_code == 404


@pytest.mark.parametrize("failure,reply", [
    (requests.ConnectionError("down"), None),
    (requests.Timeout("slow"), None),
    (None, FakeResponse(500)),
    (None, FakeResponse(200, ValueError("not json"))),
    (None, FakeResponse(200, "unexpected")),
])
def test_users_service_problem_is_503(client, accounts, users, failure,
                                      reply):
    users.failure, users.reply = failure, reply
    response = create(client, accounts)
    assert response.status_code == 503
    assert response.get_json()["message"] == "Users service unavailable"


def test_user_missing_from_database_is_404(client, accounts, users):
    users.users.append({"id": 500, "username": "ghost"})
    response = client.post("/notifications", headers=accounts["admin"][1],
                           json=notification_body(500))
    assert response.status_code == 404


@pytest.mark.parametrize("who", ["admin", "auditor", "alice"])
def test_list_and_read(client, accounts, note, who):
    owner = accounts["alice"][0]
    listed = client.get(f"/notifications/user/{owner}",
                        headers=accounts[who][1])
    assert listed.get_json() == {"status": "success", "user_id": owner,
                                 "count": 1, "notifications": [note]}
    one = client.get(f"/notifications/{note['id']}", headers=accounts[who][1])
    assert one.get_json()["notification"] == note


@pytest.mark.parametrize("who", ["admin", "auditor"])
def test_search_with_every_filter(client, accounts, note, who):
    response = client.get(
        f"/notifications/search?user={accounts['alice'][0]}"
        "&type=vulnerability%20alert&severity=high&status=unread",
        headers=accounts[who][1])
    assert response.get_json() == {"status": "success", "count": 1,
                                   "notifications": [note]}


def test_analyst_searches_only_their_own(client, accounts, note):
    mine = create(client, accounts, "analyst").get_json()["notification"]
    response = client.get(
        f"/notifications/search?user={accounts['alice'][0]}",
        headers=accounts["analyst"][1])
    assert response.get_json()["notifications"] == [mine]


@pytest.mark.parametrize("query", [
    "user=abc", "user=-1", "user=%C2%B2", f"user={2 ** 70}", "type=gossip",
    "severity=huge", "status=lost"])
def test_search_invalid_filter_is_400(client, accounts, query):
    response = client.get(f"/notifications/search?{query}",
                          headers=accounts["admin"][1])
    assert response.status_code == 400


def test_mark_as_read_twice(client, accounts, note, events):
    path = f"/notifications/{note['id']}/read"
    first = client.put(path, headers=accounts["alice"][1])
    assert first.get_json()["notification"]["status"] == "Read"
    again = client.put(path, headers=accounts["alice"][1])
    assert again.get_json()["message"].endswith("already marked as read")
    dispatcher.flush()
    assert [e["action"] for e in events].count("NOTIFICATION_READ") == 1


def test_delete(client, accounts, note):
    path = f"/notifications/{note['id']}"
    assert client.delete(path,
                         headers=accounts["admin"][1]).status_code == 200
    assert client.get(path, headers=accounts["admin"][1]).status_code == 404


ROUTES = [("post", "/notifications"), ("get", "/notifications/user/1"),
          ("get", "/notifications/1"), ("put", "/notifications/1/read"),
          ("get", "/notifications/search"), ("delete", "/notifications/1")]


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer bad"])
@pytest.mark.parametrize("method,path", ROUTES)
def test_no_valid_token_is_401(client, method, path, header):
    headers = {"Authorization": header} if header else {}
    assert getattr(client, method)(path, headers=headers).status_code == 401


@pytest.mark.parametrize("who,method,path", [
    ("alice", "post", "/notifications"),
    ("alice", "get", "/notifications/search"),
    ("alice", "delete", "/notifications/{note}"),
    ("auditor", "put", "/notifications/{note}/read"),
    ("bob", "get", "/notifications/{note}"),
    ("bob", "put", "/notifications/{note}/read"),
    ("bob", "get", "/notifications/user/{alice}"),
    ("bob", "get", "/notifications/user/999999999999999999999"),
    ("analyst", "get", "/notifications/user/{alice}"),
])
def test_forbidden_is_403(client, accounts, note, events, who, method, path):
    path = path.format(note=note["id"], alice=accounts["alice"][0])
    response = getattr(client, method)(path, headers=accounts[who][1])
    assert response.status_code == 403
    dispatcher.flush()
    assert events[-1]["action"] == "UNAUTHORIZED_ACCESS"


@pytest.mark.parametrize("method,path", [
    ("get", "/notifications/999"), ("put", "/notifications/999/read"),
    ("delete", "/notifications/999"), ("get", f"/notifications/{2 ** 70}"),
    ("get", f"/notifications/user/{2 ** 70}"),
])
def test_unknown_is_404(client, accounts, method, path):
    response = getattr(client, method)(path, headers=accounts["admin"][1])
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"
