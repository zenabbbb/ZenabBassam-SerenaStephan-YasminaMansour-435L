"""API, business-rule and RBAC tests for the Users service.

Author: Zenab Bassam
"""
import pytest

from users_service.sprint2 import optimizations
from users_service.tests.conftest import PASSWORD, auth_header, register


def test_register_success_hides_password_hash(client):
    response = register(client, "admin", "Security Administrator")
    assert response.status_code == 201
    assert "password_hash" not in response.get_json()["user"]


def test_self_registration_cannot_choose_admin(client, accounts):
    response = register(client, "mallory", "Security Administrator")
    assert response.get_json()["user"]["role"] == "Regular User"


@pytest.mark.parametrize("change", [
    {"email": "not-an-email"}, {"password": "short1"},
    {"password": "lettersonly"}, {"full_name": "   "}, {"username": 123},
])
def test_register_invalid_input_is_400(client, change):
    body = {"full_name": "A", "username": "a", "email": "a@example.com",
            "password": PASSWORD, "department": "IT", **change}
    assert client.post("/users/register", json=body).status_code == 400


def test_register_invalid_role_is_400(client):
    assert register(client, "root", "Superuser").status_code == 400


def test_duplicate_username_is_409(client, accounts):
    assert register(client, "alice").status_code == 409


@pytest.mark.parametrize("raw", ["{broken", "[1, 2]", ""])
@pytest.mark.parametrize("path", ["/users/register", "/users/login"])
def test_malformed_body_is_400(client, path, raw):
    response = client.post(path, data=raw, content_type="application/json")
    assert response.status_code == 400


def test_login_missing_password_is_400(client):
    response = client.post("/users/login", json={"username": "x"})
    assert response.status_code == 400


@pytest.mark.parametrize("login_id", ["alice", "alice@example.com"])
def test_login_by_username_or_email(client, accounts, login_id):
    response = client.post("/users/login", json={"username": login_id,
                                                 "password": PASSWORD})
    assert response.status_code == 200
    assert response.get_json()["token"]


@pytest.mark.parametrize("login_id,password", [
    ("alice", "WrongPass123"), ("nobody", PASSWORD),
])
def test_bad_credentials_are_401_and_audited(client, accounts, audit_events,
                                             login_id, password):
    response = client.post("/users/login", json={"username": login_id,
                                                 "password": password})
    optimizations.dispatcher.flush()
    assert response.status_code == 401
    assert "LOGIN_FAILED" in [e["action"] for e in audit_events]


@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
def test_blocked_account_cannot_log_in(client, accounts, status):
    user_id, _ = accounts["alice"]
    client.put(f"/users/{user_id}", json={"status": status},
               headers=accounts["admin"][1])
    response = client.post("/users/login", json={"username": "alice",
                                                 "password": PASSWORD})
    assert response.status_code == 403


@pytest.mark.parametrize("headers", [
    None, {"Authorization": "Bearer nonsense"}, {"Authorization": "Basic x"},
])
def test_missing_or_bad_token_is_401(client, headers):
    assert client.get("/users", headers=headers).status_code == 401


@pytest.mark.parametrize("who,code", [
    ("admin", 200), ("auditor", 200), ("analyst", 403), ("alice", 403),
])
def test_list_users_permissions(client, accounts, who, code):
    response = client.get("/users", headers=accounts[who][1])
    assert response.status_code == code
    if code == 200:
        body = response.get_json()
        assert body["count"] == 4
        assert all("password_hash" not in u for u in body["users"])


def test_user_sees_only_own_record(client, accounts):
    own = client.get("/users/alice", headers=accounts["alice"][1])
    other = client.get("/users/admin", headers=accounts["alice"][1])
    assert (own.status_code, other.status_code) == (200, 403)


def test_unknown_user_is_404(client, accounts):
    response = client.get("/users/ghost", headers=accounts["admin"][1])
    assert response.status_code == 404


def test_unknown_route_is_json_404(client):
    response = client.get("/nowhere")
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"


def test_user_updates_own_profile_but_not_role(client, accounts):
    user_id, headers = accounts["alice"]
    response = client.put(f"/users/{user_id}", headers=headers, json={
        "department": "SOC", "role": "Security Administrator"})
    user = response.get_json()["user"]
    assert (user["department"], user["role"]) == ("SOC", "Regular User")


def test_update_rules(client, accounts):
    admin = accounts["admin"][1]
    alice_id = accounts["alice"][0]
    other = client.put(f"/users/{accounts['admin'][0]}", json={"full_name": "x"},
                       headers=accounts["alice"][1])
    assert other.status_code == 403
    for body in ({"nothing": "x"}, {"status": "Gone"}, {"email": "bad"},
                 {"role": "Root"}):
        response = client.put(f"/users/{alice_id}", json=body, headers=admin)
        assert response.status_code == 400, body
    taken = client.put(f"/users/{alice_id}", headers=admin,
                       json={"email": "admin@example.com"})
    assert taken.status_code == 409
    missing = client.put("/users/9999", json={"full_name": "x"}, headers=admin)
    assert missing.status_code == 404


def test_malformed_update_without_token_stays_401(client, accounts):
    response = client.put("/users/1", data="{bad",
                          content_type="application/json")
    assert response.status_code == 401


def test_delete_rules(client, accounts):
    user_id = accounts["analyst"][0]
    denied = client.delete(f"/users/{user_id}", headers=accounts["alice"][1])
    done = client.delete(f"/users/{user_id}", headers=accounts["admin"][1])
    again = client.delete(f"/users/{user_id}", headers=accounts["admin"][1])
    assert [denied.status_code, done.status_code, again.status_code] == [
        403, 200, 404]
