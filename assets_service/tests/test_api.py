"""API tests: every route, role and error case.

Author: Zenab Bassam
"""
import pytest

from assets_service.sprint2 import optimizations
from assets_service.tests.conftest import asset_body


def post(client, accounts, who="admin", **overrides):
    owner = overrides.pop("owner_id", accounts["alice"][0])
    return client.post("/assets", headers=accounts[who][1],
                       json=asset_body(owner, **overrides))


def test_add_asset(client, accounts):
    response = post(client, accounts, asset_type="server", criticality="high")
    saved = response.get_json()["asset"]
    assert response.status_code == 201
    assert (saved["asset_type"], saved["criticality"], saved["owner"],
            saved["status"]) == ("Server", "High", "Test alice", "Active")


@pytest.mark.parametrize("field", ["name", "asset_type", "ip_address",
                                   "department", "criticality"])
def test_add_missing_field_is_400(client, accounts, field):
    response = post(client, accounts, **{field: "   "})
    assert response.status_code == 400
    assert field in response.get_json()["message"]


@pytest.mark.parametrize("change", [
    {"asset_type": "Toaster"}, {"ip_address": "999.1.1.1"},
    {"criticality": "Extreme"}, {"status": "Broken"}, {"name": 5},
    {"location": ["a"]}, {"operating_system": {"x": 1}},
    {"owner_id": "abc"}, {"owner_id": -1}, {"owner_id": True},
    {"owner_id": {"id": 1}}, {"owner_id": 2**70},
])
def test_add_invalid_value_is_400(client, accounts, change):
    assert post(client, accounts, **change).status_code == 400


@pytest.mark.parametrize("raw", ["not json", "[1, 2]", '"text"', ""])
def test_add_malformed_body_is_400(client, accounts, raw):
    response = client.post("/assets", headers=accounts["admin"][1], data=raw,
                           content_type="application/json")
    assert response.status_code == 400


def test_add_unknown_owner_is_404(client, accounts):
    assert post(client, accounts, owner_id=9999).status_code == 404


@pytest.mark.parametrize("who", ["analyst", "auditor", "alice"])
def test_only_admin_adds(client, accounts, who, audit_events):
    assert post(client, accounts, who).status_code == 403
    optimizations.dispatcher.flush()
    assert audit_events[-1]["action"] == "UNAUTHORIZED_ACCESS"


def test_unauthorized_malformed_body_is_not_validated_first(client, accounts):
    assert client.post("/assets", data="x").status_code == 401
    response = client.post("/assets", headers=accounts["alice"][1], data="x")
    assert response.status_code == 403


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer bad"])
@pytest.mark.parametrize("path", ["/assets", "/assets/1", "/assets/search"])
def test_no_valid_token_is_401(client, path, header):
    headers = {"Authorization": header} if header else {}
    assert client.get(path, headers=headers).status_code == 401


@pytest.mark.parametrize("path,allowed", [
    ("/assets", {"admin", "auditor"}),
    ("/assets/search", {"admin", "auditor", "analyst"}),
    ("/assets/{id}", {"admin", "auditor", "analyst"}),
])
def test_read_permissions(client, accounts, asset, path, allowed):
    for who in accounts:
        status = client.get(path.format(id=asset["id"]),
                            headers=accounts[who][1]).status_code
        assert status == (200 if who in allowed else 403), who


def test_list_returns_every_field(client, accounts, asset):
    body = client.get("/assets", headers=accounts["admin"][1]).get_json()
    assert body == {"status": "success", "count": 1, "assets": [asset]}


def test_list_empty(client, accounts):
    body = client.get("/assets", headers=accounts["auditor"][1]).get_json()
    assert (body["count"], body["assets"]) == (0, [])


def test_list_keeps_special_characters(client, accounts):
    name = 'Srv "A" \\ Zöé'
    post(client, accounts, name=name, location=None)
    saved = client.get("/assets",
                       headers=accounts["admin"][1]).get_json()["assets"][0]
    assert (saved["name"], saved["location"]) == (name, None)


@pytest.mark.parametrize("query,count", [
    ("type=Server&criticality=High", 1), ("type=server", 1),
    ("name=Web", 1), ("ip=10.0.0", 1), ("department=IT", 1),
    ("criticality=Low", 0),
])
def test_search(client, accounts, asset, query, count):
    response = client.get(f"/assets/search?{query}",
                          headers=accounts["analyst"][1])
    assert response.get_json()["count"] == count


@pytest.mark.parametrize("method", ["get", "put", "delete"])
def test_missing_asset_is_404(client, accounts, method):
    kwargs = {"json": {"name": "x"}} if method == "put" else {}
    response = getattr(client, method)("/assets/999",
                                       headers=accounts["admin"][1], **kwargs)
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"


def test_update_asset(client, accounts, asset):
    response = client.put(f"/assets/{asset['id']}",
                          headers=accounts["admin"][1],
                          json={"status": "inactive", "criticality": "low",
                                "owner_id": accounts["analyst"][0]})
    saved = response.get_json()["asset"]
    assert response.status_code == 200
    assert (saved["status"], saved["criticality"], saved["owner"]) == \
        ("Inactive", "Low", "Test analyst")


@pytest.mark.parametrize("body,code", [
    ({}, 400), ({"ip_address": "1.1.1.1"}, 400), ({"name": " "}, 400),
    ({"department": ""}, 400), ({"department": None}, 400),
    ({"status": "Gone"}, 400), ({"criticality": "Extreme"}, 400),
    ({"owner_id": "abc"}, 400), ({"owner_id": 9999}, 404),
])
def test_update_rejected(client, accounts, asset, body, code):
    response = client.put(f"/assets/{asset['id']}",
                          headers=accounts["admin"][1], json=body)
    assert response.status_code == code


def test_delete_asset(client, accounts, asset):
    path, headers = f"/assets/{asset['id']}", accounts["admin"][1]
    assert client.delete(path, headers=headers).status_code == 200
    assert client.delete(path, headers=headers).status_code == 404


@pytest.mark.parametrize("method", ["put", "delete"])
def test_only_admin_changes(client, accounts, asset, method):
    response = getattr(client, method)(f"/assets/{asset['id']}",
                                       headers=accounts["auditor"][1])
    assert response.status_code == 403
