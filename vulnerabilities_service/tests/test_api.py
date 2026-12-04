"""API tests: every Sprint I route, role and error case.

Author: Yasmina Mansour
"""
import pytest

from vulnerabilities_service.models import STATUS_FLOW
from vulnerabilities_service.sprint2.optimizations import dispatcher
from vulnerabilities_service.tests.conftest import add_asset, vuln_body


def url(vuln):
    return f"/vulnerabilities/{vuln['id']}"


def test_add_vulnerability(client, accounts, events):
    asset = add_asset("web-01")
    response = client.post("/vulnerabilities", headers=accounts["admin"],
                           json=vuln_body(cve_id="cve-2026-1234",
                                          severity="critical"))
    made = response.get_json()["vulnerability"]
    assert response.status_code == 201
    assert (made["cve_id"], made["severity"], made["status"],
            made["asset_id"]) == ("CVE-2026-1234", "Critical", "Open", asset)
    dispatcher.flush()
    assert events[-1]["action"] == "VULNERABILITY_CREATED"
    assert events[-1]["severity"] == "Critical"


@pytest.mark.parametrize("change", [
    {"title": ""}, {"description": " "}, {"severity": "Huge"},
    {"cve_id": "CVE-1"}, {"cvss_score": 11}, {"cvss_score": "high"},
    {"cvss_score": 10 ** 400}, {"title": None}, {"title": 5},
    {"discovery_source": ["scan"]}, {"affected_asset": {"a": 1}},
    {"affected_asset": ""},
])
def test_add_invalid_is_400(client, accounts, change):
    response = client.post("/vulnerabilities", headers=accounts["admin"],
                           json=vuln_body(**change))
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


@pytest.mark.parametrize("raw", ["not json", "[1]", "5", ""])
def test_malformed_body_is_400(client, accounts, vuln, raw):
    for method, path in (("post", "/vulnerabilities"), ("put", url(vuln))):
        response = getattr(client, method)(
            path, headers=accounts["admin"], data=raw,
            content_type="application/json")
        assert response.status_code == 400, path


@pytest.mark.parametrize("who", ["admin", "analyst", "auditor"])
def test_readers_can_list_search_and_read(client, accounts, vuln, who):
    listed = client.get("/vulnerabilities", headers=accounts[who])
    assert listed.get_json() == {"status": "success", "count": 1,
                                 "vulnerabilities": [vuln]}
    found = client.get("/vulnerabilities/search?severity=critical&status=open"
                       "&cve=1234&asset=web", headers=accounts[who])
    assert found.get_json()["vulnerabilities"] == [vuln]
    one = client.get(url(vuln), headers=accounts[who])
    assert one.get_json()["vulnerability"] == vuln


def test_empty_search(client, accounts, vuln):
    response = client.get("/vulnerabilities/search?severity=Low",
                          headers=accounts["admin"])
    assert response.get_json() == {"status": "success", "count": 0,
                                   "vulnerabilities": []}


@pytest.mark.parametrize("query", ["severity=huge", "status=done"])
def test_search_invalid_filter_is_400(client, accounts, query):
    response = client.get(f"/vulnerabilities/search?{query}",
                          headers=accounts["admin"])
    assert response.status_code == 400
    assert "Allowed:" in response.get_json()["message"]


def test_full_lifecycle(client, accounts, vuln, events):
    for status in STATUS_FLOW[1:]:
        response = client.put(url(vuln), headers=accounts["analyst"],
                              json={"status": status})
        assert response.status_code == 200, status
    done = response.get_json()["vulnerability"]
    assert done["status"] == "Closed" and done["resolved_at"]
    again = client.put(url(vuln), headers=accounts["analyst"],
                       json={"status": "Open"})
    assert again.status_code == 400
    assert "cannot change further" in again.get_json()["message"]
    dispatcher.flush()
    assert events[-1]["action"] == "VULNERABILITY_UPDATED"


def test_update_fields(client, accounts, vuln):
    response = client.put(url(vuln), headers=accounts["admin"], json={
        "description": "Patched", "severity": "low", "cvss_score": 2,
        "resolved_at": "2026-12-03"})
    changed = response.get_json()["vulnerability"]
    assert response.status_code == 200
    assert (changed["description"], changed["severity"],
            changed["cvss_score"], changed["resolved_at"]) == (
        "Patched", "Low", 2.0, "2026-12-03")


@pytest.mark.parametrize("change", [
    {}, {"title": "x"}, {"description": " "}, {"description": 5},
    {"severity": "Huge"}, {"cvss_score": -1}, {"cvss_score": 10 ** 400},
    {"status": "Done"}, {"status": "Resolved"}, {"resolved_at": "tomorrow"},
])
def test_update_invalid_is_400(client, accounts, vuln, change):
    response = client.put(url(vuln), headers=accounts["admin"], json=change)
    assert response.status_code == 400


def test_delete(client, accounts, vuln, events):
    response = client.delete(url(vuln), headers=accounts["admin"])
    assert response.status_code == 200
    assert client.get(url(vuln),
                      headers=accounts["admin"]).status_code == 404
    dispatcher.flush()
    assert events[-1]["action"] == "VULNERABILITY_DELETED"


ROUTES = [("get", "/vulnerabilities"), ("post", "/vulnerabilities"),
          ("get", "/vulnerabilities/search"), ("get", "/vulnerabilities/1"),
          ("put", "/vulnerabilities/1"), ("delete", "/vulnerabilities/1")]


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer bad"])
@pytest.mark.parametrize("method,path", ROUTES)
def test_no_valid_token_is_401(client, method, path, header):
    headers = {"Authorization": header} if header else {}
    response = getattr(client, method)(path, headers=headers)
    assert response.status_code == 401


@pytest.mark.parametrize("who,method,path", [
    ("alice", "get", "/vulnerabilities"),
    ("alice", "get", "/vulnerabilities/search"),
    ("alice", "get", "/vulnerabilities/1"),
    ("analyst", "post", "/vulnerabilities"),
    ("auditor", "put", "/vulnerabilities/1"),
    ("analyst", "delete", "/vulnerabilities/1"),
])
def test_wrong_role_is_403(client, accounts, events, who, method, path):
    response = getattr(client, method)(path, headers=accounts[who], json=[])
    assert response.status_code == 403
    dispatcher.flush()
    assert events[-1]["action"] == "UNAUTHORIZED_ACCESS"


@pytest.mark.parametrize("path", ["/vulnerabilities/999",
                                  f"/vulnerabilities/{2 ** 70}"])
@pytest.mark.parametrize("method", ["get", "put", "delete"])
def test_unknown_vulnerability_is_404(client, accounts, method, path):
    response = getattr(client, method)(path, headers=accounts["admin"],
                                       json={"severity": "Low"})
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"
