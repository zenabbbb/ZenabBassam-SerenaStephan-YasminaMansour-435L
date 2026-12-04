"""API tests for the Threat Intelligence service endpoints (Flask test client).

Author: Serena Stephan
"""
import pytest


# ---------- POST /threats ----------
def test_add_threat_success_returns_201_and_audits(client, admin_headers, valid_threat, audit_log):
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["status"] == "success"
    assert body["threat"]["threat_value"] == "203.0.113.45"
    assert audit_log[-1]["action"] == "THREAT_CREATED"
    assert audit_log[-1]["service"] == "Threats"


def test_add_threat_normalises_case_and_whitespace(client, admin_headers):
    resp = client.post("/threats", headers=admin_headers, json={
        "threat_type": "domain", "threat_value": "  MALWARE.Example.ORG ",
        "description": "  phishing  ", "severity": "critical", "source": " OSINT "})
    t = resp.get_json()["threat"]
    assert resp.status_code == 201
    assert (t["threat_type"], t["threat_value"], t["severity"], t["description"], t["source"]) == \
        ("Domain", "malware.example.org", "Critical", "phishing", "OSINT")


@pytest.mark.parametrize("body", [None, {}, [], "text"])
def test_add_threat_rejects_empty_or_non_object_body(client, admin_headers, body):
    resp = client.post("/threats", json=body, headers=admin_headers)
    assert resp.status_code == 400
    assert resp.get_json()["message"] == "Request body must be a non-empty JSON object"


def test_add_threat_malformed_json_is_400(client, admin_headers):
    resp = client.post("/threats", data="{bad json", headers=admin_headers,
                       content_type="application/json")
    assert resp.status_code == 400


@pytest.mark.parametrize("missing", ["threat_type", "threat_value", "description",
                                     "severity", "source"])
def test_add_threat_missing_field_is_400(client, admin_headers, valid_threat, missing):
    valid_threat.pop(missing)
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 400
    assert missing in resp.get_json()["message"]


def test_add_threat_blank_field_is_400(client, admin_headers, valid_threat):
    valid_threat["source"] = "   "
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 400 and "source" in resp.get_json()["message"]


def test_add_threat_non_text_field_is_400(client, admin_headers, valid_threat):
    valid_threat["description"] = 42
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 400
    assert resp.get_json()["message"] == "These fields must be text: description"


@pytest.mark.parametrize("field, value, fragment", [
    ("threat_type", "URL", "Invalid threat type"),
    ("severity", "Extreme", "Invalid severity"),
    ("threat_value", "999.1.1.1", "Invalid IP address format")])
def test_add_threat_invalid_values_are_400(client, admin_headers, valid_threat,
                                           field, value, fragment):
    valid_threat[field] = value
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


def test_add_duplicate_threat_is_409(client, admin_headers, valid_threat):
    assert client.post("/threats", json=valid_threat, headers=admin_headers).status_code == 201
    resp = client.post("/threats", json=valid_threat, headers=admin_headers)
    assert resp.status_code == 409
    assert "already exists (ID 1)" in resp.get_json()["message"]


# ---------- Authentication (401) and authorisation (403) ----------
def test_missing_token_is_401(client):
    resp = client.get("/threats")
    assert resp.status_code == 401
    assert resp.get_json() == {"status": "error", "message": "Missing or invalid token"}


def test_garbage_token_is_401(client):
    resp = client.get("/threats", headers={"Authorization": "Bearer not.a.jwt"})
    assert resp.status_code == 401 and resp.get_json()["message"] == "Invalid token"


def test_expired_token_is_401(client, expired_headers):
    resp = client.get("/threats", headers=expired_headers)
    assert resp.status_code == 401 and resp.get_json()["message"] == "Token expired"


@pytest.mark.parametrize("method, url", [
    ("post", "/threats"), ("put", "/threats/1"), ("delete", "/threats/1")])
def test_analyst_cannot_modify_threats_403(client, analyst_headers, method, url):
    resp = getattr(client, method)(url, json={"description": "x"}, headers=analyst_headers)
    assert resp.status_code == 403


def test_regular_user_cannot_list_threats_403(client, user_headers):
    assert client.get("/threats", headers=user_headers).status_code == 403


def test_auditor_can_list_but_not_search(client, auditor_headers):
    assert client.get("/threats", headers=auditor_headers).status_code == 200
    assert client.get("/threats/search?type=Domain", headers=auditor_headers).status_code == 403


# ---------- GET /threats and /threats/<id> ----------
def test_list_threats_empty(client, analyst_headers):
    resp = client.get("/threats", headers=analyst_headers)
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "success", "count": 0, "threats": []}


def test_list_threats_returns_all_in_id_order(client, analyst_headers, seeded):
    body = client.get("/threats", headers=analyst_headers).get_json()
    assert body["count"] == 3
    assert [t["id"] for t in body["threats"]] == [1, 2, 3]


def test_get_one_threat(client, auditor_headers, seeded):
    resp = client.get("/threats/2", headers=auditor_headers)
    assert resp.status_code == 200 and resp.get_json()["threat"]["threat_type"] == "Domain"


def test_get_missing_threat_is_404(client, admin_headers):
    resp = client.get("/threats/999", headers=admin_headers)
    assert resp.status_code == 404
    assert resp.get_json()["message"] == "Threat indicator not found"


def test_non_integer_id_is_404(client, admin_headers):
    assert client.get("/threats/abc", headers=admin_headers).status_code == 404


# ---------- GET /threats/search ----------
def test_search_by_type_and_severity(client, analyst_headers, seeded):
    body = client.get("/threats/search?type=domain&severity=CRITICAL",
                      headers=analyst_headers).get_json()
    assert body["count"] == 1 and body["threats"][0]["threat_value"] == "evil-login.example.com"


def test_search_by_partial_value_and_source(client, analyst_headers, seeded):
    body = client.get("/threats/search?value=198.51&source=ids",
                      headers=analyst_headers).get_json()
    assert [t["id"] for t in body["threats"]] == [1]


def test_search_no_match_returns_empty_list(client, analyst_headers, seeded):
    body = client.get("/threats/search?value=nothing-here", headers=analyst_headers).get_json()
    assert body == {"status": "success", "count": 0, "threats": []}


@pytest.mark.parametrize("query, fragment", [("type=URL", "type must be one of"),
                                             ("severity=huge", "severity must be one of")])
def test_search_invalid_filter_is_400(client, analyst_headers, query, fragment):
    resp = client.get(f"/threats/search?{query}", headers=analyst_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


# ---------- PUT /threats/<id> ----------
def test_update_threat_success(client, admin_headers, seeded, audit_log):
    resp = client.put("/threats/1", headers=admin_headers,
                      json={"severity": "critical", "description": " Escalated "})
    t = resp.get_json()["threat"]
    assert resp.status_code == 200
    assert (t["severity"], t["description"]) == ("Critical", "Escalated")
    assert audit_log[-1]["action"] == "THREAT_UPDATED"


def test_update_missing_threat_is_404(client, admin_headers):
    resp = client.put("/threats/42", json={"severity": "Low"}, headers=admin_headers)
    assert resp.status_code == 404


@pytest.mark.parametrize("body, fragment", [
    ({}, "non-empty JSON object"),
    ({"threat_value": "1.1.1.1"}, "cannot be changed"),
    ({"date_added": "2020-01-01"}, "Provide at least one of"),
    ({"severity": "Extreme"}, "Invalid severity"),
    ({"source": ""}, "source must be non-empty text"),
    ({"description": 5}, "description must be non-empty text")])
def test_update_validation_errors_are_400(client, admin_headers, seeded, body, fragment):
    resp = client.put("/threats/1", json=body, headers=admin_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


# ---------- DELETE /threats/<id> ----------
def test_delete_threat_then_404(client, admin_headers, seeded, audit_log):
    resp = client.delete("/threats/3", headers=admin_headers)
    assert resp.status_code == 200
    assert audit_log[-1]["action"] == "THREAT_DELETED" and audit_log[-1]["severity"] == "Warning"
    assert client.get("/threats/3", headers=admin_headers).status_code == 404
    assert client.delete("/threats/3", headers=admin_headers).status_code == 404
