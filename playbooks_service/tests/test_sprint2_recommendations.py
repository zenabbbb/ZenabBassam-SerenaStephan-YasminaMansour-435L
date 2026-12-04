"""Tests for the Security Response Recommendation enhancement.

Author: Serena Stephan
Covers playbooks_service/sprint2/recommendations.py: the free-text category
mapping, the ranking, and GET /playbooks/recommendations.
"""
import pytest

from playbooks_service.sprint2 import recommendations as rec

URL = "/playbooks/recommendations"


def test_category_list_matches_incidents_service():
    from incidents_service.models import CATEGORIES
    assert rec.INCIDENT_CATEGORIES == CATEGORIES


@pytest.mark.parametrize("text, category, method", [
    ("Phishing Attack", "Phishing Attack", "exact"),
    ("  denial-of-SERVICE ", "Denial of Service", "exact"),
    ("Ransomware outbreak on file server", "Malware Infection", "keyword"),
    ("Phishing", "Phishing Attack", "keyword"),
    ("Data Breach", "Data Leakage", "keyword"),
    ("DDoS", "Denial of Service", "keyword"),
    ("account takeover via stolen credentials", "Account Compromise", "keyword"),
    ("Brute force on VPN", "Unauthorized Access", "keyword"),
    ("phising", "Phishing Attack", "fuzzy"),
    ("ransomwear", "Malware Infection", "fuzzy"),
    ("printer jam", "Other", "none")])
def test_map_category(text, category, method):
    result = rec.map_category(text)
    assert (result["category"], result["method"]) == (category, method)


def test_map_category_confidence_levels():
    assert rec.map_category("Malware Infection")["confidence"] == 1.0
    assert rec.map_category("trojan")["confidence"] == 0.9
    assert 0.8 <= rec.map_category("phising")["confidence"] < 1.0
    assert rec.map_category("printer jam")["confidence"] == 0.0


def test_map_category_ambiguous_text_lowers_confidence_and_lists_alternatives():
    result = rec.map_category("phishing email that installed ransomware")
    assert result["category"] == "Malware Infection"          # longer keyword wins
    assert result["confidence"] == 0.6 and result["also_matched"] == ["Phishing Attack"]


def test_keywords_match_whole_words_only():
    assert rec.map_category("windows update")["category"] == "Other"   # "dos" inside "windows"


@pytest.fixture
def library(client, admin_headers, analyst_headers):
    bodies = [("Phishing Response", "Phishing", "High"),
              ("Malware Containment", "Malware", "Critical"),
              ("Ransomware Recovery", "ransomware", "High"),
              ("Virus Cleanup", "Virus infection", "Low"),
              ("DDoS Mitigation", "DDoS", "High")]
    for name, category, severity in bodies:
        assert client.post("/playbooks", json={"name": name, "description": "d",
                                               "incident_category": category,
                                               "severity": severity},
                           headers=admin_headers).status_code == 201
    client.post("/playbooks/3/actions", json={"description": "Restore backups"},
                headers=analyst_headers)


def test_recommend_ranks_by_severity_fit(library):
    incident, ranked = rec.recommend("ransomware attack", "High")
    assert incident["category"] == "Malware Infection"
    assert [r["name"] for r in ranked] == ["Ransomware Recovery", "Malware Containment",
                                           "Virus Cleanup"]
    assert [r["severity_fit"] for r in ranked] == ["exact", "higher", "lower"]
    assert ranked[0]["action_count"] == 1 and ranked[0]["score"] == 90


def test_api_recommendations_200(client, library, analyst_headers, audit_log):
    resp = client.get(URL, query_string={"incident_category": "Malwear on laptop",
                                         "severity": "critical"}, headers=analyst_headers)
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["incident"]["mapped_category"] == "Malware Infection"
    assert body["incident"]["severity"] == "Critical"
    assert body["incident"]["mapping"]["method"] == "fuzzy"
    assert body["recommendations"][0]["name"] == "Malware Containment"
    assert "maps to Malware Infection" in body["recommendations"][0]["reason"]
    assert audit_log[-1]["action"] == "PLAYBOOK_RECOMMENDATION"


def test_api_limit(client, library, admin_headers):
    body = client.get(URL, query_string={"incident_category": "malware", "severity": "High",
                                         "limit": "1"}, headers=admin_headers).get_json()
    assert body["count"] == 1


def test_api_no_matching_playbook(client, library, analyst_headers):
    body = client.get(URL, query_string={"incident_category": "Data exfiltration",
                                         "severity": "Low"}, headers=analyst_headers).get_json()
    assert body["count"] == 0 and body["incident"]["mapped_category"] == "Data Leakage"
    assert "consider creating one for Data Leakage" in body["message"]


def test_api_unmapped_category_uses_identical_label_only(client, admin_headers, analyst_headers):
    client.post("/playbooks", json={"name": "Printer", "description": "d",
                                    "incident_category": "Printer jam", "severity": "Low"},
                headers=admin_headers)
    body = client.get(URL, query_string={"incident_category": "printer JAM", "severity": "Low"},
                      headers=analyst_headers).get_json()
    assert body["incident"]["mapped_category"] == "Other" and body["count"] == 1


@pytest.mark.parametrize("query, fragment", [
    ({"severity": "High"}, "incident_category is required"),
    ({"incident_category": "  ", "severity": "High"}, "incident_category is required"),
    ({"incident_category": "x" * 101, "severity": "High"}, "at most 100 characters"),
    ({"incident_category": "malware"}, "severity must be one of"),
    ({"incident_category": "malware", "severity": "urgent"}, "severity must be one of"),
    ({"incident_category": "malware", "severity": "High", "limit": "0"}, "limit must be"),
    ({"incident_category": "malware", "severity": "High", "limit": "21"}, "limit must be"),
    ({"incident_category": "malware", "severity": "High", "limit": "²"}, "limit must be")])
def test_api_validation_400(client, analyst_headers, query, fragment):
    resp = client.get(URL, query_string=query, headers=analyst_headers)
    assert resp.status_code == 400 and fragment in resp.get_json()["message"]


def test_api_roles(client, auditor_headers, user_headers):
    query = {"incident_category": "malware", "severity": "High"}
    assert client.get(URL, query_string=query).status_code == 401
    assert client.get(URL, query_string=query, headers=auditor_headers).status_code == 403
    assert client.get(URL, query_string=query, headers=user_headers).status_code == 403
