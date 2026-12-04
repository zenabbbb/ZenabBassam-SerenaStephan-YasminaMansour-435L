"""Tests for the External Threat-Intelligence Feed enhancement (Sprint II).

Author: Serena Stephan

The feed is replaced by an in-process fake (no network), so every success
and failure path is deterministic.
"""
import json

import pytest
import requests

import threats_service.app as threats_app
from threats_service.sprint2 import enrichment, threat_feed


# ---------------------------------------------------------------- fixtures
class FakeResponse:
    def __init__(self, status=200, body=b"", stall=False):
        self.status_code = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self._stall = stall

    def iter_content(self, size):
        if self._stall:
            raise requests.ReadTimeout("stalled")
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]

    def close(self):
        pass


@pytest.fixture
def feed(monkeypatch):
    """Configure the feed and capture the outgoing request."""
    monkeypatch.setenv("FEED_URL", "http://feed.test")
    monkeypatch.setenv("FEED_API_KEY", "test-key")
    monkeypatch.setenv("FEED_TIMEOUT", "1.5")
    calls = []

    def install(response=None, exc=None):
        def fake_get(url, params=None, headers=None, timeout=None, stream=None):
            calls.append({"url": url, "params": params, "headers": headers, "timeout": timeout})
            if exc:
                raise exc
            return response
        monkeypatch.setattr(threat_feed.requests, "get", fake_get)
        return calls
    return install


# Register the endpoint at import (collection) time: Flask only accepts new
# routes before the app has handled its first request.
enrichment.install(threats_app.app)


@pytest.fixture(autouse=True)
def no_audit_calls(monkeypatch):
    monkeypatch.setattr(enrichment, "log_event", lambda *a, **k: None)


GOOD = {"indicator": "203.0.113.45", "verdict": "MALICIOUS", "confidence": "87",
        "tags": ["C2", "<script>alert(1)</script>", " botnet ", "c2"],
        "first_seen": "2026-11-02T10:15:00+02:00", "last_seen": "2026-12-01 08:00:00",
        "description": "C2 node <b>active</b>\x00", "secret_notes": "drop me"}


# ---------------------------------------------------------------- normalisation
def test_normalise_maps_cleans_and_drops_unknown_fields():
    rec = threat_feed.normalise("203.0.113.45", GOOD)
    assert rec == {"verdict": "malicious", "confidence": 87, "tags": ["c2", "botnet"],
                   "dropped_tags": 1, "first_seen": "2026-11-02T08:15:00Z",
                   "last_seen": "2026-12-01T08:00:00Z",
                   "description": "C2 node &lt;b&gt;active&lt;/b&gt;"}
    assert "secret_notes" not in rec


@pytest.mark.parametrize("raw, expected", [("87", 87), (140, 100), (-5, 0), ("high", None),
                                           (None, None), (99.9, 99)])
def test_confidence_is_clamped_integer(raw, expected):
    assert threat_feed._confidence(raw) == expected


def test_tags_from_comma_string_limit_and_charset():
    tags, dropped = threat_feed._tags("Phishing, credential-theft,UNICODE-évil," +
                                      ",".join(f"t{i}" for i in range(20)))
    assert tags[:2] == ["phishing", "credential-theft"] and len(tags) == 10
    assert dropped == 1   # only the non-ASCII tag is rejected; extras beyond 10 are ignored


def test_unknown_verdict_and_bad_dates_become_safe_defaults():
    rec = threat_feed.normalise("x.com", {"indicator": "X.COM", "verdict": "evil!!",
                                          "first_seen": "not-a-date", "description": 5})
    assert (rec["verdict"], rec["first_seen"], rec["description"]) == ("unknown", None, None)


def test_long_description_is_truncated():
    assert len(threat_feed._description("a" * 2000)) == 500


@pytest.mark.parametrize("payload", [[1, 2], "text", {"indicator": "other.org"}, {}])
def test_normalise_rejects_non_object_or_mismatched_indicator(payload):
    with pytest.raises(threat_feed.FeedInvalidData):
        threat_feed.normalise("203.0.113.45", payload)


# ---------------------------------------------------------------- endpoint
@pytest.fixture
def threat_id(client, admin_headers, valid_threat):
    return client.post("/threats", json=valid_threat, headers=admin_headers).get_json()["threat"]["id"]


def test_enrichment_success_with_source_attribution(client, analyst_headers, threat_id, feed):
    calls = feed(FakeResponse(200, GOOD))
    resp = client.get(f"/threats/{threat_id}/enrichment", headers=analyst_headers)
    body = resp.get_json()
    assert resp.status_code == 200 and body["found"] is True
    assert body["enrichment"]["verdict"] == "malicious"
    assert body["source"]["name"] == "MockIntel Threat Feed"
    assert body["source"]["url"] == "http://feed.test" and body["source"]["retrieved_at"]
    assert calls[0]["params"] == {"value": "203.0.113.45"}
    assert calls[0]["headers"]["X-API-Key"] == "test-key"
    assert calls[0]["timeout"] == (1.5, 1.5)
    assert "test-key" not in resp.get_data(as_text=True)   # key never returned


def test_enrichment_not_in_feed_is_200_found_false(client, admin_headers, threat_id, feed):
    feed(FakeResponse(404, {"error": "not found"}))
    body = client.get(f"/threats/{threat_id}/enrichment", headers=admin_headers).get_json()
    assert body["found"] is False and body["enrichment"] is None


@pytest.mark.parametrize("kwargs, fragment", [
    ({"exc": requests.ConnectTimeout("t")}, "timed out after 1.5 s"),
    ({"exc": requests.ConnectionError("refused")}, "unreachable"),
    ({"response": FakeResponse(500, {"error": "x"})}, "returned HTTP 500"),
    ({"response": FakeResponse(401, {"error": "key"})}, "rejected our credentials"),
    ({"response": FakeResponse(200, GOOD, stall=True)}, "timed out")])
def test_enrichment_feed_failures_are_503(client, analyst_headers, threat_id, feed, kwargs, fragment):
    feed(**kwargs)
    resp = client.get(f"/threats/{threat_id}/enrichment", headers=analyst_headers)
    assert resp.status_code == 503 and fragment in resp.get_json()["message"]
    assert resp.get_json()["source"]["name"] == "MockIntel Threat Feed"


@pytest.mark.parametrize("response, fragment", [
    (FakeResponse(200, b"<html>maintenance</html>"), "not valid JSON"),
    (FakeResponse(200, {"indicator": "x", "pad": "A" * 70000}), "exceeds 64 KiB"),
    (FakeResponse(200, {"indicator": "other.example.org"}), "different indicator")])
def test_enrichment_invalid_feed_data_is_502(client, analyst_headers, threat_id, feed,
                                              response, fragment):
    feed(response)
    resp = client.get(f"/threats/{threat_id}/enrichment", headers=analyst_headers)
    assert resp.status_code == 502 and fragment in resp.get_json()["message"]


def test_enrichment_unconfigured_feed_is_503(client, analyst_headers, threat_id, monkeypatch):
    monkeypatch.delenv("FEED_URL", raising=False)
    resp = client.get(f"/threats/{threat_id}/enrichment", headers=analyst_headers)
    assert resp.status_code == 503 and "not configured" in resp.get_json()["message"]


def test_enrichment_missing_threat_404_and_roles(client, admin_headers, auditor_headers, feed):
    feed(FakeResponse(200, GOOD))
    assert client.get("/threats/999/enrichment", headers=admin_headers).status_code == 404
    assert client.get("/threats/1/enrichment").status_code == 401
    assert client.get("/threats/1/enrichment", headers=auditor_headers).status_code == 403
