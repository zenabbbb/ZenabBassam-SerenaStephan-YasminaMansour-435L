"""Pytest fixtures: temporary database, test secrets, no network.

Author: Yasmina Mansour
"""
import pytest

import common.auth
import common.db
from vulnerabilities_service.sprint2 import app as sprint2
from vulnerabilities_service.sprint2 import optimizations
from vulnerabilities_service.sprint2.config import Settings

ROLE_NAMES = {"admin": common.auth.ADMIN, "analyst": common.auth.ANALYST,
              "auditor": common.auth.AUDITOR, "alice": common.auth.USER}


def make_settings(tmp_path, **overrides):
    """Settings that point only at test resources."""
    values = dict(jwt_secret="t" * 40, service_key="k" * 40,
                  db_path=str(tmp_path / "test.db"),
                  audit_url="http://audit.invalid", environment="test")
    values.update(overrides)
    return Settings(**values)


def add_asset(name):
    """Insert an asset directly and return its id."""
    conn = common.db.get_connection()
    cur = conn.execute(
        "INSERT INTO assets (name, asset_type, ip_address, department, owner, "
        "criticality) VALUES (?, 'Server', '10.0.0.1', 'IT', 'admin', 'High')",
        (name,))
    conn.commit()
    conn.close()
    return cur.lastrowid


def vuln_body(**overrides):
    """A valid request body for adding a vulnerability."""
    values = dict(title="Remote code execution", description="Unpatched server",
                  cve_id="CVE-2026-1234", cvss_score=9.8, severity="Critical",
                  affected_asset="web-01", discovery_source="Nessus scan")
    values.update(overrides)
    return values


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    """Keep global state from leaking between tests."""
    # Nothing, including teardown, may touch the real security.db.
    monkeypatch.setattr(common.db, "DB_PATH", str(tmp_path / "unused.db"))
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(common.auth, name, getattr(common.auth, name))
    yield
    optimizations.dispatcher.flush()
    optimizations.apply(False)


@pytest.fixture(autouse=True)
def events(monkeypatch):
    """Capture audit events instead of sending them over HTTP."""
    sent = []
    monkeypatch.setattr(common.auth.requests, "post",
                        lambda url, json, headers, timeout: sent.append(json))
    return sent


@pytest.fixture(params=[False, True], ids=["sprint1-path", "optimized"])
def optimized(request):
    """Run behaviour tests before and after the optimizations."""
    return request.param


@pytest.fixture
def app(tmp_path, optimized):
    return sprint2.create_app(make_settings(tmp_path, optimized=optimized))


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def accounts(app):
    """One token per role; returns {name: headers}."""
    result = {}
    for number, (name, role) in enumerate(ROLE_NAMES.items(), start=1):
        token = common.auth.create_token(number, name, role)
        result[name] = {"Authorization": f"Bearer {token}"}
    return result


@pytest.fixture
def vuln(client, accounts):
    """One stored vulnerability."""
    response = client.post("/vulnerabilities", headers=accounts["admin"],
                           json=vuln_body())
    return response.get_json()["vulnerability"]
