"""Pytest fixtures: temporary database, test secrets, no network.

Author: Yasmina Mansour
"""
import pytest
import requests

import common.auth
import common.db
from incidents_service.sprint2 import app as sprint2
from incidents_service.sprint2 import optimizations
from incidents_service.sprint2.base import sprint1
from incidents_service.sprint2.config import Settings

ROLE_NAMES = {"admin": common.auth.ADMIN, "analyst": common.auth.ANALYST,
              "auditor": common.auth.AUDITOR, "alice": common.auth.USER}


class FakeResponse:
    """The parts of a requests response that the service reads."""

    def __init__(self, status_code=200, body=None):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


class FakeUsers:
    """Stands in for the Users service; set .failure or .status to break it."""

    def __init__(self):
        self.users, self.failure, self.status, self.calls = [], None, 200, 0

    def get(self, url, **kwargs):
        if url.endswith("/health"):
            if self.failure:
                raise self.failure
            return FakeResponse(self.status)
        self.calls += 1
        if self.failure:
            raise self.failure
        return FakeResponse(self.status, {"users": self.users})


def make_settings(tmp_path, **overrides):
    """Settings that point only at test resources."""
    values = dict(jwt_secret="t" * 40, service_key="k" * 40,
                  db_path=str(tmp_path / "test.db"),
                  users_url="http://users.invalid",
                  audit_url="http://audit.invalid", environment="test")
    values.update(overrides)
    return Settings(**values)


def add_user(username, role):
    """Insert a user directly; the Users service is not under test."""
    conn = common.db.get_connection()
    cur = conn.execute(
        "INSERT INTO users (full_name, username, email, password_hash, "
        "department, role) VALUES (?,?,?,?,?,?)",
        (f"Test {username}", username, f"{username}@example.com", "unused",
         "IT", role))
    conn.commit()
    conn.close()
    return cur.lastrowid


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


def incident_body(**overrides):
    """A valid request body for creating an incident."""
    values = dict(title="Suspicious login", description="Many failures",
                  category="Unauthorized Access", severity="High",
                  affected_asset="web-01")
    values.update(overrides)
    return values


@pytest.fixture(autouse=True)
def users(monkeypatch, tmp_path):
    """Fake the Users service and keep global state from leaking."""
    fake = FakeUsers()
    # Nothing, including teardown, may touch the real security.db.
    monkeypatch.setattr(common.db, "DB_PATH", str(tmp_path / "unused.db"))
    monkeypatch.setattr(requests, "get", fake.get)
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(common.auth, name, getattr(common.auth, name))
    monkeypatch.setattr(sprint1, "USERS_URL", sprint1.USERS_URL)
    monkeypatch.setattr(sprint1, "requests", sprint1.requests)
    yield fake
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
def accounts(app, users):
    """One account per role; returns {name: (id, headers)}."""
    result = {}
    for name, role in ROLE_NAMES.items():
        user_id = add_user(name, role)
        token = common.auth.create_token(user_id, name, role)
        result[name] = (user_id, {"Authorization": f"Bearer {token}"})
        users.users.append({"id": user_id, "username": name, "role": role})
    return result


@pytest.fixture
def incident(client, accounts):
    """One stored incident."""
    response = client.post("/incidents", headers=accounts["admin"][1],
                           json=incident_body())
    return response.get_json()["incident"]
