"""Pytest fixtures: temporary database, test secrets, no network.

Author: Yasmina Mansour
"""
import pytest
import requests

import common.auth
import common.db
from notifications_service.sprint2 import app as sprint2
from notifications_service.sprint2 import optimizations
from notifications_service.sprint2.base import sprint1
from notifications_service.sprint2.config import Settings

ROLE_NAMES = {"admin": common.auth.ADMIN, "analyst": common.auth.ANALYST,
              "auditor": common.auth.AUDITOR, "alice": common.auth.USER,
              "bob": common.auth.USER}


class FakeResponse:
    """The parts of a requests response that the service reads."""

    def __init__(self, status_code=200, body=None):
        self.status_code, self._body = status_code, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeUsers:
    """Stands in for the Users service; set .failure or .reply to break it."""

    def __init__(self):
        self.users, self.failure, self.reply = [], None, None

    def get(self, url, **kwargs):
        if self.failure:
            raise self.failure
        return self.reply or FakeResponse(200, {"users": self.users})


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


def notification_body(user_id, **overrides):
    """A valid request body for creating a notification."""
    values = dict(user_id=user_id, title="Patch required",
                  message="Please patch your server",
                  notification_type="Vulnerability Alert", severity="High")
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
def note(client, accounts):
    """One stored notification for alice."""
    response = client.post("/notifications", headers=accounts["admin"][1],
                           json=notification_body(accounts["alice"][0]))
    return response.get_json()["notification"]
