"""Pytest fixtures: temporary database, test secrets, no network.

Author: Zenab Bassam
"""
import pytest

import common.auth
import common.db
from users_service.sprint2 import app as sprint2
from users_service.sprint2 import optimizations
from users_service.sprint2.config import Settings

PASSWORD = "TestPass123"


def make_settings(tmp_path, **overrides):
    """Settings that point only at test resources."""
    values = dict(jwt_secret="t" * 40, service_key="k" * 40,
                  db_path=str(tmp_path / "test.db"),
                  audit_url="http://audit.invalid",
                  login_limit=(1000, 60), register_limit=(1000, 60),
                  optimized=True, fault_demo=False, environment="test")
    values.update(overrides)
    return Settings(**values)


def register(client, username, role="Regular User", headers=None):
    return client.post("/users/register", headers=headers, json={
        "full_name": f"Test {username}", "username": username,
        "email": f"{username}@example.com", "password": PASSWORD,
        "department": "IT", "role": role})


def auth_header(client, username):
    response = client.post("/users/login",
                           json={"username": username, "password": PASSWORD})
    return {"Authorization": f"Bearer {response.get_json()['token']}"}


@pytest.fixture(autouse=True)
def audit_events(monkeypatch):
    """Capture audit calls instead of sending them."""
    events = []

    def fake_post(url, json, headers, timeout):
        events.append(json)

    monkeypatch.setattr(common.auth.requests, "post", fake_post)
    # remember global state so it is restored after each test
    monkeypatch.setattr(common.db, "DB_PATH", common.db.DB_PATH)
    yield events
    optimizations.dispatcher.flush()
    optimizations.apply(False)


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
def accounts(client):
    """One account per role; returns {name: (id, headers)}."""
    first = register(client, "admin", "Security Administrator")
    result = {"admin": (first.get_json()["user"]["id"],
                        auth_header(client, "admin"))}
    for name, role in (("analyst", "Security Analyst"),
                       ("auditor", "Auditor"), ("alice", "Regular User")):
        made = register(client, name, role, result["admin"][1])
        result[name] = (made.get_json()["user"]["id"],
                        auth_header(client, name))
    return result
