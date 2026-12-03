"""Pytest fixtures: temporary database, test secrets, no network.

Author: Zenab Bassam
"""
import pytest

import audit_service.app as sprint1
import common.auth
import common.db
from audit_service.sprint2 import app as sprint2
from audit_service.sprint2 import optimizations
from audit_service.sprint2.config import Settings

ROLE_NAMES = {"admin": common.auth.ADMIN, "analyst": common.auth.ANALYST,
              "auditor": common.auth.AUDITOR, "alice": common.auth.USER}
KEY = {"X-Service-Key": "k" * 40}


def make_settings(tmp_path, **overrides):
    """Settings that point only at test resources."""
    values = dict(jwt_secret="t" * 40, service_key="k" * 40,
                  db_path=str(tmp_path / "test.db"),
                  audit_url="http://audit.invalid",
                  optimized=True, fault_demo=False, environment="test")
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


def log_body(**overrides):
    """A valid request body for creating a log."""
    values = dict(user_id=1, username="admin", action="MANUAL_ENTRY",
                  description="Reviewed the firewall", severity="Information",
                  service="Audit")
    values.update(overrides)
    return values


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    """Capture HTTP audit calls instead of sending them."""
    events = []

    def fake_post(url, json, headers, timeout):
        events.append(json)

    monkeypatch.setattr(common.auth.requests, "post", fake_post)
    # remember global state so it is restored after each test
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(common.auth, name, getattr(common.auth, name))
    monkeypatch.setattr(sprint1, "SERVICE_KEY", sprint1.SERVICE_KEY)
    monkeypatch.setattr(common.db, "DB_PATH", common.db.DB_PATH)
    yield events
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
def accounts(app):
    """One account per role; returns {name: (id, headers)}."""
    result = {}
    for name, role in ROLE_NAMES.items():
        user_id = add_user(name, role)
        token = common.auth.create_token(user_id, name, role)
        result[name] = (user_id, {"Authorization": f"Bearer {token}"})
    return result


@pytest.fixture
def log(client, accounts):
    """One stored log record."""
    response = client.post("/logs", headers=accounts["admin"][1],
                           json=log_body())
    return response.get_json()["log"]
