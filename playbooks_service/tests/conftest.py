"""Pytest fixtures for the Playbooks service (Sprint II).

Author: Serena Stephan

The tests never touch the shared security.db used for demonstrations:
common.db.DB_PATH is redirected to a temporary file BEFORE the Flask app is
imported (the app creates its tables at import time), and every test then
gets its own fresh database. Calls to the Audit service are replaced by an
in-memory recorder so the tests need no network and stay fast.

The app is assembled the way serve.py assembles it (input guard,
recommendation endpoint, JSON error handlers), because Flask only accepts
hooks and blueprints before the first request. The performance
optimisations are switched on per test (test_sprint2_optimizations.py), so
the Sprint I tests run against the Sprint I model and routes.
"""
import datetime
import os
import tempfile

import jwt
import pytest

import common.db as shared_db

_SESSION_DIR = tempfile.mkdtemp(prefix="playbooks_test_")
shared_db.DB_PATH = os.path.join(_SESSION_DIR, "import_time.db")

import common.auth as common_auth  # noqa: E402
from common.auth import ADMIN, ANALYST, AUDITOR, USER, SECRET_KEY, create_token  # noqa: E402
import playbooks_service.app as playbooks_app  # noqa: E402
from playbooks_service.database import init_db  # noqa: E402
from playbooks_service.sprint2 import input_guard, recommendations  # noqa: E402
from serena_shared.service_runtime import register_error_handlers  # noqa: E402

input_guard.install(playbooks_app.app)
recommendations.install(playbooks_app.app)
register_error_handlers(playbooks_app.app, "Playbooks")

# users referenced by the tokens below (playbooks.created_by is a foreign key)
TEST_USERS = [(1, "admin", ADMIN), (2, "analyst", ANALYST), (3, "auditor", AUDITOR),
              (4, "regular", USER)]


@pytest.fixture(autouse=True)
def test_db(tmp_path, monkeypatch):
    """Give every test an isolated, freshly initialised SQLite database."""
    db_file = tmp_path / "playbooks_test.db"
    monkeypatch.setattr(shared_db, "DB_PATH", str(db_file))
    init_db()
    conn = shared_db.get_connection()
    conn.executemany("INSERT INTO users (id, full_name, username, email, password_hash, "
                     "department, role) VALUES (?, ?, ?, ?, 'x', 'SOC', ?)",
                     [(i, name.title(), name, f"{name}@example.com", role)
                      for i, name, role in TEST_USERS])
    conn.commit()
    conn.close()
    return db_file


@pytest.fixture(autouse=True)
def audit_log(monkeypatch):
    """Record audit events instead of sending them to the Audit service."""
    events = []

    def fake_log_event(user_id, username, action, description,
                       severity="Information", service="Users"):
        events.append({"user_id": user_id, "username": username,
                       "action": action, "description": description,
                       "severity": severity, "service": service})

    monkeypatch.setattr(playbooks_app, "log_event", fake_log_event)
    monkeypatch.setattr(common_auth, "log_event", fake_log_event)   # 403s from roles_required
    return events


@pytest.fixture(autouse=True)
def input_guard_on():
    playbooks_app.app.config["PLAYBOOKS_INPUT_GUARD"] = True
    yield


@pytest.fixture
def client():
    playbooks_app.app.config["TESTING"] = True
    with playbooks_app.app.test_client() as c:
        yield c


def _headers(role, user_id=1, username="tester"):
    return {"Authorization": f"Bearer {create_token(user_id, username, role)}"}


@pytest.fixture
def admin_headers():
    return _headers(ADMIN, 1, "admin")


@pytest.fixture
def analyst_headers():
    return _headers(ANALYST, 2, "analyst")


@pytest.fixture
def auditor_headers():
    return _headers(AUDITOR, 3, "auditor")


@pytest.fixture
def user_headers():
    return _headers(USER, 4, "regular")


@pytest.fixture
def expired_headers():
    payload = {"user_id": 1, "username": "admin", "role": ADMIN,
               "exp": datetime.datetime.now(datetime.timezone.utc)
               - datetime.timedelta(minutes=5)}
    return {"Authorization": "Bearer " + jwt.encode(payload, SECRET_KEY, algorithm="HS256")}


@pytest.fixture
def valid_playbook():
    """A valid request body for POST /playbooks."""
    return {"name": "Phishing Response", "description": "Contain a phishing campaign",
            "incident_category": "Phishing", "severity": "High"}


@pytest.fixture
def seeded(client, admin_headers, analyst_headers):
    """Three playbooks through the API; the first one gets three actions."""
    bodies = [
        {"name": "Phishing Response", "description": "Contain a phishing campaign",
         "incident_category": "Phishing", "severity": "High"},
        {"name": "Malware Containment", "description": "Isolate infected hosts",
         "incident_category": "Malware", "severity": "Critical"},
        {"name": "Data Leak Review", "description": "Assess exposed data",
         "incident_category": "Data Breach", "severity": "Low"},
    ]
    created = []
    for body in bodies:
        resp = client.post("/playbooks", json=body, headers=admin_headers)
        assert resp.status_code == 201
        created.append(resp.get_json()["playbook"])
    for text in ("Block sender domain", "Purge emails from mailboxes", "Reset credentials"):
        resp = client.post("/playbooks/1/actions", json={"description": text},
                           headers=analyst_headers)
        assert resp.status_code == 201
    return created
