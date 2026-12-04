"""Pytest fixtures for the Threat Intelligence service (Sprint II).

Author: Serena Stephan

The tests never touch the shared security.db used for demonstrations:
common.db.DB_PATH is redirected to a temporary file BEFORE the Flask app is
imported (the app creates its tables at import time), and every test then
gets its own fresh, empty database. Calls to the Audit service are replaced
by an in-memory recorder so the tests need no network and stay fast.
"""
import datetime
import os
import tempfile

import jwt
import pytest

import common.db as shared_db

_SESSION_DIR = tempfile.mkdtemp(prefix="threats_test_")
shared_db.DB_PATH = os.path.join(_SESSION_DIR, "import_time.db")

from common.auth import ADMIN, ANALYST, AUDITOR, USER, SECRET_KEY, create_token  # noqa: E402
import threats_service.app as threats_app  # noqa: E402
from threats_service.database import init_db  # noqa: E402


@pytest.fixture(autouse=True)
def test_db(tmp_path, monkeypatch):
    """Give every test an isolated, freshly initialised SQLite database."""
    db_file = tmp_path / "threats_test.db"
    monkeypatch.setattr(shared_db, "DB_PATH", str(db_file))
    init_db()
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

    monkeypatch.setattr(threats_app, "log_event", fake_log_event)
    return events


@pytest.fixture
def client():
    threats_app.app.config["TESTING"] = True
    with threats_app.app.test_client() as c:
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
def valid_threat():
    """A valid request body for POST /threats."""
    return {"threat_type": "IP Address", "threat_value": "203.0.113.45",
            "description": "Known C2 server", "severity": "High",
            "source": "AlienVault OTX"}


@pytest.fixture
def seeded(client, admin_headers):
    """Insert three threats through the API and return them."""
    bodies = [
        {"threat_type": "IP Address", "threat_value": "198.51.100.7",
         "description": "Brute-force source", "severity": "Medium", "source": "Internal IDS"},
        {"threat_type": "Domain", "threat_value": "evil-login.example.com",
         "description": "Phishing domain", "severity": "Critical", "source": "PhishTank"},
        {"threat_type": "File Hash", "threat_value": "d41d8cd98f00b204e9800998ecf8427e",
         "description": "Dropper sample", "severity": "High", "source": "VirusTotal"},
    ]
    created = []
    for body in bodies:
        resp = client.post("/threats", json=body, headers=admin_headers)
        assert resp.status_code == 201
        created.append(resp.get_json()["threat"])
    return created
