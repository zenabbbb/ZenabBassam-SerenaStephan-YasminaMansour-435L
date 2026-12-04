"""Pytest fixtures for the Reports service (Sprint II).

Author: Serena Stephan

The tests never touch the shared security.db used for demonstrations:
common.db.DB_PATH is redirected to a temporary file BEFORE the Flask app is
imported, and every test gets its own fresh database whose tables are created
by the owner services' own Sprint I init_db() functions (Reports only reads
them). Calls to the Audit service are replaced by an in-memory recorder.

The app is assembled the way serve.py assembles it (corrections with the
error classifier, analytics blueprint), because Flask only accepts error
handlers and blueprints before the first request. Tests of the Sprint I
behaviour use the `sprint1_code` fixture, which restores the Sprint I model
and run_report() for that test; the optimisations are switched on per test.

The `seeded` fixture inserts a small data set whose expected report values
are worked out by hand in the tests. Incident times are local time
(Asia/Beirut, UTC+2 in early March 2026), log times are UTC, as in the
real services.
"""
import datetime
import os
import tempfile

import jwt
import pytest

import common.db as shared_db

_SESSION_DIR = tempfile.mkdtemp(prefix="reports_test_")
shared_db.DB_PATH = os.path.join(_SESSION_DIR, "import_time.db")

import common.auth as common_auth  # noqa: E402
from common.auth import ADMIN, ANALYST, AUDITOR, USER, SECRET_KEY, create_token  # noqa: E402
import reports_service.app as reports_app  # noqa: E402
from reports_service.sprint2 import analytics, corrections, optimizations  # noqa: E402

corrections.install(reports_app)      # registers the JSON error handlers + C2 classifier
analytics.install(reports_app)

TEST_USERS = [(1, "admin", ADMIN), (2, "analyst", ANALYST), (3, "auditor", AUDITOR),
              (4, "regular", USER)]


def create_tables():
    """Each table is created by the service that owns it."""
    from audit_service.database import init_db as init_logs
    from incidents_service.database import init_db as init_incidents
    from threats_service.database import init_db as init_threats
    from vulnerabilities_service.database import init_db as init_vulnerabilities
    for init in (init_incidents, init_vulnerabilities, init_threats, init_logs):
        init()


@pytest.fixture(autouse=True)
def test_db(tmp_path, monkeypatch):
    """Give every test an isolated database with all source tables and 4 users."""
    db_file = tmp_path / "reports_test.db"
    monkeypatch.setattr(shared_db, "DB_PATH", str(db_file))
    create_tables()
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
        events.append({"user_id": user_id, "username": username, "action": action,
                       "description": description, "severity": severity,
                       "service": service})

    monkeypatch.setattr(reports_app, "log_event", fake_log_event)
    monkeypatch.setattr(common_auth, "log_event", fake_log_event)   # 403s from roles_required
    return events


@pytest.fixture(autouse=True)
def sprint2_layers(monkeypatch):
    """Default per test: corrections on, optimisations off, incidents in Beirut time."""
    monkeypatch.setenv("REPORTS_LOCAL_TZ", "Asia/Beirut")
    optimizations.uninstall(reports_app)
    corrections.install(reports_app)
    yield
    optimizations.uninstall(reports_app)
    corrections.install(reports_app)


@pytest.fixture
def sprint1_code():
    """Run the test against the unchanged Sprint I model and run_report()."""
    corrections.uninstall(reports_app)
    yield
    corrections.install(reports_app)


@pytest.fixture
def optimized():
    optimizations.install(reports_app)
    yield
    optimizations.uninstall(reports_app)


@pytest.fixture
def client():
    return reports_app.app.test_client()


def _headers(role, user_id, username):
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
               - datetime.timedelta(minutes=1)}
    return {"Authorization": "Bearer " + jwt.encode(payload, SECRET_KEY, algorithm="HS256")}


ASSETS = [(1, "web-01", "Server", "Critical"), (2, "db-01", "Database", "High"),
          (3, "laptop-07", "Laptop", "Low")]
# id, category, severity, status, asset, created_at (local), resolved_at (local)
INCIDENTS = [
    (1, "Malware Infection", "Critical", "Resolved", 1, "2026-03-01 10:00:00", "2026-03-01 16:00:00"),
    (2, "Phishing Attack", "High", "Open", 1, "2026-03-02 09:00:00", None),
    (3, "Unauthorized Access", "Medium", "Closed", 2, "2026-03-02 12:00:00", "2026-03-03 12:00:00"),
    (4, "Phishing Attack", "Low", "Under Investigation", 3, "2026-03-05 08:00:00", None),
    (5, "Malware Infection", "Critical", "Mitigated", 1, "2026-03-06 01:30:00", None),
]
# title, cve, cvss, severity, status, asset
VULNERABILITIES = [
    ("OpenSSL RCE", "CVE-2026-0001", 9.8, "Critical", "Open", 1),
    ("TLS downgrade", "CVE-2026-0002", 7.5, "High", "Resolved", 1),
    ("SQL injection", "CVE-2026-0003", 9.1, "Critical", "In Progress", 2),
    ("Weak cipher", "CVE-2026-0004", 3.1, "Low", "Open", 3),
]
THREATS = [("IP Address", "203.0.113.7", "Critical"), ("Domain", "evil.example", "High"),
           ("File Hash", "44d88612fea8a8f36de82e1278abb02f", "Critical")]
# action, UTC timestamp
LOGS = [("LOGIN_SUCCESS", "2026-03-05 21:00:00"), ("LOGIN_SUCCESS", "2026-03-05 21:05:00"),
        ("LOGIN_SUCCESS", "2026-03-05 21:10:00"), ("LOGIN_FAILED", "2026-03-05 21:15:00"),
        ("LOGIN_FAILED", "2026-03-05 21:16:00"), ("LOGIN_BLOCKED", "2026-03-05 21:17:00"),
        ("LOGIN_BLOCKED", "2026-03-05 21:18:00"), ("REPORT_GENERATED", "2026-03-05 21:20:00"),
        ("UNAUTHORIZED_ACCESS", "2026-03-06 07:00:00")]


@pytest.fixture
def seeded(test_db):
    conn = shared_db.get_connection()
    with conn:
        conn.executemany("INSERT INTO assets (id, name, asset_type, ip_address, department, "
                         "owner, criticality) VALUES (?, ?, ?, '10.0.0.1', 'IT', 'it', ?)",
                         ASSETS)
        conn.executemany(
            "INSERT INTO incidents (id, title, description, category, severity, reporter, "
            "affected_asset, asset_id, status, created_at, resolved_at) "
            "VALUES (?, ?, 'details', ?, ?, 'analyst', ?, ?, ?, ?, ?)",
            [(i, f"Incident {i}", cat, sev, ASSETS[a - 1][1], a, st, cr, rs)
             for i, cat, sev, st, a, cr, rs in INCIDENTS])
        conn.executemany(
            "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, "
            "affected_asset, asset_id, discovery_source, status, created_at) "
            "VALUES (?, 'details', ?, ?, ?, ?, ?, 'scanner', ?, '2026-03-01 09:00:00')",
            [(t, cve, cvss, sev, ASSETS[a - 1][1], a, st)
             for t, cve, cvss, sev, st, a in VULNERABILITIES])
        conn.executemany("INSERT INTO threats (threat_type, threat_value, description, severity, "
                         "source, date_added) VALUES (?, ?, 'ioc', ?, 'feed', '2026-03-01')",
                         THREATS)
        conn.executemany("INSERT INTO logs (user_id, username, action, description, severity, "
                         "service, timestamp) VALUES (1, 'admin', ?, 'event', 'Information', "
                         "'Users', ?)", LOGS)
    conn.close()
    return test_db
