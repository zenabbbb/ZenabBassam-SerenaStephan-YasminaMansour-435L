"""Repeatable profiling workload for the Reports service (Sprint II).

Author: Serena Stephan

Drives the real Flask app (reports_service.app) through Flask's test client,
so every request goes through JWT authentication, the role check, the
ReportModel queries and SQLite - the same code path as production.

Isolation: common.db.DB_PATH is pointed at a fresh temporary file before the
app is imported, so the demonstration database is never touched. The tables
are created with the owner services' own Sprint I init_db() functions and
filled with deterministic data (random.Random(42)). The Audit call is
replaced by a no-op so network latency does not distort the measurements.

Data (default):  50 users, 300 assets, 5,000 incidents, 2,000 vulnerabilities,
                 1,000 threats, 20,000 audit log entries
Requests:        each of the six Sprint I reports x R (default 200), in turn:
                 summary, incidents, assets, threats, vulnerabilities, activity
"""
import datetime
import os
import random
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import common.db as shared_db  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="reports_profile_")
shared_db.DB_PATH = os.path.join(_TMP, "profile.db")

from common.auth import AUDITOR, create_token  # noqa: E402
import reports_service.app as reports_app  # noqa: E402

reports_app.log_event = lambda *args, **kwargs: None  # no network during profiling

REPEATS = int(os.environ.get("WORKLOAD_REPEATS", "200"))
REPORTS = ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
INCIDENT_STATUSES = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]
VULN_STATUSES = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
CATEGORIES = ["Malware Infection", "Unauthorized Access", "Phishing Attack",
              "Data Breach", "Denial of Service", "Insider Threat"]
ASSET_TYPES = ["Server", "Workstation", "Laptop", "Router", "Firewall", "Database"]
THREAT_TYPES = ["IP Address", "Domain", "File Hash", "Malware Signature", "Other"]
ACTIONS = (["LOGIN_SUCCESS"] * 6 + ["LOGIN_FAILED"] * 3 + ["LOGIN_BLOCKED"]
           + ["INCIDENT_CREATED", "ASSET_UPDATED", "REPORT_GENERATED", "THREAT_ADDED",
              "UNAUTHORIZED_ACCESS", "PLAYBOOK_CREATED"])


def create_tables():
    """The tables belong to other services: create them with their own init_db()."""
    from audit_service.database import init_db as init_logs
    from incidents_service.database import init_db as init_incidents
    from threats_service.database import init_db as init_threats
    from vulnerabilities_service.database import init_db as init_vulnerabilities
    for init in (init_incidents, init_vulnerabilities, init_threats, init_logs):
        init()                       # users and assets come from common.db.init_base_tables()


def seed(n_users=50, n_assets=300, n_incidents=5000, n_vulns=2000, n_threats=1000,
         n_logs=20000):
    create_tables()
    rng = random.Random(42)
    start = datetime.datetime(2026, 1, 1)

    def stamp(day_span=330):
        return (start + datetime.timedelta(minutes=rng.randint(0, day_span * 1440))
                ).strftime("%Y-%m-%d %H:%M:%S")

    conn = shared_db.get_connection()
    with conn:
        conn.executemany(
            "INSERT INTO users (id, full_name, username, email, password_hash, department, role) "
            "VALUES (?, ?, ?, ?, 'x', 'SOC', 'Security Analyst')",
            [(i, f"User {i}", f"user{i}", f"user{i}@example.com") for i in range(1, n_users + 1)])
        conn.executemany(
            "INSERT INTO assets (id, name, asset_type, ip_address, department, owner, criticality) "
            "VALUES (?, ?, ?, ?, 'IT', 'it.team', ?)",
            [(i, f"asset-{i:03d}", rng.choice(ASSET_TYPES), f"10.0.{i // 250}.{i % 250}",
              rng.choice(SEVERITIES)) for i in range(1, n_assets + 1)])
        incidents = []
        for _ in range(n_incidents):
            created = stamp()
            status = rng.choice(INCIDENT_STATUSES)
            resolved = None
            if status in ("Resolved", "Closed"):
                resolved = (datetime.datetime.strptime(created, "%Y-%m-%d %H:%M:%S")
                            + datetime.timedelta(minutes=rng.randint(30, 9000))
                            ).strftime("%Y-%m-%d %H:%M:%S")
            asset = rng.randint(1, n_assets)
            incidents.append((f"Incident on asset-{asset:03d}", "details",
                              rng.choice(CATEGORIES), rng.choice(SEVERITIES), "analyst",
                              f"asset-{asset:03d}", asset, status, created, resolved))
        conn.executemany(
            "INSERT INTO incidents (title, description, category, severity, reporter, "
            "affected_asset, asset_id, status, created_at, resolved_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", incidents)
        conn.executemany(
            "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, "
            "affected_asset, asset_id, discovery_source, status, created_at) "
            "VALUES (?, 'details', ?, ?, ?, ?, ?, 'scanner', ?, ?)",
            [(f"Vulnerability {i}", f"CVE-2026-{10000 + i}", round(rng.uniform(1, 10), 1),
              rng.choice(SEVERITIES), f"asset-{a:03d}", a, rng.choice(VULN_STATUSES), stamp())
             for i, a in ((i, rng.randint(1, n_assets)) for i in range(n_vulns))])
        conn.executemany(
            "INSERT INTO threats (threat_type, threat_value, description, severity, source, "
            "date_added) VALUES (?, ?, 'indicator', ?, 'feed', ?)",
            [(rng.choice(THREAT_TYPES), f"indicator-{i}", rng.choice(SEVERITIES), stamp())
             for i in range(n_threats)])
        conn.executemany(
            "INSERT INTO logs (user_id, username, action, description, severity, service, "
            "timestamp) VALUES (?, ?, ?, 'event', 'Information', 'Users', ?)",
            [(u, f"user{u}", rng.choice(ACTIONS), stamp())
             for u in (rng.randint(1, n_users) for _ in range(n_logs))])
    conn.close()


def prepare(label):
    """Seed the database (outside any measurement), then select the code path:
    'before' = Sprint I; 'after' = the Sprint II corrections and optimisations
    installed exactly as the Sprint II entry point serve.py does."""
    if not os.path.exists(shared_db.DB_PATH) or os.path.getsize(shared_db.DB_PATH) == 0:
        seed()
    from reports_service.sprint2 import corrections, optimizations
    if label == "after":
        corrections.install(reports_app)
        optimizations.install(reports_app)
    else:
        optimizations.uninstall(reports_app)
        corrections.uninstall(reports_app)
    return reports_app.ReportModel


def run(repeats=REPEATS, verbose=True):
    """Request each report `repeats` times and return {phase: seconds}."""
    client = reports_app.app.test_client()
    auditor = {"Authorization": "Bearer " + create_token(3, "auditor", AUDITOR)}
    timings = {}
    for name in REPORTS:
        t0 = time.perf_counter()
        for _ in range(repeats):
            r = client.get(f"/reports/{name}", headers=auditor)
            assert r.status_code == 200, r.get_json()
        timings[f"GET /reports/{name} x{repeats}"] = time.perf_counter() - t0
    if verbose:
        model = reports_app.ReportModel
        print(f"Workload: 6 reports x {repeats} requests, "
              f"model={model.__module__}.{model.__name__}")
        for name, secs in timings.items():
            print(f"  {name:<36} {secs:8.3f} s")
        print(f"  {'TOTAL':<36} {sum(timings.values()):8.3f} s")
    return timings


if __name__ == "__main__":
    run()
