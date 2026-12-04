"""Create the tables the Reports service reads, and add demo data (Sprint II).

Author: Serena Stephan

The Reports service owns no table: it reads users and assets (common/db.py),
incidents (Incidents service), vulnerabilities (Vulnerabilities service),
threats (Threat Intelligence service) and logs (Audit service). Only Threats
and Playbooks run in this deployment, so the shared volume has no incidents,
vulnerabilities or logs table, and those reports would answer 503.

1. Tables: each missing table is created by its owner's unchanged Sprint I
   init_db() (the reports image contains those four database.py modules),
   so no schema is copied or changed. All statements are CREATE ... IF NOT
   EXISTS: existing tables and rows are kept.
2. Demo data, only into a table that is still empty (a second run changes
   nothing): 3 demo users (same ids as the demo tokens), 8 assets,
   36 incidents over the last 45 days, 14 vulnerabilities, 6 threats and
   about 150 audit-log events over the last 30 days. The data is
   deterministic (random.Random(2026)) but relative to today, so the
   analytics windows (e.g. days=30) always contain data.
   Times are written the way the owner services write them: incidents and
   vulnerabilities in local time (REPORTS_LOCAL_TZ, as datetime.now() on the
   team's hosts), audit logs in UTC (SQLite CURRENT_TIMESTAMP).

Run it inside the container (from deploy_serena/):
    Get-Content seed_reports_data.py | docker exec -i reports-service python -
"""
import datetime
import os
import random
import sys
from zoneinfo import ZoneInfo

sys.path.insert(0, "/app")
import common.db as shared_db  # noqa: E402

shared_db.DB_PATH = os.environ.get("DB_PATH", "/data/security.db")

from audit_service.database import init_db as init_logs  # noqa: E402
from incidents_service.database import init_db as init_incidents  # noqa: E402
from threats_service.database import init_db as init_threats  # noqa: E402
from vulnerabilities_service.database import init_db as init_vulnerabilities  # noqa: E402

for owner, init in (("Incidents", init_incidents), ("Vulnerabilities", init_vulnerabilities),
                    ("Threat Intelligence", init_threats), ("Audit", init_logs)):
    init()
    print(f"tables of the {owner} service: present (created by its own init_db() if missing)")

rng = random.Random(2026)
LOCAL = ZoneInfo(os.environ.get("REPORTS_LOCAL_TZ", "Asia/Beirut"))
NOW = datetime.datetime.now(datetime.timezone.utc)
STAMP = "%Y-%m-%d %H:%M:%S"
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def local(moment):
    return moment.astimezone(LOCAL).strftime(STAMP)


def ago(days_back, hour_span=24):
    return NOW - datetime.timedelta(days=rng.uniform(0, days_back),
                                    hours=rng.uniform(0, hour_span))


ASSETS = [("web-01", "Server", "10.0.1.10", "Critical"), ("db-01", "Database", "10.0.1.20", "Critical"),
          ("mail-01", "Server", "10.0.1.30", "High"), ("fw-edge", "Firewall", "10.0.0.1", "Critical"),
          ("vpn-gw", "Router", "10.0.0.2", "High"), ("hr-laptop-07", "Laptop", "10.0.5.107", "Medium"),
          ("fin-ws-12", "Workstation", "10.0.6.12", "Medium"), ("dev-ws-03", "Workstation", "10.0.7.3", "Low")]
CATEGORIES = ["Malware Infection", "Unauthorized Access", "Phishing Attack", "Data Breach",
              "Denial of Service", "Insider Threat"]
WEIGHTS = [8, 7, 5, 4, 4, 2, 4, 2]          # web-01 and db-01 are hit most often


def empty(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


conn = shared_db.get_connection()
with conn:
    for user_id, full_name, username, role in [
            (1, "Demo Administrator", "admin", "Security Administrator"),
            (2, "Demo Analyst", "analyst", "Security Analyst"),
            (3, "Demo Auditor", "auditor", "Auditor")]:
        conn.execute("INSERT OR IGNORE INTO users (id, full_name, username, email, password_hash, "
                     "department, role) VALUES (?, ?, ?, ?, '!', 'SOC', ?)",
                     (user_id, full_name, username, f"{username}@demo.invalid", role))

    if empty(conn, "assets"):
        conn.executemany("INSERT INTO assets (name, asset_type, ip_address, department, owner, "
                         "criticality) VALUES (?, ?, ?, 'IT', 'it.operations', ?)", ASSETS)
        print(f"assets: {len(ASSETS)} inserted")
    else:
        print("assets: table not empty, left unchanged")
    asset_rows = conn.execute("SELECT id, name FROM assets ORDER BY id LIMIT 8").fetchall()

    if empty(conn, "incidents"):
        rows = []
        for n in range(36):
            created = ago(45)
            asset = rng.choices(asset_rows, weights=WEIGHTS[:len(asset_rows)])[0]
            severity = rng.choices(SEVERITIES, weights=[3, 4, 3, 2])[0]
            status = rng.choices(["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"],
                                 weights=[3, 3, 2, 4, 3])[0]
            resolved = None
            if status in ("Resolved", "Closed"):
                hours = {"Critical": 6, "High": 18, "Medium": 40, "Low": 70}[severity]
                end = created + datetime.timedelta(hours=rng.uniform(0.5, 2) * hours)
                resolved = local(min(end, NOW))
            category = rng.choice(CATEGORIES)
            rows.append((f"{category} on {asset['name']}", "Demo incident for the Reports service",
                         category, severity, "analyst", 2, asset["name"], asset["id"], status,
                         local(created), resolved))
        conn.executemany(
            "INSERT INTO incidents (title, description, category, severity, reporter, reporter_id, "
            "affected_asset, asset_id, status, created_at, resolved_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        print(f"incidents: {len(rows)} inserted (local time {LOCAL.key})")
    else:
        print("incidents: table not empty, left unchanged")

    if empty(conn, "vulnerabilities"):
        rows = []
        for n in range(14):
            asset = rng.choices(asset_rows, weights=WEIGHTS[:len(asset_rows)])[0]
            cvss = round(rng.uniform(2.0, 10.0), 1)
            severity = ("Critical" if cvss >= 9 else "High" if cvss >= 7
                        else "Medium" if cvss >= 4 else "Low")
            rows.append((f"Demo vulnerability {n + 1}", f"CVE-2026-{21000 + n}", cvss, severity,
                         asset["name"], asset["id"],
                         rng.choice(["Open", "Open", "In Progress", "Resolved"]), local(ago(60))))
        conn.executemany(
            "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, "
            "affected_asset, asset_id, discovery_source, status, created_at) "
            "VALUES (?, 'Demo finding', ?, ?, ?, ?, ?, 'Nessus scan', ?, ?)", rows)
        print(f"vulnerabilities: {len(rows)} inserted")
    else:
        print("vulnerabilities: table not empty, left unchanged")

    if empty(conn, "threats"):
        rows = [("IP Address", "203.0.113.45", "Critical"), ("Domain", "login-verify.example", "High"),
                ("File Hash", "e3b0c44298fc1c149afbf4c8996fb924", "Critical"),
                ("IP Address", "198.51.100.23", "Medium"), ("Malware Signature", "Emotet.Gen", "High"),
                ("Domain", "cdn-update.example", "Low")]
        conn.executemany("INSERT INTO threats (threat_type, threat_value, description, severity, "
                         "source, date_added) VALUES (?, ?, 'Demo indicator', ?, 'demo feed', ?)",
                         [(t, v, s, local(ago(30))[:10]) for t, v, s in rows])
        print(f"threats: {len(rows)} inserted")
    else:
        print("threats: table not empty, left unchanged")

    if empty(conn, "logs"):
        actions = (["LOGIN_SUCCESS"] * 10 + ["LOGIN_FAILED"] * 5 + ["LOGIN_BLOCKED"] * 2
                   + ["INCIDENT_CREATED"] * 3 + ["REPORT_GENERATED"] * 2
                   + ["UNAUTHORIZED_ACCESS", "ASSET_UPDATED", "PLAYBOOK_CREATED"])
        users = [(1, "admin"), (2, "analyst"), (3, "auditor")]
        rows = []
        for _ in range(150):
            user_id, username = rng.choice(users)
            action = rng.choice(actions)
            severity = "Warning" if action in ("LOGIN_FAILED", "LOGIN_BLOCKED",
                                               "UNAUTHORIZED_ACCESS") else "Information"
            rows.append((user_id, username, action, f"Demo event {action.lower()}", severity,
                         "Users" if action.startswith("LOGIN") else "Incidents",
                         ago(30).strftime(STAMP)))           # UTC, like CURRENT_TIMESTAMP
        rows.sort(key=lambda r: r[-1])
        conn.executemany("INSERT INTO logs (user_id, username, action, description, severity, "
                         "service, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        print(f"logs: {len(rows)} inserted (UTC)")
    else:
        print("logs: table not empty, left unchanged")
conn.close()
