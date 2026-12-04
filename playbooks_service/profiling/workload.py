"""Repeatable profiling workload for the Playbooks service (Sprint II).

Author: Serena Stephan

Drives the real Flask app (playbooks_service.app) through Flask's test client,
so every request goes through JWT authentication, role checks, validation,
the PlaybookModel data layer and SQLite - the same code path as production.

Isolation: the shared common.db.DB_PATH is pointed at a fresh temporary file
before the app is imported, so the demonstration database is never touched.
The Audit call is replaced by a no-op so that network latency to another
service does not distort the measurements.

The workload is deterministic (random.Random(42)), so before/after runs
execute exactly the same requests:
  phase 1  seed       POST /playbooks x P                       (default 200)
  phase 2  actions    POST /playbooks/<id>/actions x 10 per playbook
                      (half with an explicit step_number, half auto-numbered,
                       one in three assigned to an existing user)
  phase 3  conflicts  POST /playbooks/<id>/actions x 100 with a step that exists (409)
  phase 4  get        GET  /playbooks/<id> x 500 (playbook + its actions)
  phase 5  list       GET  /playbooks x 50
  phase 6  status     PUT  /actions/<id>/status x 500
  phase 7  delete     DELETE /playbooks/<id> x 50
"""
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

_TMP = tempfile.mkdtemp(prefix="playbooks_profile_")
shared_db.DB_PATH = os.path.join(_TMP, "profile.db")

from common.auth import ADMIN, ANALYST, create_token  # noqa: E402
import playbooks_service.app as playbooks_app  # noqa: E402

playbooks_app.log_event = lambda *args, **kwargs: None  # no network during profiling

N_PLAYBOOKS = int(os.environ.get("WORKLOAD_PLAYBOOKS", "200"))
ACTIONS_PER_PLAYBOOK = 10
SEVERITIES = ["Low", "Medium", "High", "Critical"]
CATEGORIES = ["Phishing", "Malware", "Ransomware", "Unauthorized Access", "Data Breach",
              "DDoS", "Account Takeover", "Insider Threat"]
STATUSES = ["Pending", "In Progress", "Completed"]


def _create_users(n=5):
    """Users referenced by assigned_user_id (the users table belongs to another service)."""
    conn = shared_db.get_connection()
    for i in range(1, n + 1):
        conn.execute("INSERT OR IGNORE INTO users (id, full_name, username, email, password_hash, "
                     "department, role) VALUES (?, ?, ?, ?, 'x', 'SOC', 'Security Analyst')",
                     (i, f"Responder {i}", f"responder{i}", f"responder{i}@example.com"))
    conn.commit()
    conn.close()


def prepare(label):
    """'before' = Sprint I code paths; 'after' = Sprint II optimisations installed
    exactly as the Sprint II entry point serve.py does."""
    from playbooks_service.sprint2 import optimizations
    if label == "after":
        optimizations.install(playbooks_app)
    else:
        optimizations.uninstall(playbooks_app)
    return playbooks_app.PlaybookModel


def run(n_playbooks=N_PLAYBOOKS, verbose=True):
    """Execute the seven workload phases and return {phase: seconds}."""
    _create_users()
    rng = random.Random(42)
    client = playbooks_app.app.test_client()
    admin = {"Authorization": "Bearer " + create_token(1, "admin", ADMIN)}
    analyst = {"Authorization": "Bearer " + create_token(2, "analyst", ANALYST)}
    timings = {}
    n_actions = n_playbooks * ACTIONS_PER_PLAYBOOK

    t0 = time.perf_counter()
    for i in range(n_playbooks):
        body = {"name": f"Playbook {i:04d} {rng.choice(CATEGORIES)}",
                "description": f"Response procedure {i} for campaign {rng.randint(1, 40)}",
                "incident_category": rng.choice(CATEGORIES),
                "severity": rng.choice(SEVERITIES)}
        r = client.post("/playbooks", json=body, headers=admin)
        assert r.status_code == 201, r.get_json()
    timings["seed (POST playbooks x%d)" % n_playbooks] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for i in range(n_actions):
        pid, step = i % n_playbooks + 1, i // n_playbooks + 1
        body = {"description": f"Step {step}: {rng.choice(['isolate host', 'reset credentials', 'block IP', 'notify owner', 'collect evidence'])}"}
        if i % 2 == 0:
            body["step_number"] = step
        if i % 3 == 0:
            body["assigned_user_id"] = rng.randint(1, 5)
        r = client.post(f"/playbooks/{pid}/actions", json=body, headers=analyst)
        assert r.status_code == 201, r.get_json()
    timings["actions (POST x%d)" % n_actions] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(100):
        r = client.post(f"/playbooks/{rng.randint(1, n_playbooks)}/actions", headers=analyst,
                        json={"description": "duplicate", "step_number": rng.randint(1, 10)})
        assert r.status_code == 409, r.get_json()
    timings["conflicts (POST 409 x100)"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(500):
        r = client.get(f"/playbooks/{rng.randint(1, n_playbooks)}", headers=analyst)
        assert r.status_code == 200 and len(r.get_json()["playbook"]["actions"]) == 10
    timings["get playbook (GET x500)"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(50):
        r = client.get("/playbooks", headers=analyst)
        assert r.get_json()["count"] == n_playbooks
    timings["list (GET all x50)"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(500):
        r = client.put(f"/actions/{rng.randint(1, n_actions)}/status", headers=analyst,
                       json={"status": rng.choice(STATUSES)})
        assert r.status_code == 200, r.get_json()
    timings["status (PUT x500)"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for pid in range(n_playbooks - 49, n_playbooks + 1):
        r = client.delete(f"/playbooks/{pid}", headers=admin)
        assert r.status_code == 200 and r.get_json()["actions_deleted"] == 10
    timings["delete (DELETE x50)"] = time.perf_counter() - t0

    if verbose:
        total = sum(timings.values())
        model = playbooks_app.PlaybookModel
        print(f"Workload: {n_playbooks} playbooks, {n_actions} actions, "
              f"model={model.__module__}.{model.__name__}")
        for name, secs in timings.items():
            print(f"  {name:<28} {secs:8.3f} s")
        print(f"  {'TOTAL':<28} {total:8.3f} s")
    return timings


if __name__ == "__main__":
    run()
