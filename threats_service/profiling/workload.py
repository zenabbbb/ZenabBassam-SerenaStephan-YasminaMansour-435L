"""Repeatable profiling workload for the Threat Intelligence service (Sprint II).

Author: Serena Stephan

Drives the real Flask app (threats_service.app) through Flask's test client,
so every request goes through JWT authentication, role checks, validation,
the ThreatModel data layer and SQLite - the same code path as production.

Isolation: the shared common.db.DB_PATH is pointed at a fresh temporary file
before the app is imported, so the demonstration database is never touched.
The Audit call is replaced by a no-op so that network latency to another
service does not distort the measurements.

The workload is deterministic (random.Random(42)), so before/after runs
execute exactly the same requests:
  phase 1  seed     POST /threats x N           (default 2000)
  phase 2  list     GET  /threats x 20          (returns all N rows)
  phase 3  search   GET  /threats/search x 300  (value / source / type / severity)
  phase 4  get      GET  /threats/<id> x 500
  phase 5  update   PUT  /threats/<id> x 200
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

_TMP = tempfile.mkdtemp(prefix="threats_profile_")
shared_db.DB_PATH = os.path.join(_TMP, "profile.db")

from common.auth import ADMIN, ANALYST, create_token  # noqa: E402
import threats_service.app as threats_app  # noqa: E402

threats_app.log_event = lambda *args, **kwargs: None  # no network during profiling

N_THREATS = int(os.environ.get("WORKLOAD_THREATS", "2000"))
SEVERITIES = ["Low", "Medium", "High", "Critical"]
SOURCES = ["AlienVault OTX", "Internal IDS", "PhishTank", "VirusTotal", "abuse.ch", "CERT-LB"]


def prepare(label):
    """'before' = Sprint I code paths; 'after' = Sprint II optimisations installed
    exactly as the Sprint II entry point serve.py does."""
    from threats_service.sprint2 import optimizations
    if label == "after":
        optimizations.install(threats_app)
    else:
        optimizations.uninstall(threats_app)
    return threats_app.ThreatModel


def _threat_body(i, rng):
    kind = i % 3
    if kind == 0:
        value = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
        ttype = "IP Address"
    elif kind == 1:
        value = f"host{i}.malicious-{rng.randint(1, 50)}.example.com"
        ttype = "Domain"
    else:
        value = f"{rng.getrandbits(256):064x}"
        ttype = "File Hash"
    return {"threat_type": ttype, "threat_value": value,
            "description": f"Indicator {i} observed in campaign {rng.randint(1, 40)}",
            "severity": rng.choice(SEVERITIES), "source": rng.choice(SOURCES)}


def run(n_threats=N_THREATS, verbose=True):
    """Execute the five workload phases and return {phase: seconds}."""
    rng = random.Random(42)
    client = threats_app.app.test_client()
    admin = {"Authorization": "Bearer " + create_token(1, "admin", ADMIN)}
    analyst = {"Authorization": "Bearer " + create_token(2, "analyst", ANALYST)}
    timings = {}

    t0 = time.perf_counter()
    for i in range(n_threats):
        r = client.post("/threats", json=_threat_body(i, rng), headers=admin)
        assert r.status_code == 201, r.get_json()
    timings["seed (POST x%d)" % n_threats] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(20):
        r = client.get("/threats", headers=analyst)
        assert r.get_json()["count"] == n_threats
    timings["list (GET all x20)"] = time.perf_counter() - t0

    queries = []
    for i in range(300):
        q = i % 4
        if q == 0:
            queries.append(f"value=malicious-{rng.randint(1, 50)}")
        elif q == 1:
            queries.append(f"value=10.0.{rng.randint(0, 7)}")
        elif q == 2:
            queries.append(f"source={rng.choice(SOURCES).split()[0].lower()}&severity={rng.choice(SEVERITIES)}")
        else:
            queries.append(f"type=domain&value=host{rng.randint(1, n_threats)}")
    t0 = time.perf_counter()
    for q in queries:
        r = client.get(f"/threats/search?{q}", headers=analyst)
        assert r.status_code == 200
    timings["search (GET x300)"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(500):
        r = client.get(f"/threats/{rng.randint(1, n_threats)}", headers=analyst)
        assert r.status_code == 200
    timings["get by id (GET x500)"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(200):
        r = client.put(f"/threats/{rng.randint(1, n_threats)}", headers=admin,
                       json={"severity": rng.choice(SEVERITIES), "description": "re-triaged"})
        assert r.status_code == 200
    timings["update (PUT x200)"] = time.perf_counter() - t0

    if verbose:
        total = sum(timings.values())
        model = threats_app.ThreatModel
        print(f"Workload: {n_threats} threats, model={model.__module__}.{model.__name__}")
        for name, secs in timings.items():
            print(f"  {name:<24} {secs:8.3f} s")
        print(f"  {'TOTAL':<24} {total:8.3f} s")
    return timings


if __name__ == "__main__":
    run()
