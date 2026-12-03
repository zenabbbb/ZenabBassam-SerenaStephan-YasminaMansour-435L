"""Repeatable profiling workload for the Incident Management service.

Author: Yasmina Mansour

Usage (from the repository root):
    python -m incidents_service.profiling.workload TOOL MODE
    TOOL: timing | cpu | line | memory
    MODE: before (Sprint I code path) | after (optimized)

Workload: a temporary database with 5000 incidents, 5000 assets and 20000
investigation notes, and the real Audit service on a local port. Each round
creates an incident, lists all incidents, reads one with its notes, adds a
note and makes one forbidden (403) request.
"""
import cProfile
import gc
import io
import json
import logging
import os
import platform
import pstats
import random
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc

from werkzeug.serving import make_server

import audit_service.app as audit_app
import common.auth
import common.db
from audit_service.database import init_db as init_audit_db
from incidents_service.models import (CATEGORIES, SEVERITIES, IncidentModel)
from incidents_service.sprint2 import app as sprint2
from incidents_service.sprint2 import optimizations
from incidents_service.sprint2.config import Settings

INCIDENTS, NOTES, ROUNDS = 5000, 20000, 50
KEY = "s" * 40
REPORTS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def setup(optimized, folder):
    """Create the data, start Audit and return (client, headers)."""
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = make_server("127.0.0.1", 0, audit_app.app, threaded=True)
    audit_app.SERVICE_KEY = KEY
    settings = Settings(
        jwt_secret="p" * 40, service_key=KEY,
        db_path=os.path.join(folder, "profile.db"),
        users_url="http://127.0.0.1:9",
        audit_url=f"http://127.0.0.1:{server.server_port}",
        optimized=optimized, environment="profiling")
    app = sprint2.create_app(settings)
    init_audit_db()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    seed()
    headers = {}
    for name, role in (("admin", common.auth.ADMIN),
                       ("user", common.auth.USER)):
        token = common.auth.create_token(1, name, role)
        headers[name] = {"Authorization": f"Bearer {token}"}
    return app.test_client(), headers


def seed():
    """Insert one user, the assets, incidents and notes (same every run)."""
    pick = random.Random(435)
    conn = common.db.get_connection()
    conn.execute(
        "INSERT INTO users (full_name, username, email, password_hash, "
        "department, role) VALUES ('Admin', 'admin', 'admin@example.com', "
        "'unused', 'IT', 'Security Administrator')")
    conn.executemany(
        "INSERT INTO assets (name, asset_type, ip_address, department, owner,"
        " criticality) VALUES (?, 'Server', '10.0.0.1', 'IT', 'admin', "
        "'Medium')", [(f"asset-{i}",) for i in range(1, INCIDENTS + 1)])
    conn.executemany(
        "INSERT INTO incidents (title, description, category, severity, "
        "reporter, reporter_id, affected_asset, asset_id, status, created_at)"
        " VALUES (?, ?, ?, ?, 'admin', 1, ?, ?, 'Open', "
        "'2026-11-01 10:00:00')",
        [(f"Incident {i}", "Seeded for profiling", pick.choice(CATEGORIES),
          pick.choice(SEVERITIES), f"asset-{i}", i)
         for i in range(1, INCIDENTS + 1)])
    conn.executemany(
        "INSERT INTO investigation_notes (incident_id, analyst_id, "
        "analyst_username, content, created_at) VALUES (?, 1, 'admin', ?, "
        "'2026-11-01 11:00:00')",
        [(pick.randint(1, INCIDENTS), f"note {i}") for i in range(NOTES)])
    conn.commit()
    conn.close()


def operations(client, headers):
    """The five requests of one round: (name, callable, expected status)."""
    admin, user = headers["admin"], headers["user"]
    new = {"title": "Port scan", "description": "Repeated probes",
           "category": "Other", "severity": "Low",
           "affected_asset": f"asset-{INCIDENTS}"}
    middle = f"/incidents/{INCIDENTS // 2}"
    return [
        ("POST /incidents",
         lambda: client.post("/incidents", json=new, headers=admin), 201),
        ("GET /incidents",
         lambda: client.get("/incidents", headers=admin), 200),
        ("GET /incidents/{id}",
         lambda: client.get(middle, headers=admin), 200),
        ("add note", lambda: client.post(
            f"{middle}/notes", json={"content": "checked"},
            headers=admin), 201),
        ("forbidden request (403)",
         lambda: client.get("/incidents", headers=user), 403),
    ]


def run(client, headers, rounds=ROUNDS):
    """Run the workload; return response times in ms for each operation."""
    times = {}
    for _ in range(rounds):
        for name, call, expected in operations(client, headers):
            start = time.perf_counter()
            status = call().status_code
            times.setdefault(name, []).append(
                (time.perf_counter() - start) * 1000)
            assert status == expected, (name, status)
            # let queued audit events finish outside the timer
            optimizations.dispatcher.flush()
    return times


def timing(client, headers):
    run(client, headers, 2)  # warm up
    times = run(client, headers)
    result = {name: {"mean_ms": round(statistics.mean(v), 2),
                     "median_ms": round(statistics.median(v), 2)}
              for name, v in times.items()}
    return json.dumps(result, indent=2)


def cpu(client, headers):
    profiler = cProfile.Profile()
    profiler.enable()
    run(client, headers)
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out)
    out.write("=== Top 15 by cumulative time ===\n")
    stats.sort_stats("cumulative").print_stats(15)
    out.write("=== Top 15 by own time ===\n")
    stats.sort_stats("tottime").print_stats(15)
    return out.getvalue()


def optimized_path():
    """True when the optimizations are switched on."""
    return sprint2.sprint1.app.view_functions["get_incidents"] is \
        optimizations.optimized_get_incidents


def line(client, headers):
    from line_profiler import LineProfiler
    profiler = LineProfiler()
    if optimized_path():
        profiler.add_function(optimizations.find_asset_id_indexed)
        profiler.add_function(optimizations.list_incidents_json)
    else:
        profiler.add_function(IncidentModel.find_asset_id)
        profiler.add_function(IncidentModel.get_all)
    profiler.add_function(IncidentModel.get_notes)
    profiler.enable_by_count()
    run(client, headers)
    profiler.disable_by_count()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3)
    return out.getvalue()


def traced(action):
    """Return (peak KiB allocated while running action, its result)."""
    gc.collect()
    tracemalloc.start()
    result = action()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return round(peak / 1024, 1), result


def memory(client, headers):
    from memory_profiler import memory_usage
    run(client, headers, 1)  # warm up
    usage = memory_usage((run, (client, headers)), interval=0.05)
    samples = {}
    for _ in range(3):
        for name, call, expected in operations(client, headers):
            peak, status = traced(lambda: call().status_code)
            assert status == expected, (name, status)
            optimizations.dispatcher.flush()
            samples.setdefault(name, []).append(peak)
    peaks = {name: statistics.median(v) for name, v in samples.items()}
    build = optimizations.list_incidents_json if optimized_path() \
        else IncidentModel.get_all
    peaks[f"building the data for {INCIDENTS} incidents"] = statistics.median(
        traced(build)[0] for _ in range(3))
    return json.dumps({
        "memory_profiler_process_MiB": {"min": round(min(usage), 1),
                                        "peak": round(max(usage), 1)},
        "tracemalloc_peak_KiB_per_request": peaks}, indent=2)


def main():
    tool, mode = sys.argv[1], sys.argv[2]
    tools = {"timing": timing, "cpu": cpu, "line": line, "memory": memory}
    if tool not in tools or mode not in ("before", "after"):
        sys.exit(__doc__)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        client, headers = setup(mode == "after", folder)
        header = (f"Yasmina Mansour | Incidents service | {tool} profiling | "
                  f"{mode}\nPython {platform.python_version()} on "
                  f"{platform.system()} {platform.release()} | {INCIDENTS} "
                  f"incidents, {NOTES} notes, {ROUNDS} rounds\n\n")
        report = header + tools[tool](client, headers)
    os.makedirs(REPORTS, exist_ok=True)
    with open(os.path.join(REPORTS, f"{tool}_{mode}.txt"), "w",
              encoding="utf-8") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
