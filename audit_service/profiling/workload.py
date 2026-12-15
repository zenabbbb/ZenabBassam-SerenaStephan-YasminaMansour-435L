"""Repeatable profiling workload for the Security Audit Logging service.

Author: Zenab Bassam

Usage (from the repository root):
    python -m audit_service.profiling.workload TOOL MODE
    TOOL: timing | cpu | line | memory
    MODE: before (Sprint I code path) | after (optimized)

Workload: a temporary database with 10000 logs and the Audit service itself
also listening on a local port (the Sprint I code reports its own 403 events
over HTTP). Each round writes one log through /logs/internal and does one
GET /logs, one GET /logs/{id}, one search and one forbidden (403) request.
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

import common.auth
import common.db
from audit_service.models import SEVERITIES, LogModel
from audit_service.sprint2 import app as sprint2
from audit_service.sprint2 import optimizations
from audit_service.sprint2.config import Settings

LOGS, ROUNDS, KEY = 10000, 50, "s" * 40
REPORTS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def setup(optimized, folder):
    """Create the database, listen on a port and return (client, headers)."""
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    settings = Settings(
        jwt_secret="p" * 40, service_key=KEY,
        db_path=os.path.join(folder, "profile.db"), audit_url="",
        optimized=optimized, fault_demo=False, environment="profiling")
    server = make_server("127.0.0.1", 0, sprint2.sprint1.app, threaded=True)
    url = f"http://127.0.0.1:{server.server_port}"
    app = sprint2.create_app(Settings(**{**settings.__dict__,
                                         "audit_url": url}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    seed()
    headers = {}
    for name, role in (("admin", common.auth.ADMIN),
                       ("user", common.auth.USER)):
        token = common.auth.create_token(1, name, role)
        headers[name] = {"Authorization": f"Bearer {token}"}
    return app.test_client(), headers


def seed():
    """Insert one user and the logs (same data on every run)."""
    pick = random.Random(435)
    conn = common.db.get_connection()
    conn.execute(
        "INSERT INTO users (full_name, username, email, password_hash, "
        "department, role) VALUES ('Admin', 'admin', 'admin@example.com', "
        "'unused', 'IT', 'Security Administrator')")
    conn.executemany(
        "INSERT INTO logs (user_id, username, action, description, severity, "
        "service) VALUES (1, 'admin', ?, ?, ?, ?)",
        [(pick.choice(["LOGIN_SUCCESS", "LOGIN_FAILED", "ASSET_CREATED"]),
          f"event number {i}", pick.choice(SEVERITIES),
          pick.choice(["Users", "Assets", "Incidents"]))
         for i in range(LOGS)])
    conn.commit()
    conn.close()


def operations(client, headers):
    """The five requests of one round: (name, callable, expected status)."""
    admin, user = headers["admin"], headers["user"]
    event = {"user_id": 1, "username": "admin", "action": "LOGIN_SUCCESS",
             "description": "User logged in", "service": "Users"}
    return [
        ("write log (internal)", lambda: client.post(
            "/logs/internal", json=event,
            headers={"X-Service-Key": KEY}), 201),
        ("GET /logs", lambda: client.get("/logs", headers=admin), 200),
        ("GET /logs/{id}",
         lambda: client.get(f"/logs/{LOGS // 2}", headers=admin), 200),
        ("search severity+service", lambda: client.get(
            "/logs/search?severity=Critical&service=Users",
            headers=admin), 200),
        ("forbidden request (403)",
         lambda: client.get("/logs", headers=user), 403),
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
    return sprint2.sprint1.app.view_functions["get_all_logs"] is \
        optimizations.optimized_get_all_logs


def line(client, headers):
    from line_profiler import LineProfiler
    profiler = LineProfiler()
    originals = LogModel.__dict__["create"]
    wrapped = profiler(LogModel.create)
    LogModel.create = staticmethod(wrapped)
    if optimized_path():
        profiler.add_function(optimizations.get_reused_connection)
        profiler.add_function(optimizations.list_logs_json)
    else:
        profiler.add_function(common.db.get_connection)
        profiler.add_function(LogModel.get_all)
    profiler.enable_by_count()
    run(client, headers)
    profiler.disable_by_count()
    LogModel.create = originals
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
            samples.setdefault(name, []).append(peak)
    peaks = {name: statistics.median(v) for name, v in samples.items()}
    build = optimizations.list_logs_json if optimized_path() \
        else LogModel.get_all
    peaks[f"building the data for {LOGS} logs"] = statistics.median(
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
        header = (f"Zenab Bassam | Audit service | {tool} profiling | {mode}\n"
                  f"Python {platform.python_version()} on "
                  f"{platform.system()} {platform.release()} | {LOGS} logs,"
                  f" {ROUNDS} rounds\n\n")
        report = header + tools[tool](client, headers)
    os.makedirs(REPORTS, exist_ok=True)
    with open(os.path.join(REPORTS, f"{tool}_{mode}.txt"), "w",
              encoding="utf-8") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
