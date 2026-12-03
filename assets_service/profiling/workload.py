"""Repeatable profiling workload for the Assets service.

Author: Zenab Bassam

Usage (from the repository root):
    python -m assets_service.profiling.workload TOOL MODE
    TOOL: timing | cpu | line | memory
    MODE: before (Sprint I code path) | after (optimized)

Workload: a temporary database with 5000 assets and the real Audit service on
a local port. Each round does one search by type and criticality, one
GET /assets, one GET /assets/{id} and one forbidden (403) request. Queued
audit events are drained between requests (outside the timer), so background
work of one request is not charged to the next one.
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
from assets_service.models import (ASSET_TYPES, CRITICALITY, STATUSES,
                                   AssetModel)
from assets_service.sprint2 import app as sprint2
from assets_service.sprint2 import optimizations
from assets_service.sprint2.config import Settings
from users_service.sprint2 import audit_app

ASSETS, ROUNDS = 5000, 50
SEARCH = "/assets/search?type=Server&criticality=Critical"
REPORTS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def setup(optimized, folder):
    """Create the database, start Audit and return (client, headers)."""
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    settings = Settings(
        jwt_secret="p" * 40, service_key="s" * 40,
        db_path=os.path.join(folder, "profile.db"), audit_url="",
        optimized=optimized, fault_demo=False, environment="profiling")
    os.environ.update(JWT_SECRET=settings.jwt_secret,
                      SERVICE_KEY=settings.service_key,
                      DB_PATH=settings.db_path)
    server = make_server("127.0.0.1", 0, audit_app.create_app(), threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    app = sprint2.create_app(Settings(**{**settings.__dict__,
                                         "audit_url": url}))
    seed()
    headers = {}
    for name, role in (("admin", common.auth.ADMIN),
                       ("user", common.auth.USER)):
        token = common.auth.create_token(1, name, role)
        headers[name] = {"Authorization": f"Bearer {token}"}
    return app.test_client(), headers


def seed():
    """Insert one owner and the assets (same data on every run)."""
    pick = random.Random(435)
    conn = common.db.get_connection()
    conn.execute(
        "INSERT INTO users (full_name, username, email, password_hash, "
        "department, role) VALUES ('Owner', 'owner', 'owner@example.com', "
        "'unused', 'IT', 'Security Administrator')")
    conn.executemany(
        "INSERT INTO assets (name, asset_type, ip_address, operating_system, "
        "department, owner, owner_id, location, criticality, status) "
        "VALUES (?,?,?,?,?,'Owner',1,?,?,?)",
        [(f"asset-{i:05d}", pick.choice(ASSET_TYPES),
          f"10.{i // 250}.{i % 250}.1", "Linux", "IT", "Beirut",
          pick.choice(CRITICALITY), pick.choice(STATUSES))
         for i in range(ASSETS)])
    conn.commit()
    conn.close()


def operations(client, headers):
    """The four requests of one round: (name, callable, expected status)."""
    admin, user = headers["admin"], headers["user"]
    return [
        ("search type+criticality",
         lambda: client.get(SEARCH, headers=admin), 200),
        ("GET /assets", lambda: client.get("/assets", headers=admin), 200),
        ("GET /assets/{id}",
         lambda: client.get(f"/assets/{ASSETS // 2}", headers=admin), 200),
        ("forbidden request (403)",
         lambda: client.get("/assets", headers=user), 403),
    ]


def run(client, headers, rounds=ROUNDS, drain=None):
    """Run the workload; return response times in ms for each operation."""
    drain = drain or optimizations.dispatcher.flush
    times = {}
    for _ in range(rounds):
        for name, call, expected in operations(client, headers):
            start = time.perf_counter()
            status = call().status_code
            times.setdefault(name, []).append(
                (time.perf_counter() - start) * 1000)
            assert status == expected, (name, status)
            drain()
    return times


def timing(client, headers):
    run(client, headers, 2)  # warm up
    optimizations.dispatcher.flush()
    times = run(client, headers)
    optimizations.dispatcher.flush()
    result = {name: {"mean_ms": round(statistics.mean(v), 2),
                     "median_ms": round(statistics.median(v), 2)}
              for name, v in times.items()}
    return json.dumps(result, indent=2)


def cpu(client, headers):
    profiler = cProfile.Profile()

    def drain():  # keep the waiting itself out of the profile
        profiler.disable()
        optimizations.dispatcher.flush()
        profiler.enable()

    profiler.enable()
    run(client, headers, drain=drain)
    profiler.disable()
    optimizations.dispatcher.flush()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out)
    out.write("=== Top 15 by cumulative time ===\n")
    stats.sort_stats("cumulative").print_stats(15)
    out.write("=== Top 15 by own time ===\n")
    stats.sort_stats("tottime").print_stats(15)
    return out.getvalue()


def optimized_path():
    """True when the optimizations are switched on."""
    return sprint2.sprint1.app.view_functions["get_all_assets"] is \
        optimizations.optimized_get_all_assets


def line(client, headers):
    from line_profiler import LineProfiler
    profiler = LineProfiler()
    originals = AssetModel.__dict__["search"]
    wrapped = profiler(AssetModel.search)
    AssetModel.search = staticmethod(wrapped)
    if optimized_path():
        profiler.add_function(optimizations.get_reused_connection)
        profiler.add_function(optimizations.list_assets_json)
    else:
        profiler.add_function(common.db.get_connection)
        profiler.add_function(AssetModel.get_all)
    profiler.enable_by_count()
    run(client, headers)
    profiler.disable_by_count()
    AssetModel.search = originals
    optimizations.dispatcher.flush()
    out = io.StringIO()
    profiler.print_stats(stream=out, output_unit=1e-3)
    return out.getvalue()


def traced(action):
    """Return (peak KiB allocated while running action, its result)."""
    optimizations.dispatcher.flush()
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
    build = optimizations.list_assets_json if optimized_path() \
        else AssetModel.get_all
    peaks[f"building the data for {ASSETS} assets"] = statistics.median(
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
        header = (f"Zenab Bassam | Assets service | {tool} profiling | {mode}\n"
                  f"Python {platform.python_version()} on "
                  f"{platform.system()} {platform.release()} | {ASSETS} assets,"
                  f" {ROUNDS} rounds\n\n")
        report = header + tools[tool](client, headers)
    os.makedirs(REPORTS, exist_ok=True)
    with open(os.path.join(REPORTS, f"{tool}_{mode}.txt"), "w",
              encoding="utf-8") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
