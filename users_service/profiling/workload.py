"""Repeatable profiling workload for the Users service.

Author: Zenab Bassam

Usage (from the repository root):
    python -m users_service.profiling.workload TOOL MODE
    TOOL: timing | cpu | line | memory
    MODE: before (Sprint I code path) | after (optimized)

Workload: a temporary database with 2000 users and the real Audit service on
a local port. Each round does one login by email, one failed login, one
GET /users and one forbidden request.
"""
import cProfile
import gc
import io
import json
import logging
import os
import platform
import pstats
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc

from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

import common.db
from users_service.sprint2 import app as sprint2
from users_service.sprint2 import audit_app, optimizations
from users_service.sprint2.config import Settings

USERS, ROUNDS, PASSWORD = 2000, 50, "TestPass123"
REPORTS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def setup(optimized, folder):
    """Create the database, start Audit and return (client, headers)."""
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    settings = Settings(
        jwt_secret="p" * 40, service_key="s" * 40,
        db_path=os.path.join(folder, "profile.db"), audit_url="",
        login_limit=(10**6, 60), register_limit=(10**6, 60),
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
    client = app.test_client()
    token = client.post("/users/login", json={
        "username": "user0", "password": PASSWORD}).get_json()["token"]
    optimizations.dispatcher.flush()
    return client, {"Authorization": f"Bearer {token}"}


def seed():
    """Insert users that share one pre-computed hash (seeding only)."""
    hashed = generate_password_hash(PASSWORD)
    conn = common.db.get_connection()
    conn.executemany(
        "INSERT INTO users (full_name, username, email, password_hash, "
        "department, role) VALUES (?,?,?,?,?,?)",
        [(f"User {i}", f"user{i}", f"user{i}@example.com", hashed, "IT",
          "Security Administrator" if i == 0 else "Regular User")
         for i in range(USERS)])
    conn.commit()
    conn.close()


def operations(client, admin):
    """The four requests of one round: (name, callable, expected status)."""
    email = f"user{USERS - 1}@example.com"
    return [
        ("login by email", lambda: client.post("/users/login", json={
            "username": email, "password": PASSWORD}), 200),
        ("failed login", lambda: client.post("/users/login", json={
            "username": "nobody@example.com", "password": PASSWORD}), 401),
        ("GET /users", lambda: client.get("/users", headers=admin), 200),
        ("forbidden/invalid token", lambda: client.get(
            "/users", headers={"Authorization": "Bearer bad"}), 401),
    ]


def run(client, admin, rounds=ROUNDS):
    """Run the workload; return response times in ms for each operation."""
    times = {}
    for _ in range(rounds):
        for name, call, expected in operations(client, admin):
            start = time.perf_counter()
            status = call().status_code
            times.setdefault(name, []).append(
                (time.perf_counter() - start) * 1000)
            assert status == expected, (name, status)
    return times


def timing(client, admin):
    run(client, admin, 2)  # warm up
    optimizations.dispatcher.flush()
    times = run(client, admin)
    optimizations.dispatcher.flush()
    result = {name: {"mean_ms": round(statistics.mean(v), 2),
                     "median_ms": round(statistics.median(v), 2)}
              for name, v in times.items()}
    return json.dumps(result, indent=2)


def cpu(client, admin):
    profiler = cProfile.Profile()
    profiler.enable()
    run(client, admin)
    profiler.disable()
    optimizations.dispatcher.flush()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out)
    out.write("=== Top 15 by cumulative time ===\n")
    stats.sort_stats("cumulative").print_stats(15)
    out.write("=== Top 15 by own time ===\n")
    stats.sort_stats("tottime").print_stats(15)
    return out.getvalue()


def line(client, admin):
    from line_profiler import LineProfiler
    import users_service.app as sprint1
    from users_service.models import UserModel
    profiler = LineProfiler()
    views = sprint1.app.view_functions
    login = views["login"]
    profiler.add_function(login)
    if sprint2.sprint1.app.view_functions["get_all_users"] is \
            optimizations.optimized_get_all_users:
        profiler.add_function(optimizations.find_by_login)
        profiler.add_function(optimizations.list_public_users_json)
    else:
        profiler.add_function(UserModel.get_all)
        profiler.add_function(UserModel.to_dict)
    views["login"] = profiler(login)
    profiler.enable_by_count()
    run(client, admin)
    profiler.disable_by_count()
    views["login"] = login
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


def memory(client, admin):
    from memory_profiler import memory_usage
    run(client, admin, 1)  # warm up
    usage = memory_usage((run, (client, admin)), interval=0.05)
    samples = {}
    for _ in range(3):
        for name, call, expected in operations(client, admin):
            peak, status = traced(lambda: call().status_code)
            assert status == expected, (name, status)
            samples.setdefault(name, []).append(peak)
    peaks = {name: statistics.median(v) for name, v in samples.items()}
    optimized = sprint2.sprint1.app.view_functions["get_all_users"] is         optimizations.optimized_get_all_users
    if optimized:
        build = optimizations.list_public_users_json
    else:
        from users_service.models import UserModel

        def build():
            return [UserModel.to_dict(r) for r in UserModel.get_all()]
    peaks[f"building the data for {USERS} users"] = statistics.median(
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
        client, admin = setup(mode == "after", folder)
        header = (f"Zenab Bassam | Users service | {tool} profiling | {mode}\n"
                  f"Python {platform.python_version()} on "
                  f"{platform.system()} {platform.release()} | {USERS} users, "
                  f"{ROUNDS} rounds\n\n")
        report = header + tools[tool](client, admin)
    os.makedirs(REPORTS, exist_ok=True)
    with open(os.path.join(REPORTS, f"{tool}_{mode}.txt"), "w",
              encoding="utf-8") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
