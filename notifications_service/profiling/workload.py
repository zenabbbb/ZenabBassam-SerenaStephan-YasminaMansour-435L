"""Repeatable profiling workload for the Notification Management service.

Author: Yasmina Mansour

Usage (from the repository root):
    python -m notifications_service.profiling.workload TOOL MODE
    TOOL: timing | cpu | line | memory
    MODE: before (Sprint I code path) | after (optimized)

Workload: a temporary database with 200 users and 20000 notifications, and
the real Users and Audit services on local ports. Each round creates a
notification, lists one user's notifications, searches by severity and
status, marks the new notification as read and makes one forbidden (403)
request.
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
import users_service.app as users_app
from audit_service.database import init_db as init_audit_db
from notifications_service.models import (SEVERITIES, STATUSES, TYPES,
                                          NotificationModel)
from notifications_service.sprint2 import app as sprint2
from notifications_service.sprint2 import optimizations
from notifications_service.sprint2.config import Settings

RECORDS, USERS, ROUNDS = 20000, 200, 50
KEY = "s" * 40
REPORTS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def serve(app):
    """Run a Sprint I service on a free local port; return its URL."""
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


def setup(optimized, folder):
    """Create the data, start Users and Audit and return (client, headers)."""
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    audit_app.SERVICE_KEY = KEY
    settings = Settings(
        jwt_secret="p" * 40, service_key=KEY,
        db_path=os.path.join(folder, "profile.db"),
        users_url=serve(users_app.app), audit_url=serve(audit_app.app),
        optimized=optimized, environment="profiling")
    app = sprint2.create_app(settings)
    init_audit_db()
    seed()
    headers = {}
    for number, name, role in ((1, "admin", common.auth.ADMIN),
                               (3, "user", common.auth.USER)):
        token = common.auth.create_token(number, name, role)
        headers[name] = {"Authorization": f"Bearer {token}"}
    return app.test_client(), headers


def seed():
    """Insert the users and notifications (same every run)."""
    pick = random.Random(435)
    conn = common.db.get_connection()
    conn.executemany(
        "INSERT INTO users (full_name, username, email, password_hash, "
        "department, role) VALUES (?, ?, ?, 'unused', 'IT', ?)",
        [(f"User {i}", f"user{i}", f"user{i}@example.com",
          common.auth.ADMIN if i == 1 else common.auth.USER)
         for i in range(1, USERS + 1)])
    conn.executemany(
        "INSERT INTO notifications (user_id, title, message, "
        "notification_type, severity, status, created_at) VALUES (?, ?, "
        "'Seeded for profiling', ?, ?, ?, '2026-11-01 10:00:00')",
        [(pick.randint(1, USERS), f"Notification {i}", pick.choice(TYPES),
          pick.choice(SEVERITIES), pick.choice(STATUSES))
         for i in range(1, RECORDS + 1)])
    conn.commit()
    conn.close()


def operations(client, headers):
    """The five requests of one round: (name, callable, expected status)."""
    admin, user = headers["admin"], headers["user"]
    new = {"user_id": 2, "title": "Patch required",
           "message": "Please patch your server",
           "notification_type": "Vulnerability Alert", "severity": "High"}
    search = "/notifications/search?severity=Critical&status=Unread"
    made = {}

    def create():
        response = client.post("/notifications", json=new, headers=admin)
        made["id"] = response.get_json()["notification"]["id"]
        return response

    return [
        ("POST /notifications", create, 201),
        ("GET /notifications/user/{id}",
         lambda: client.get("/notifications/user/2", headers=admin), 200),
        ("search by severity and status",
         lambda: client.get(search, headers=admin), 200),
        ("PUT /notifications/{id}/read", lambda: client.put(
            f"/notifications/{made['id']}/read", headers=admin), 200),
        ("forbidden request (403)",
         lambda: client.get(search, headers=user), 403),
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
    return sprint2.sprint1.app.view_functions["get_user_notifications"] is \
        optimizations.optimized_get_user_notifications


def line(client, headers):
    from line_profiler import LineProfiler
    profiler = LineProfiler()
    if optimized_path():
        profiler.add_function(optimizations.notifications_json)
    else:
        profiler.add_function(NotificationModel.get_by_user)
        profiler.add_function(NotificationModel.search)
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
    def build():
        if optimized_path():
            return optimizations.notifications_json(
                severity="Critical", status="Unread")
        return NotificationModel.search(severity="Critical", status="Unread")

    peaks["building the search results"] = statistics.median(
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
        header = (f"Yasmina Mansour | Notifications service | {tool} profiling | "
                  f"{mode}\nPython {platform.python_version()} on "
                  f"{platform.system()} {platform.release()} | {RECORDS} "
                  f"notifications, {USERS} users, {ROUNDS} rounds\n\n")
        report = header + tools[tool](client, headers)
    os.makedirs(REPORTS, exist_ok=True)
    with open(os.path.join(REPORTS, f"{tool}_{mode}.txt"), "w",
              encoding="utf-8") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
