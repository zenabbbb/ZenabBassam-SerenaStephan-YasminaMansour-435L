"""Insert the demo user records the Playbooks service needs (Sprint II).

Author: Serena Stephan

playbooks.created_by and response_actions.assigned_user_id are foreign keys
to the users table, which belongs to the Users service. That service is not
part of this deployment, so the shared database volume starts with no users
and every POST /playbooks would fail. This script inserts placeholder rows
with the same ids as the demo tokens from issue_token.py:
    1 admin (Security Administrator), 2 analyst (Security Analyst), 3 auditor (Auditor)
The password hash "!" matches no password, so these rows cannot be used to log in.
Existing rows are kept (INSERT OR IGNORE).

Run it inside the container (from deploy_serena/):
    Get-Content seed_demo_users.py | docker exec -i playbooks-service python -
"""
import os
import sqlite3

DEMO_USERS = [(1, "Demo Administrator", "admin", "Security Administrator"),
              (2, "Demo Analyst", "analyst", "Security Analyst"),
              (3, "Demo Auditor", "auditor", "Auditor")]

conn = sqlite3.connect(os.environ.get("DB_PATH", "/data/security.db"), timeout=10)
with conn:
    for user_id, full_name, username, role in DEMO_USERS:
        cur = conn.execute(
            "INSERT OR IGNORE INTO users (id, full_name, username, email, password_hash, "
            "department, role) VALUES (?, ?, ?, ?, '!', 'SOC', ?)",
            (user_id, full_name, username, f"{username}@demo.invalid", role))
        print(f"user {user_id} {username:<8} {role:<24} "
              f"{'inserted' if cur.rowcount else 'already present'}")
conn.close()
