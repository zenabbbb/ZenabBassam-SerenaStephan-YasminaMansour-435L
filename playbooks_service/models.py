from datetime import datetime

from common.db import get_connection

SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUSES = ["Pending", "In Progress", "Completed"]


def match_choice(value, choices):
    if not isinstance(value, str):
        return None
    for c in choices:
        if c.lower() == value.strip().lower():
            return c
    return None


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class PlaybookModel:
    @staticmethod
    def create(name, description, category, severity, created_by):
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO playbooks (name, description, incident_category, "
            "severity, created_by, creation_date) VALUES (?, ?, ?, ?, ?, ?)",
            (name, description, category, severity, created_by, now()))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return PlaybookModel.get_by_id(new_id)

    @staticmethod
    def get_by_id(playbook_id):
        conn = get_connection()
        row = conn.execute("SELECT * FROM playbooks WHERE id = ?",
                           (playbook_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def find_by_name(name):
        conn = get_connection()
        row = conn.execute("SELECT id FROM playbooks WHERE LOWER(name) = LOWER(?)",
                           (name,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_all():
        conn = get_connection()
        rows = conn.execute("SELECT * FROM playbooks ORDER BY id").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_actions(playbook_id):
        conn = get_connection()
        rows = conn.execute(
            "SELECT * FROM response_actions WHERE playbook_id = ? "
            "ORDER BY step_number", (playbook_id,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]