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

    @staticmethod
    def user_exists(user_id):
        conn = get_connection()
        row = conn.execute("SELECT id FROM users WHERE id = ?",
                           (user_id,)).fetchone()
        conn.close()
        return row is not None

    @staticmethod
    def step_exists(playbook_id, step_number):
        conn = get_connection()
        row = conn.execute(
            "SELECT id FROM response_actions WHERE playbook_id = ? "
            "AND step_number = ?", (playbook_id, step_number)).fetchone()
        conn.close()
        return row is not None

    @staticmethod
    def next_step(playbook_id):
        conn = get_connection()
        row = conn.execute(
            "SELECT COALESCE(MAX(step_number), 0) + 1 AS n "
            "FROM response_actions WHERE playbook_id = ?",
            (playbook_id,)).fetchone()
        conn.close()
        return row["n"]

    @staticmethod
    def add_action(playbook_id, description, step_number, user_id):
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO response_actions (playbook_id, description, "
            "step_number, status, assigned_user_id) VALUES (?, ?, ?, 'Pending', ?)",
            (playbook_id, description, step_number, user_id))
        conn.commit()
        new_id = cur.lastrowid
        row = conn.execute("SELECT * FROM response_actions WHERE id = ?",
                           (new_id,)).fetchone()
        conn.close()
        return dict(row)

    @staticmethod
    def get_action(action_id):
        conn = get_connection()
        row = conn.execute("SELECT * FROM response_actions WHERE id = ?",
                           (action_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def update_action_status(action_id, status):
        completion = now() if status == "Completed" else None
        conn = get_connection()
        conn.execute(
            "UPDATE response_actions SET status = ?, completion_date = ? "
            "WHERE id = ?", (status, completion, action_id))
        conn.commit()
        conn.close()
        return PlaybookModel.get_action(action_id)

    @staticmethod
    def delete(playbook_id):
        conn = get_connection()
        conn.execute("DELETE FROM playbooks WHERE id = ?", (playbook_id,))
        conn.commit()
        conn.close()