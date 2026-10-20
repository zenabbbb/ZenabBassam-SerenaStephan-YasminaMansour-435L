"""Data model for incidents and investigation notes.

Author: Yasmina Mansour
"""
import datetime

from incidents_service.database import get_connection

SEVERITIES = ["Low", "Medium", "High", "Critical"]
CATEGORIES = ["Malware Infection", "Unauthorized Access", "Phishing Attack",
              "Data Leakage", "Account Compromise", "Denial of Service", "Other"]
STATUS_FLOW = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]


def match_choice(value, choices):
    """Case-insensitive match; returns the canonical choice or None."""
    for c in choices:
        if str(value).strip().lower() == c.lower():
            return c
    return None


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class IncidentModel:
    @staticmethod
    def find_asset_id(affected_asset):
        """Return the id of the asset matching this name or id, or None."""
        conn = get_connection()
        row = conn.execute("SELECT id FROM assets WHERE name = ? "
                           "OR CAST(id AS TEXT) = ?",
                           (affected_asset, affected_asset)).fetchone()
        conn.close()
        return row["id"] if row else None

    @staticmethod
    def create(title, description, category, severity, reporter, affected_asset,
               reporter_id=None, asset_id=None):
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO incidents (title, description, category, severity, "
            "reporter, reporter_id, affected_asset, asset_id, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)",
            (title, description, category, severity, reporter, reporter_id,
             affected_asset, asset_id, now()))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return IncidentModel.get_by_id(new_id)

    @staticmethod
    def get_by_id(incident_id):
        conn = get_connection()
        row = conn.execute("SELECT * FROM incidents WHERE id = ?",
                           (incident_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_all():
        conn = get_connection()
        rows = conn.execute("SELECT * FROM incidents ORDER BY id").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def assign(incident_id, analyst_id, analyst_username):
        conn = get_connection()
        conn.execute("UPDATE incidents SET assigned_analyst_id = ?, "
                     "assigned_analyst = ? WHERE id = ?",
                     (analyst_id, analyst_username, incident_id))
        conn.commit()
        conn.close()
        return IncidentModel.get_by_id(incident_id)

    @staticmethod
    def next_status(current):
        i = STATUS_FLOW.index(current)
        return STATUS_FLOW[i + 1] if i + 1 < len(STATUS_FLOW) else None

    @staticmethod
    def update_status(incident_id, new_status):
        resolved_at = now() if new_status == "Resolved" else None
        conn = get_connection()
        if resolved_at:
            conn.execute("UPDATE incidents SET status = ?, resolved_at = ? "
                         "WHERE id = ?", (new_status, resolved_at, incident_id))
        else:
            conn.execute("UPDATE incidents SET status = ? WHERE id = ?",
                         (new_status, incident_id))
        conn.commit()
        conn.close()
        return IncidentModel.get_by_id(incident_id)

    @staticmethod
    def add_note(incident_id, analyst_id, analyst_username, content):
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO investigation_notes (incident_id, analyst_id, "
            "analyst_username, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (incident_id, analyst_id, analyst_username, content, now()))
        conn.commit()
        note_id = cur.lastrowid
        row = conn.execute("SELECT * FROM investigation_notes WHERE id = ?",
                           (note_id,)).fetchone()
        conn.close()
        return dict(row)

    @staticmethod
    def get_notes(incident_id):
        conn = get_connection()
        rows = conn.execute("SELECT * FROM investigation_notes "
                            "WHERE incident_id = ? ORDER BY id",
                            (incident_id,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
