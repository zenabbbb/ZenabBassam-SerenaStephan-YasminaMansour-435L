"""Data access for audit logs. Logs are never updated, only created/deleted.

Author: Zenab Bassam
"""
from audit_service.database import get_connection

SEVERITIES = ["Information", "Warning", "Error", "Critical"]


class LogModel:
    """All database operations for audit log records."""

    @staticmethod
    def create(user_id, username, action, description, severity, service):
        """Insert a log record and return its id."""
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO logs (user_id, username, action, description, "
            "severity, service) VALUES (?,?,?,?,?,?)",
            (user_id, username, action, description, severity, service))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return new_id

    @staticmethod
    def get_all():
        """Return all logs, newest first."""
        conn = get_connection()
        rows = conn.execute("SELECT * FROM logs ORDER BY id DESC").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_by_id(log_id):
        """Return one log as a dict, or None."""
        conn = get_connection()
        row = conn.execute("SELECT * FROM logs WHERE id=?",
                           (log_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_by_user(user_id):
        """Return all logs of a user id, newest first."""
        conn = get_connection()
        rows = conn.execute("SELECT * FROM logs WHERE user_id=? "
                            "ORDER BY id DESC", (user_id,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def search(user=None, date=None, action=None, severity=None,
               service=None):
        """Filter logs. Only the filters that are provided are applied."""
        sql, params = "SELECT * FROM logs WHERE 1=1", []
        if user:
            if user.isdigit():
                sql += " AND (user_id=? OR username LIKE ?)"
                params += [int(user), f"%{user}%"]
            else:
                sql += " AND username LIKE ?"
                params.append(f"%{user}%")
        if date:
            sql += " AND DATE(timestamp)=?"
            params.append(date)
        if action:
            sql += " AND action LIKE ?"
            params.append(f"%{action}%")
        if severity:
            sql += " AND severity=? COLLATE NOCASE"
            params.append(severity)
        if service:
            sql += " AND service LIKE ?"
            params.append(f"%{service}%")
        conn = get_connection()
        rows = conn.execute(sql + " ORDER BY id DESC", params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def delete(log_id):
        """Delete a log by id."""
        conn = get_connection()
        conn.execute("DELETE FROM logs WHERE id=?", (log_id,))
        conn.commit()
        conn.close()