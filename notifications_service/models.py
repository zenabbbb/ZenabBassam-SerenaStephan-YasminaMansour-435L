"""Data model for notifications.

Author: Yasmina Mansour
"""
import datetime

from notifications_service.database import get_connection

TYPES = ["Incident Assignment", "Security Alert", "System Notification",
         "Threat Alert", "Vulnerability Alert"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUSES = ["Unread", "Read"]


def match_choice(value, choices):
    """Case-insensitive match; returns the canonical choice or None."""
    for c in choices:
        if str(value).strip().lower() == c.lower():
            return c
    return None


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class NotificationModel:
    @staticmethod
    def create(user_id, title, message, notification_type, severity):
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO notifications (user_id, title, message, "
            "notification_type, severity, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, 'Unread', ?)",
            (user_id, title, message, notification_type, severity, now()))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return NotificationModel.get_by_id(new_id)

    @staticmethod
    def get_by_id(notification_id):
        conn = get_connection()
        row = conn.execute("SELECT * FROM notifications WHERE id = ?",
                           (notification_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_by_user(user_id):
        conn = get_connection()
        rows = conn.execute("SELECT * FROM notifications WHERE user_id = ? "
                            "ORDER BY id", (user_id,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def search(user_id=None, notification_type=None, severity=None, status=None):
        query = "SELECT * FROM notifications WHERE 1=1"
        params = []
        if user_id is not None:
            query += " AND user_id = ?"
            params.append(user_id)
        if notification_type:
            query += " AND notification_type = ?"
            params.append(notification_type)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if status:
            query += " AND status = ?"
            params.append(status)
        conn = get_connection()
        rows = conn.execute(query + " ORDER BY id", params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def mark_read(notification_id):
        conn = get_connection()
        conn.execute("UPDATE notifications SET status = 'Read', read_at = ? "
                     "WHERE id = ? AND status = 'Unread'",
                     (now(), notification_id))
        conn.commit()
        conn.close()
        return NotificationModel.get_by_id(notification_id)

    @staticmethod
    def delete(notification_id):
        conn = get_connection()
        conn.execute("DELETE FROM notifications WHERE id = ?", (notification_id,))
        conn.commit()
        conn.close()