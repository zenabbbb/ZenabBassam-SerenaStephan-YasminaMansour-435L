"""Notification Management Service (port 5008).

Author: Yasmina Mansour
"""
import requests
from flask import Flask, g, jsonify, request

from common.auth import (ADMIN, ANALYST, AUDITOR, USER, log_event,
                              roles_required)
from notifications_service.database import init_db
from notifications_service.models import (SEVERITIES, STATUSES, TYPES, NotificationModel, match_choice)
app = Flask(__name__)
init_db()

USERS_URL = "http://localhost:5001"

OWN_ONLY = (ANALYST, USER)  # these roles may only access their own notifications
def audit(action, description, severity="Information"):
    log_event(g.user["user_id"], g.user["username"], action, description,
              severity, "Notifications")


def error(message, code):
    return jsonify({"status": "error", "message": message}), code

def deny_other_user(owner_id):
    """Return a 403 response if this user may not access that user's data."""
    if g.user["role"] in OWN_ONLY and g.user["user_id"] != owner_id:
        audit("UNAUTHORIZED_ACCESS",
        f"{g.user['role']} attempted to access notifications of user "
        f"{owner_id}", "Warning")
        return error("You can only access your own notifications", 403)
    return None
def find_user(user_id):
    """Look a user up in the Users service with the caller's own token.

    Returns (user, None) or (None, error_response).
    """
    try:
        resp = requests.get(f"{USERS_URL}/users",
                            headers={"Authorization":
                                     request.headers.get("Authorization", "")},
                            timeout=3)
        body = resp.json() if resp.status_code == 200 else None
        users = body if isinstance(body, list) else (
            body.get("users") if isinstance(body, dict) else None)
    except (requests.RequestException, ValueError):
        users = None
    if users is None:
        return None, error("Users service unavailable", 503)
    user = next((u for u in users if u.get("id") == user_id), None)
    if not user:
        return None, error("User not found", 404)
    return user, None


@app.route("/notifications", methods=["POST"])
@roles_required(ADMIN)
def create_notification():
    """Create a notification for a user.

    Route owner: Yasmina Mansour
    """
    data = request.get_json(silent=True) or {}
    required = ["user_id", "title", "message", "notification_type", "severity"]
    missing = [f for f in required if not str(data.get(f, "")).strip()]
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)

    user_id = data["user_id"]
    if not isinstance(user_id, int) or isinstance(user_id, bool):
        return error("user_id must be an integer", 400)
    ntype = match_choice(data["notification_type"], TYPES)
    if not ntype:
        return error(f"Invalid notification type. Allowed: {', '.join(TYPES)}", 400)
    severity = match_choice(data["severity"], SEVERITIES)
    if not severity:
        return error(f"Invalid severity. Allowed: {', '.join(SEVERITIES)}", 400)

    _, err = find_user(user_id)
    if err:
        return err

    notification = NotificationModel.create(user_id, data["title"].strip(),
                                            data["message"].strip(), ntype,
                                            severity)
    audit("NOTIFICATION_CREATED",
          f"Notification {notification['id']} ({ntype}) created for user "
          f"{user_id}")
    return jsonify({"status": "success", "message": "Notification created",
                    "notification": notification}), 201


@app.route("/notifications/user/<int:user_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, USER, AUDITOR)
def get_user_notifications(user_id):
    """Return all notifications of a user.

        Route owner: Yasmina Mansour
    """
    denied = deny_other_user(user_id)
    if denied:
        return denied
    notifications = NotificationModel.get_by_user(user_id)
    return jsonify({"status": "success", "user_id": user_id,
                         "count": len(notifications),
                         "notifications": notifications}), 200
    
@app.route("/notifications/<int:notification_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, USER, AUDITOR)
def get_notification(notification_id):
    """Return one notification by id.

        Route owner: Yasmina Mansour
    """
    notification = NotificationModel.get_by_id(notification_id)
    if not notification:
        return error("Notification not found", 404)
    denied = deny_other_user(notification["user_id"])
    if denied:
        return denied
    return jsonify({"status": "success", "notification": notification}), 200

@app.route("/notifications/<int:notification_id>/read", methods=["PUT"])
@roles_required(ADMIN, ANALYST, USER)
def mark_notification_read(notification_id):
    """Mark a notification as read.

       Route owner: Yasmina Mansour
    """
    notification = NotificationModel.get_by_id(notification_id)
    if not notification:
        return error("Notification not found", 404)
    denied = deny_other_user(notification["user_id"])
    if denied:
        return denied
    if notification["status"] == "Read":
        return jsonify({"status": "success",
                           "message": "Notification was already marked as read",
                           "notification": notification}), 200
    NotificationModel.mark_read(notification_id)
    audit("NOTIFICATION_READ",
             f"Notification {notification_id} marked as read", "Information")
    return jsonify({"status": "success",
                       "message": "Notification marked as read",
                       "notification": NotificationModel.get_by_id(notification_id)}), 200

@app.route("/notifications/search", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def search_notifications():
    """Search notifications by user, type, severity and status.

       Route owner: Yasmina Mansour
    """
    user = request.args.get("user")
    ntype = request.args.get("type")
    severity = request.args.get("severity")
    status = request.args.get("status")

    user_id = None
    if user not in (None, ""):
        if not user.isdigit():
            return error("user must be a numeric user ID", 400)
        user_id = int(user)
    if ntype:
        ntype = match_choice(ntype, TYPES)
        if not ntype:
            return error(f"type must be one of: {', '.join(TYPES)}", 400)
    if severity:
        severity = match_choice(severity, SEVERITIES)
        if not severity:
            return error(f"severity must be one of: {', '.join(SEVERITIES)}", 400)
    if status:
        status = match_choice(status, STATUSES)
        if not status:
            return error(f"status must be one of: {', '.join(STATUSES)}", 400)

       # Analysts can only search their own notifications
    if g.user["role"] == ANALYST:
        user_id = g.user["user_id"]

    results = NotificationModel.search(user_id, ntype, severity, status)
    return jsonify({"status": "success", "count": len(results),
                       "notifications": results}), 200

@app.route("/notifications/<int:notification_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_notification(notification_id):
    """Delete a notification (administrators only).

       Route owner: Yasmina Mansour
    """
    if not NotificationModel.get_by_id(notification_id):
        return error("Notification not found", 404)
    NotificationModel.delete(notification_id)
    audit("NOTIFICATION_DELETED",
             f"Notification {notification_id} deleted", "Warning")
    return jsonify({"status": "success",
                       "message": f"Notification {notification_id} deleted"}), 200
if __name__ == "__main__":
    app.run(port=5008, debug=False)