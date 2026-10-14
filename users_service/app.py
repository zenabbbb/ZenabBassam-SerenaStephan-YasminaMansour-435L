"""Users and Identity Management Service (port 5001).

Author: Zenab Bassam
"""
import sqlite3

import jwt
from flask import Flask, g, jsonify, request

from common.auth import (ADMIN, AUDITOR, ROLES, SECRET_KEY, USER,
                         create_token, log_event, roles_required)
from users_service.database import init_db
from users_service.models import STATUSES, UserModel

app = Flask(__name__)


def error(message, code):
    """Build a standard error response."""
    return jsonify({"status": "error", "message": message}), code


def audit(user_id, username, action, description, severity="Information"):
    """Send an event from the Users service to the Audit service."""
    log_event(user_id, username, action, description, severity, "Users")


def optional_caller():
    """Return the decoded token if a valid one is sent, else None."""
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        try:
            return jwt.decode(header[7:], SECRET_KEY, algorithms=["HS256"])
        except jwt.InvalidTokenError:
            return None
    return None


@app.route("/users/register", methods=["POST"])
def register():
    """Register a user. Route owner: Zenab Bassam.

    Anyone can register, but only a Security Administrator (valid token)
    can choose a role; everyone else becomes a Regular User. The very
    first user in an empty system may choose their role (bootstrap admin).
    """
    data = request.get_json(silent=True) or {}
    required = ["full_name", "username", "email", "password", "department"]
    missing = [f for f in required if not str(data.get(f, "")).strip()]
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)
    if not UserModel.valid_email(data["email"]):
        return error("Invalid email format", 400)
    if not UserModel.valid_password(data["password"]):
        return error("Password must be 8+ characters with a letter and a "
                     "digit", 400)

    caller = optional_caller()
    requested = data.get("role", USER)
    if (caller and caller["role"] == ADMIN) or UserModel.count() == 0:
        role = requested
    else:
        role = USER
    if role not in ROLES:
        return error(f"Invalid role. Choose from: {ROLES}", 400)

    try:
        new_id = UserModel.create(data["full_name"].strip(),
                                  data["username"].strip(), data["email"],
                                  data["password"], data["department"], role)
    except sqlite3.IntegrityError:
        return error("Username or email already exists", 409)

    audit(new_id, data["username"], "USER_CREATED",
          f"User '{data['username']}' registered with role {role}")
    return jsonify({"status": "success", "message": "User registered",
                    "user": UserModel.to_dict(UserModel.get_by_id(new_id))
                    }), 201


@app.route("/users/login", methods=["POST"])
def login():
    """Authenticate a user and return a JWT. Route owner: Zenab Bassam."""
    data = request.get_json(silent=True) or {}
    login_id = str(data.get("username", "")).strip()
    password = data.get("password", "")
    user = UserModel.get_by_username(login_id)
    if user is None:  # allow login by email too
        for row in UserModel.get_all():
            if row["email"] == login_id:
                user = row
                break

    if user is None or not UserModel.check_password(user, password):
        audit(user["id"] if user else None, login_id or "unknown",
              "LOGIN_FAILED", f"Failed login attempt for '{login_id}'",
              "Warning")
        return error("Invalid username/email or password", 401)
    if user["status"] != "Active":
        audit(user["id"], user["username"], "LOGIN_BLOCKED",
              f"Login blocked: account is {user['status']}", "Warning")
        return error(f"Account is {user['status']}", 403)

    UserModel.touch_login(user["id"])
    audit(user["id"], user["username"], "LOGIN_SUCCESS",
          "User logged in successfully")
    token = create_token(user["id"], user["username"], user["role"])
    return jsonify({"status": "success", "message": "Login successful",
                    "token": token, "role": user["role"]}), 200


@app.route("/users/<int:user_id>", methods=["PUT"])
@roles_required(ADMIN, USER)
def update_user(user_id):
    """Update a user. Route owner: Zenab Bassam.

    Admin can update anyone (including role and status). A Regular User
    can update only their own name, email and department.
    """
    target = UserModel.get_by_id(user_id)
    if target is None:
        return error("User not found", 404)

    if g.user["role"] != ADMIN and g.user["user_id"] != user_id:
        audit(g.user["user_id"], g.user["username"], "UNAUTHORIZED_ACCESS",
              f"Attempted to update user {user_id}", "Warning")
        return error("You can only update your own information", 403)

    data = request.get_json(silent=True) or {}
    allowed = {"full_name", "email", "department"}
    if g.user["role"] == ADMIN:
        allowed |= {"role", "status"}
    fields = {k: v for k, v in data.items() if k in allowed}
    if not fields:
        return error("No valid fields to update", 400)
    if "email" in fields and not UserModel.valid_email(fields["email"]):
        return error("Invalid email format", 400)
    if "role" in fields and fields["role"] not in ROLES:
        return error(f"Invalid role. Choose from: {ROLES}", 400)
    if "status" in fields and fields["status"] not in STATUSES:
        return error(f"Invalid status. Choose from: {STATUSES}", 400)

    try:
        UserModel.update(user_id, fields)
    except sqlite3.IntegrityError:
        return error("Email already in use", 409)

    audit(g.user["user_id"], g.user["username"], "USER_UPDATED",
          f"Updated user {user_id}: {', '.join(fields)}")
    if "role" in fields and fields["role"] != target["role"]:
        audit(g.user["user_id"], g.user["username"], "ROLE_CHANGED",
              f"User {user_id} role changed from {target['role']} to "
              f"{fields['role']}", "Warning")
    return jsonify({"status": "success", "message": "User updated",
                    "user": UserModel.to_dict(UserModel.get_by_id(user_id))
                    }), 200


@app.route("/users/<int:user_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_user(user_id):
    """Delete a user (Admin only). Route owner: Zenab Bassam."""
    if UserModel.get_by_id(user_id) is None:
        return error("User not found", 404)
    UserModel.delete(user_id)
    audit(g.user["user_id"], g.user["username"], "USER_DELETED",
          f"Deleted user {user_id}", "Warning")
    return jsonify({"status": "success", "message": "User deleted"}), 200


@app.route("/users", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def get_all_users():
    """Return all users (Admin, Auditor). Route owner: Zenab Bassam."""
    users = [UserModel.to_dict(r) for r in UserModel.get_all()]
    return jsonify({"status": "success", "count": len(users),
                    "users": users}), 200


@app.route("/users/<username>", methods=["GET"])
@roles_required(ADMIN, AUDITOR, USER)
def get_user(username):
    """Return one user by username. Route owner: Zenab Bassam.

    Admin and Auditor can view anyone; a Regular User only themselves.
    """
    if g.user["role"] == USER and g.user["username"] != username:
        audit(g.user["user_id"], g.user["username"], "UNAUTHORIZED_ACCESS",
              f"Attempted to view user '{username}'", "Warning")
        return error("You can only view your own information", 403)
    user = UserModel.get_by_username(username)
    if user is None:
        return error("User not found", 404)
    return jsonify({"status": "success",
                    "user": UserModel.to_dict(user)}), 200


if __name__ == "__main__":
    init_db()
    app.run(port=5001, debug=True)