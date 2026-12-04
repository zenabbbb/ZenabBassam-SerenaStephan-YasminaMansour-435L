"""Sprint II input guard for the Playbooks service.

Author: Serena Stephan

Three Sprint I input bugs end in an unhandled exception (HTTP 500). They are
fixed here, in front of the unchanged Sprint I routes, so that the client gets
a 400 or 409 that explains the problem:

  B1  step_number / assigned_user_id "²" (or "³", "①" ...): str.isdigit() is
      True for these characters, so Sprint I's to_int() calls int() on them,
      which raises ValueError.                                   -> 400
  B2  A number above SQLite's 64-bit INTEGER range, either in the URL
      (/playbooks/99999999999999999999) or as step_number / assigned_user_id,
      makes the sqlite3 driver raise OverflowError when binding it. -> 400
  B3  Two requests that create the same playbook name at the same time both
      pass find_by_name(); the second INSERT violates UNIQUE(name) and raises
      sqlite3.IntegrityError, which Sprint I does not catch.        -> 409

B1 and B2 are checked by a before_request hook, before the route runs.
B3 is handled by an error handler for sqlite3.IntegrityError (the optimised
POST /playbooks route in optimizations.py also catches it directly).
The hook can be switched off with app.config["PLAYBOOKS_INPUT_GUARD"] = False,
which the tests use to show the Sprint I behaviour.
"""
import sqlite3

from flask import request

from serena_shared.service_runtime import error_response, internal_error_response

SQLITE_MAX_INT = 2 ** 63 - 1
BODY_INT_FIELDS = ("step_number", "assigned_user_id")


def strict_int(value):
    """Sprint I's to_int() without the crashes: None instead of an exception."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value <= SQLITE_MAX_INT else None
    if isinstance(value, str) and value.strip().isdigit():
        try:
            number = int(value.strip())
        except ValueError:          # B1: "²" is a digit for isdigit() but not for int()
            return None
        return number if number <= SQLITE_MAX_INT else None
    return None


def check_request():
    """Return an error response for B1/B2 input, or None to let the route run."""
    for name, value in (request.view_args or {}).items():
        if isinstance(value, int) and value > SQLITE_MAX_INT:                       # B2
            return error_response(f"{name} is out of range (maximum {SQLITE_MAX_INT})", 400)
    if request.method == "POST" and request.endpoint == "add_action":
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            for field in BODY_INT_FIELDS:
                problem = _body_int_problem(field, data.get(field))
                if problem:
                    return error_response(problem, 400)
    return None


def _body_int_problem(field, value):
    """B1/B2 for one JSON field; other invalid values are left to the Sprint I route."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            return None
        try:
            number = int(text)
        except ValueError:                                                          # B1
            return f"{field} must be a positive integer written with the digits 0-9"
    elif isinstance(value, int):
        number = value
    else:
        return None
    if number > SQLITE_MAX_INT:                                                     # B2
        return f"{field} is out of range (maximum {SQLITE_MAX_INT})"
    return None


def install(app):
    """Register the guard once (Flask only accepts hooks before the first request)."""
    if app.config.get("PLAYBOOKS_INPUT_GUARD_INSTALLED"):
        return app
    app.config["PLAYBOOKS_INPUT_GUARD"] = True

    @app.before_request
    def playbooks_input_guard():
        if app.config.get("PLAYBOOKS_INPUT_GUARD"):
            return check_request()
        return None

    @app.errorhandler(sqlite3.IntegrityError)
    def integrity_conflict(exc):
        if "UNIQUE" in str(exc):                                                     # B3
            app.logger.warning("409 after IntegrityError: %s", exc)
            return error_response("The request conflicts with an existing record "
                                  "(for example a playbook with the same name).", 409)
        # Any other integrity failure (e.g. FOREIGN KEY) is unexpected: generic 500.
        return internal_error_response(app, "Playbooks", exc)

    app.config["PLAYBOOKS_INPUT_GUARD_INSTALLED"] = True
    return app
