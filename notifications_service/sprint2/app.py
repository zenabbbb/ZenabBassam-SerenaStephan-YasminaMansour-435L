"""Start the Notification service with the Sprint II features.

Author: Yasmina Mansour

Run from the repository root:  python -m notifications_service.sprint2.app
"""
import logging
import os
import sqlite3

from flask import jsonify

import common.auth
import common.db
from notifications_service.sprint2 import errors, optimizations
from notifications_service.sprint2.base import init_db, sprint1
from notifications_service.sprint2.config import load_settings

LOG = logging.getLogger("notifications.sprint2")
_registered = False


def health():
    """Used by the Docker health check. Route owner: Yasmina Mansour."""
    return jsonify({"status": "alive", "service": "notifications"}), 200


def fault():
    """Raise on purpose to demonstrate 500. Route owner: Yasmina Mansour."""
    if not sprint1.app.config["FAULT_DEMO"]:
        return errors.error_response("Not found", 404)
    raise RuntimeError("Deliberate demo fault with internal detail")


def create_app(settings=None):
    """Configure and return the Flask app. Safe to call more than once."""
    global _registered
    settings = settings or load_settings()
    app = sprint1.app

    # Replace the Sprint I placeholder values at run time.
    common.auth.SECRET_KEY = settings.jwt_secret
    common.auth.SERVICE_KEY = settings.service_key
    common.auth.AUDIT_URL = settings.audit_url
    common.db.DB_PATH = settings.db_path
    sprint1.USERS_URL = settings.users_url
    app.config["FAULT_DEMO"] = settings.fault_demo

    if not _registered:
        errors.register(app)
        app.add_url_rule("/health", "health", health)
        app.add_url_rule("/notifications/_demo/fault", "fault", fault)
        _registered = True

    try:
        init_db()
    except sqlite3.Error as exc:
        LOG.error("Database not available at startup: %s", exc)
    optimizations.apply(settings.optimized)
    LOG.info("Started with %r", settings)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"),
                     port=int(os.environ.get("PORT", "5008")), threaded=True)
