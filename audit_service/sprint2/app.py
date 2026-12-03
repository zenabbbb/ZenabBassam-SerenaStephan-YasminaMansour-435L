"""Start the Audit service with the Sprint II features.

Author: Zenab Bassam

Run from the repository root:  python -m audit_service.sprint2.app
"""
import logging
import os
import sqlite3

import audit_service.app as sprint1
import common.auth
import common.db
from audit_service.database import init_db
from audit_service.sprint2 import errors, health, optimizations
from audit_service.sprint2.config import load_settings

LOG = logging.getLogger("audit.sprint2")
_registered = False


def fault():
    """Raise on purpose to demonstrate 500. Route owner: Zenab Bassam."""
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
    common.auth.SERVICE_KEY = sprint1.SERVICE_KEY = settings.service_key
    common.auth.AUDIT_URL = settings.audit_url
    common.db.DB_PATH = settings.db_path
    app.config["FAULT_DEMO"] = settings.fault_demo

    if not _registered:
        errors.register(app)
        health.register(app)
        app.teardown_request(optimizations.release)
        app.add_url_rule("/logs/_demo/fault", "fault", fault)
        _registered = True

    optimizations.apply(settings.optimized)
    try:
        init_db()
    except sqlite3.Error as exc:
        LOG.error("Database not available at startup: %s", exc)
    LOG.info("Started with %r", settings)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"),
                     port=int(os.environ.get("PORT", "5003")), threaded=True)
