"""Run the Sprint I Audit service with environment configuration.

Author: Zenab Bassam

The Users service depends on Audit, so Docker Compose starts it too.
"""
import os

from flask import jsonify

import audit_service.app as audit
import common.auth
import common.db
from audit_service.database import init_db
from users_service.sprint2.config import load_settings


def health():
    """Liveness of the Audit service. Route owner: Zenab Bassam."""
    return jsonify({"status": "alive", "service": "audit"}), 200


def create_app():
    """Apply the shared secrets and database path to the Audit service."""
    settings = load_settings()
    common.auth.SECRET_KEY = settings.jwt_secret
    common.auth.SERVICE_KEY = audit.SERVICE_KEY = settings.service_key
    common.db.DB_PATH = settings.db_path
    if "health" not in audit.app.view_functions:
        audit.app.add_url_rule("/health", "health", health)
    init_db()
    return audit.app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"),
                     port=int(os.environ.get("PORT", "5003")), threaded=True)
