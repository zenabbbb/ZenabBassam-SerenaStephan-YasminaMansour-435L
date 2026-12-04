"""Run an unchanged Sprint I dependency (Users or Audit) for deployment.

Author: Yasmina Mansour

The Users and Audit services belong to a teammate and are used as written in
Sprint I; this only gives them the same secrets as Vulnerabilities from the
environment and adds a /health route for Docker.

DEPENDENCY=users or DEPENDENCY=audit.
"""
import importlib
import os

from flask import jsonify

import common.auth
import common.db
from vulnerabilities_service.sprint2.config import read_secret


def create_app(env=None):
    """Return the configured Sprint I application named by DEPENDENCY."""
    env = os.environ if env is None else env
    name = env.get("DEPENDENCY", "")
    if name not in ("users", "audit"):
        raise ValueError("DEPENDENCY must be 'users' or 'audit'")
    secret = read_secret("JWT_SECRET", env)
    key = read_secret("SERVICE_KEY", env)
    common.db.DB_PATH = env.get("DB_PATH") or common.db.DB_PATH
    common.auth.SECRET_KEY = secret
    common.auth.SERVICE_KEY = key
    common.auth.AUDIT_URL = env.get("AUDIT_URL", common.auth.AUDIT_URL)

    module = importlib.import_module(f"{name}_service.app")
    # Sprint I copied these values by name when it was imported.
    if hasattr(module, "SECRET_KEY"):
        module.SECRET_KEY = secret
    if hasattr(module, "SERVICE_KEY"):
        module.SERVICE_KEY = key
    importlib.import_module(f"{name}_service.database").init_db()
    if "dependency_health" not in module.app.view_functions:
        module.app.add_url_rule(
            "/health", "dependency_health",
            lambda: jsonify({"status": "alive", "service": name}))
    return module.app
