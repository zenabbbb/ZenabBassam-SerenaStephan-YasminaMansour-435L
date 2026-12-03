"""Start the Users service with the Sprint II features.

Author: Zenab Bassam

Run from the repository root:  python -m users_service.sprint2.app
"""
import logging
import os
import sqlite3

from flask import request

import common.auth
import common.db
import users_service.app as sprint1
from users_service.database import init_db
from users_service.sprint2 import errors, health, optimizations
from users_service.sprint2.config import load_settings
from users_service.sprint2.ratelimit import SlidingWindowLimiter

LOG = logging.getLogger("users.sprint2")
limiter = SlidingWindowLimiter()
_registered = False


def apply_rate_limit():
    """Throttle login and registration per client address."""
    limits = {"login": sprint1.app.config["LOGIN_LIMIT"],
              "register": sprint1.app.config["REGISTER_LIMIT"]}
    if request.endpoint not in limits:
        return None
    count, window = limits[request.endpoint]
    allowed, _, retry = limiter.check(
        (request.endpoint, request.remote_addr), count, window)
    if allowed:
        return None
    LOG.warning("Rate limit hit on %s by %s", request.endpoint,
                request.remote_addr)
    body, code = errors.error_response(
        f"Too many requests. Try again in {retry} seconds", 429)
    body.headers["Retry-After"] = str(retry)
    return body, code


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
    common.auth.SECRET_KEY = sprint1.SECRET_KEY = settings.jwt_secret
    common.auth.SERVICE_KEY = settings.service_key
    common.auth.AUDIT_URL = settings.audit_url
    common.db.DB_PATH = settings.db_path
    app.config.update(LOGIN_LIMIT=settings.login_limit,
                      REGISTER_LIMIT=settings.register_limit,
                      FAULT_DEMO=settings.fault_demo)

    if not _registered:
        app.before_request(apply_rate_limit)
        errors.register(app)
        health.register(app)
        app.add_url_rule("/users/_demo/fault", "fault", fault)
        _registered = True

    optimizations.apply(settings.optimized)
    limiter.reset()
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
                     port=int(os.environ.get("PORT", "5001")), threaded=True)
