"""Tests for rate limiting, configuration, health checks and 500/503.

Author: Zenab Bassam
"""
import pytest

from users_service.sprint2 import app as sprint2
from users_service.sprint2 import health, optimizations
from users_service.sprint2.config import (ConfigError, load_settings,
                                          parse_limit)
from users_service.sprint2.ratelimit import SlidingWindowLimiter
from users_service.tests.conftest import auth_header, make_settings, register

GOOD = {"JWT_SECRET": "a" * 32, "SERVICE_KEY": "b" * 32}


def test_limiter_window_and_recovery():
    now = [0.0]
    limiter = SlidingWindowLimiter(clock=lambda: now[0])
    assert [limiter.check("k", 2, 10)[0] for _ in range(3)] == [
        True, True, False]
    assert limiter.check("k", 2, 10)[2] == 10
    assert limiter.check("other", 2, 10)[0]
    now[0] = 10.0
    assert limiter.check("k", 2, 10)[0]


def test_login_returns_429_with_retry_after(tmp_path):
    client = sprint2.create_app(
        make_settings(tmp_path, login_limit=(3, 60))).test_client()
    body = {"username": "x", "password": "y"}
    codes = [client.post("/users/login", json=body).status_code
             for _ in range(3)]
    blocked = client.post("/users/login", json=body)
    assert codes == [401, 401, 401]
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


@pytest.mark.parametrize("env", [
    {}, {"JWT_SECRET": "short", "SERVICE_KEY": "b" * 32},
    {"JWT_SECRET": "a" * 32},
    {**GOOD, "LOGIN_RATE_LIMIT": "fast"},
    {**GOOD, "LOGIN_RATE_LIMIT": "0/60"},
    {"JWT_SECRET_FILE": "does-not-exist", "SERVICE_KEY": "b" * 32},
])
def test_unsafe_configuration_is_rejected(env):
    with pytest.raises(ConfigError):
        load_settings(env)


def test_secret_from_file_and_not_printed(tmp_path):
    secret_file = tmp_path / "jwt"
    secret_file.write_text("f" * 32 + "\n")
    settings = load_settings({"JWT_SECRET_FILE": str(secret_file),
                              "SERVICE_KEY": "b" * 32})
    assert settings.jwt_secret == "f" * 32
    assert "f" * 32 not in repr(settings)
    assert parse_limit("7/30") == (7, 30)


def test_rotating_the_key_invalidates_old_tokens(tmp_path):
    client = sprint2.create_app(make_settings(tmp_path)).test_client()
    register(client, "admin", "Security Administrator")
    old = auth_header(client, "admin")
    assert client.get("/users", headers=old).status_code == 200
    sprint2.create_app(make_settings(tmp_path, jwt_secret="n" * 40))
    assert client.get("/users", headers=old).status_code == 401


def test_health_and_readiness_states(client, monkeypatch):
    assert client.get("/health").status_code == 200
    monkeypatch.setattr(health, "audit_ok", lambda: True)
    assert client.get("/ready").get_json()["status"] == "ready"
    monkeypatch.setattr(health, "audit_ok", lambda: False)
    assert client.get("/ready").get_json()["status"] == "degraded"
    monkeypatch.setattr(health, "database_ok", lambda: False)
    assert client.get("/ready").status_code == 503


def test_database_down_is_503_without_details(tmp_path):
    client = sprint2.create_app(make_settings(
        tmp_path, db_path=str(tmp_path / "missing" / "x.db"))).test_client()
    response = client.post("/users/login", json={"username": "a",
                                                 "password": "b"})
    assert response.status_code == 503
    assert "sqlite" not in response.get_data(as_text=True).lower()
    assert client.get("/ready").status_code == 503


def test_unexpected_error_is_500_without_details(tmp_path):
    client = sprint2.create_app(
        make_settings(tmp_path, fault_demo=True)).test_client()
    response = client.get("/users/_demo/fault")
    assert response.status_code == 500
    assert response.get_json()["reference"]
    assert "internal detail" not in response.get_data(as_text=True)


def test_fault_route_is_off_by_default(client):
    assert client.get("/users/_demo/fault").status_code == 404


def test_audit_worker_survives_failures(monkeypatch):
    calls = []

    def flaky(*args):
        calls.append(args)
        raise RuntimeError("boom")

    monkeypatch.setattr(optimizations, "_ORIGINAL_LOG_EVENT", flaky)
    optimizations.dispatcher.submit("one")
    optimizations.dispatcher.submit("two")
    optimizations.dispatcher.flush()
    assert len(calls) == 2


def test_optimized_user_list_matches_sprint1(tmp_path):
    bodies = []
    client = sprint2.create_app(make_settings(tmp_path)).test_client()
    register(client, "admin", "Security Administrator")
    register(client, "zoé")
    headers = auth_header(client, "admin")
    for enabled in (False, True):
        optimizations.apply(enabled)
        bodies.append(client.get("/users", headers=headers).get_json())
    assert bodies[0] == bodies[1]


def test_audit_app_uses_environment_configuration(tmp_path, monkeypatch):
    from users_service.sprint2 import audit_app
    for name, value in {**GOOD, "DB_PATH": str(tmp_path / "a.db")}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(audit_app.audit, "SERVICE_KEY", "old")
    client = audit_app.create_app().test_client()
    event = {"action": "LOGIN_FAILED", "description": "x", "service": "Users"}
    wrong = client.post("/logs/internal", json=event,
                        headers={"X-Service-Key": "old"})
    right = client.post("/logs/internal", json=event,
                        headers={"X-Service-Key": "b" * 32})
    assert client.get("/health").status_code == 200
    assert (wrong.status_code, right.status_code) == (401, 201)
