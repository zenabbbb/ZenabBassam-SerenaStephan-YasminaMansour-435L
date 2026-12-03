"""Tests for configuration, error codes, health checks and optimizations.

Author: Zenab Bassam
"""
import logging
import sqlite3

import jwt
import pytest

import audit_service.models as models
import common.auth
import common.db
from audit_service.sprint2 import app as sprint2
from audit_service.sprint2 import optimizations
from audit_service.sprint2.config import ConfigError, load_settings
from audit_service.tests.conftest import make_settings


@pytest.mark.parametrize("env", [
    {}, {"JWT_SECRET": "a" * 32},
    {"JWT_SECRET": "short", "SERVICE_KEY": "b" * 32},
    {"JWT_SECRET_FILE": "/no/such/file", "SERVICE_KEY": "b" * 32},
])
def test_unsafe_configuration_is_refused(env):
    with pytest.raises(ConfigError):
        load_settings(env)


def test_secrets_from_files_and_hidden_in_repr(tmp_path):
    secret = tmp_path / "jwt"
    secret.write_text("c" * 40 + "\n", encoding="utf-8")
    settings = load_settings({"JWT_SECRET_FILE": str(secret),
                              "SERVICE_KEY": "b" * 32})
    assert settings.jwt_secret == "c" * 40
    assert "c" * 40 not in repr(settings) and "b" * 32 not in repr(settings)


def test_token_signed_with_source_code_key_is_refused(client):
    token = jwt.encode({"user_id": 1, "role": "Security Administrator"},
                       "change-this-shared-secret", algorithm="HS256")
    response = client.get("/logs",
                          headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_database_down_is_503_without_details(client, accounts, tmp_path):
    common.db.DB_PATH = str(tmp_path / "missing" / "x.db")
    for path in ("/logs", "/logs/1", "/logs/search", "/logs/user/1"):
        response = client.get(path, headers=accounts["admin"][1])
        assert response.status_code == 503
        assert response.get_json() == {
            "status": "error", "message": "Service temporarily unavailable"}


def test_missing_database_at_startup(tmp_path):
    settings = make_settings(tmp_path,
                             db_path=str(tmp_path / "missing" / "x.db"))
    client = sprint2.create_app(settings).test_client()
    assert client.get("/health").status_code == 200
    response = client.get("/ready")
    assert (response.status_code, response.get_json()["status"]) == (503,
                                                                     "unready")


def test_ready(client):
    response = client.get("/ready")
    assert response.get_json() == {"status": "ready",
                                   "checks": {"database": "up"}}


def test_fault_route_hides_internal_detail(tmp_path, caplog):
    client = sprint2.create_app(
        make_settings(tmp_path, fault_demo=True)).test_client()
    with caplog.at_level(logging.ERROR):
        response = client.get("/logs/_demo/fault")
    assert response.status_code == 500
    assert "Deliberate" not in response.get_data(as_text=True)
    assert response.get_json()["reference"] in caplog.text


def test_fault_route_disabled_by_default(client):
    assert client.get("/logs/_demo/fault").status_code == 404


def test_unknown_route_is_json(client):
    response = client.get("/nowhere")
    assert (response.status_code, response.get_json()["status"]) == (404,
                                                                     "error")


def test_forbidden_attempt_is_recorded_the_configured_way(client, accounts,
                                                          optimized, sent):
    response = client.get("/logs", headers=accounts["alice"][1])
    assert response.status_code == 403
    stored = [r["action"] for r in models.LogModel.get_all()]
    posted = [e["action"] for e in sent]
    expected = (["UNAUTHORIZED_ACCESS"], []) if optimized \
        else ([], ["UNAUTHORIZED_ACCESS"])
    assert (stored, posted) == expected


def test_direct_logging_never_raises(app, caplog):
    optimizations.log_event_directly(9999, "ghost", "X", "y")
    assert "not recorded" in caplog.text


@pytest.mark.parametrize("optimized", [True], ids=["optimized"])
def test_forbidden_request_by_deleted_user_still_403(client):
    token = common.auth.create_token(4242, "gone", common.auth.USER)
    response = client.get("/logs",
                          headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403


def test_connection_is_reused_only_when_optimized(app, optimized):
    first = models.get_connection()
    first.close()
    second = models.get_connection()
    second.close()
    assert (first is second) is optimized


@pytest.mark.parametrize("optimized", [True], ids=["optimized"])
def test_failed_write_does_not_leave_the_database_locked(app):
    with pytest.raises(sqlite3.IntegrityError):
        models.LogModel.create(None, "x", None, "d", "Warning", "Audit")
    optimizations.release()
    other = sqlite3.connect(common.db.DB_PATH, timeout=0.1)
    other.execute("DELETE FROM logs")
    other.commit()
    other.close()
