"""Tests for configuration, error codes, health checks and optimizations.

Author: Zenab Bassam
"""
import logging
import sqlite3

import jwt
import pytest
import requests

import assets_service.models as models
import common.db
from assets_service.sprint2 import app as sprint2
from assets_service.sprint2 import health, optimizations
from assets_service.sprint2.config import ConfigError, load_settings
from assets_service.tests.conftest import make_settings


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
    response = client.get("/assets",
                          headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_database_down_is_503_without_details(client, accounts, tmp_path):
    common.db.DB_PATH = str(tmp_path / "missing" / "x.db")
    for path in ("/assets", "/assets/1", "/assets/search"):
        response = client.get(path, headers=accounts["admin"][1])
        assert response.status_code == 503
        assert response.get_json() == {
            "status": "error", "message": "Service temporarily unavailable"}


def test_startup_survives_missing_database(tmp_path):
    settings = make_settings(tmp_path,
                             db_path=str(tmp_path / "missing" / "x.db"))
    client = sprint2.create_app(settings).test_client()
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 503


def test_fault_route_hides_internal_detail(tmp_path, caplog):
    client = sprint2.create_app(
        make_settings(tmp_path, fault_demo=True)).test_client()
    with caplog.at_level(logging.ERROR):
        response = client.get("/assets/_demo/fault")
    body = response.get_json()
    assert response.status_code == 500
    assert "Deliberate" not in response.get_data(as_text=True)
    assert body["reference"] in caplog.text


def test_fault_route_disabled_by_default(client):
    assert client.get("/assets/_demo/fault").status_code == 404


@pytest.mark.parametrize("path,method,code", [("/nowhere", "get", 404),
                                              ("/assets/1", "post", 405)])
def test_framework_errors_are_json(client, path, method, code):
    response = getattr(client, method)(path)
    assert response.status_code == code
    assert response.get_json()["status"] == "error"


@pytest.mark.parametrize("audit_up,state", [(True, "ready"),
                                            (False, "degraded")])
def test_readiness(client, monkeypatch, audit_up, state):
    monkeypatch.setattr(health, "audit_ok", lambda: audit_up)
    response = client.get("/ready")
    assert (response.status_code, response.get_json()["status"]) == (200, state)


@pytest.mark.parametrize("outcome,expected", [
    (200, True), (500, False), (requests.ConnectionError(), False)])
def test_audit_check(client, monkeypatch, outcome, expected):
    def fake_get(url, timeout):
        if isinstance(outcome, Exception):
            raise outcome
        return type("Reply", (), {"status_code": outcome})

    monkeypatch.setattr(health.requests, "get", fake_get)
    assert health.audit_ok() is expected


def test_connection_is_reused_only_when_optimized(app, optimized):
    first = models.get_connection()
    first.close()
    second = models.get_connection()
    second.close()
    assert (first is second) is optimized


@pytest.mark.parametrize("optimized", [True], ids=["optimized"])
def test_failed_write_does_not_leave_the_database_locked(app):
    with pytest.raises(sqlite3.IntegrityError):
        models.AssetModel.create(None, "Server", "10.0.0.1", "IT", "x", "Low")
    optimizations.release()
    other = sqlite3.connect(common.db.DB_PATH, timeout=0.1)
    other.execute("DELETE FROM assets")
    other.commit()
    other.close()


def test_uncommitted_change_is_discarded_on_close(app):
    conn = optimizations.get_reused_connection()
    conn.execute("INSERT INTO assets (name, asset_type, ip_address, "
                 "department, owner, criticality) "
                 "VALUES ('a','Server','1.1.1.1','IT','x','Low')")
    conn.close()
    assert models.AssetModel.get_all() == []


def test_worker_survives_a_delivery_failure(monkeypatch):
    calls = []

    def flaky(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise RuntimeError("boom")

    monkeypatch.setattr(optimizations, "_ORIGINAL_LOG_EVENT", flaky)
    dispatcher = optimizations.AuditDispatcher()
    dispatcher.submit(1)
    dispatcher.submit(2)
    dispatcher.flush()
    assert len(calls) == 2


def test_full_queue_drops_with_warning(monkeypatch, caplog):
    dispatcher = optimizations.AuditDispatcher(maxsize=1)
    monkeypatch.setattr(optimizations.threading.Thread, "start",
                        lambda self: None)
    dispatcher.submit(1)
    dispatcher.submit(2)
    assert "dropped" in caplog.text
