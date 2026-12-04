"""Configuration, error handling and the background audit sender.

Author: Yasmina Mansour
"""
import logging
import sqlite3

import jwt
import pytest

import common.auth
from notifications_service.models import NotificationModel
from notifications_service.sprint2 import app as sprint2
from notifications_service.sprint2 import optimizations
from notifications_service.sprint2.config import ConfigError, load_settings
from notifications_service.sprint2.dependency import create_app as dependency
from notifications_service.tests.conftest import make_settings, notification_body

SECRETS = {"JWT_SECRET": "a" * 32, "SERVICE_KEY": "b" * 32}


@pytest.mark.parametrize("env", [
    {}, {"JWT_SECRET": "a" * 32},
    {**SECRETS, "JWT_SECRET": "short"},
    {**SECRETS, "JWT_SECRET_FILE": "/no/such/file"},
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
    response = client.get("/notifications/1",
                          headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_health(client):
    response = client.get("/health")
    assert (response.status_code, response.get_json()["status"]) == (200,
                                                                     "alive")


def test_database_unavailable_is_503(tmp_path):
    settings = make_settings(tmp_path,
                             db_path=str(tmp_path / "missing" / "x.db"))
    client = sprint2.create_app(settings).test_client()
    token = common.auth.create_token(1, "admin", common.auth.ADMIN)
    response = client.get("/notifications/1",
                          headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 503
    assert response.get_json()["message"] == "Service temporarily unavailable"


def test_integrity_error_is_404(client, accounts, monkeypatch):
    def broken(*args):
        raise sqlite3.IntegrityError("FOREIGN KEY constraint failed")

    monkeypatch.setattr(NotificationModel, "create", broken)
    response = client.post("/notifications", headers=accounts["admin"][1],
                           json=notification_body(accounts["alice"][0]))
    assert response.status_code == 404


def test_unexpected_error_hides_details(tmp_path):
    settings = make_settings(tmp_path, fault_demo=True)
    client = sprint2.create_app(settings).test_client()
    response = client.get("/notifications/_demo/fault")
    assert response.status_code == 500
    assert "Deliberate" not in response.get_data(as_text=True)
    assert len(response.get_json()["reference"]) == 8


def test_fault_route_is_off_by_default(client):
    assert client.get("/notifications/_demo/fault").status_code == 404


def test_wrong_method_is_json_405(client):
    response = client.patch("/notifications/search")
    assert response.status_code == 405
    assert response.get_json()["status"] == "error"


def test_full_queue_drops_with_a_warning(caplog, monkeypatch):
    sender = optimizations.AuditDispatcher(maxsize=1)
    monkeypatch.setattr(optimizations.threading.Thread, "start",
                        lambda self: None)
    with caplog.at_level(logging.WARNING):
        sender.submit(1)
        sender.submit(2)
    assert "dropped" in caplog.text


def test_worker_survives_a_failure(monkeypatch, caplog):
    seen = []

    def deliver(value):
        if value == "bad":
            raise RuntimeError("boom")
        seen.append(value)

    monkeypatch.setattr(optimizations, "_ORIGINAL_LOG_EVENT", deliver)
    sender = optimizations.AuditDispatcher()
    sender.submit("bad")
    sender.submit("good")
    sender.flush()
    assert seen == ["good"]


@pytest.mark.parametrize("name", ["users", "audit"])
def test_dependency_services_start_with_env_secrets(tmp_path, name,
                                                    monkeypatch):
    import importlib
    module = importlib.import_module(f"{name}_service.app")
    for attribute in ("SECRET_KEY", "SERVICE_KEY"):
        if hasattr(module, attribute):
            monkeypatch.setattr(module, attribute, getattr(module, attribute))
    env = {**SECRETS, "DEPENDENCY": name, "DB_PATH": str(tmp_path / "d.db")}
    client = dependency(env).test_client()
    assert client.get("/health").get_json()["service"] == name


def test_unknown_dependency_is_refused():
    with pytest.raises(ValueError):
        dependency({**SECRETS, "DEPENDENCY": "mail"})
