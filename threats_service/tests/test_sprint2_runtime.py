"""Tests for the Sprint II runtime configuration and error handling.

Author: Serena Stephan
Covers serena_shared/service_runtime.py as used by threats_service/serve.py.
"""
import sqlite3

import pytest

import common.auth as auth
import common.db as shared_db
import threats_service.app as threats_app
from serena_shared import service_runtime

threats_app.app.view_functions  # noqa: B018 (import side effect: app is built)
service_runtime.register_error_handlers(threats_app.app, "Threats")


@pytest.fixture
def restore_globals(monkeypatch):
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(auth, name, getattr(auth, name))
    monkeypatch.setattr(shared_db, "DB_PATH", shared_db.DB_PATH)


def test_configure_from_env_requires_secrets(monkeypatch, restore_globals, capsys):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.setenv("SERVICE_KEY", "k")
    with pytest.raises(SystemExit) as exc:
        service_runtime.configure_from_env("Threats")
    assert exc.value.code == 78
    assert "missing required environment variable(s): JWT_SECRET" in capsys.readouterr().err


def test_configure_from_env_injects_values_without_logging_them(monkeypatch, restore_globals,
                                                                tmp_path, capsys):
    monkeypatch.setenv("JWT_SECRET", "s" * 64)
    monkeypatch.setenv("SERVICE_KEY", "internal-key-value")
    monkeypatch.setenv("AUDIT_URL", "http://audit:5003")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "x.db"))
    service_runtime.configure_from_env("Threats")
    assert auth.SECRET_KEY == "s" * 64 and auth.SERVICE_KEY == "internal-key-value"
    assert auth.AUDIT_URL == "http://audit:5003" and shared_db.DB_PATH.endswith("x.db")
    log = capsys.readouterr().err
    assert "JWT_SECRET=<64 chars>" in log
    assert "s" * 64 not in log and "internal-key-value" not in log


def test_unknown_route_is_json_404(client):
    resp = client.get("/no-such-endpoint")
    assert resp.status_code == 404 and resp.get_json()["status"] == "error"


def test_wrong_method_is_json_405(client, admin_headers):
    resp = client.patch("/threats", headers=admin_headers)
    assert resp.status_code == 405 and resp.is_json


def test_unexpected_error_is_generic_500(client, admin_headers):
    # A real Sprint I edge case: an id above SQLite's 64-bit range raises OverflowError.
    resp = client.get("/threats/99999999999999999999", headers=admin_headers)
    body = resp.get_json()
    assert resp.status_code == 500 and len(body["incident_id"]) == 12
    assert "OverflowError" not in resp.get_data(as_text=True)
    assert "Traceback" not in resp.get_data(as_text=True)


def test_database_unavailable_is_503_with_retry_after(client, admin_headers, monkeypatch):
    def locked(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(threats_app.ThreatModel, "get_all", staticmethod(locked))
    resp = client.get("/threats", headers=admin_headers)
    assert resp.status_code == 503 and resp.headers["Retry-After"] == "5"
    assert "database is locked" not in resp.get_data(as_text=True)
