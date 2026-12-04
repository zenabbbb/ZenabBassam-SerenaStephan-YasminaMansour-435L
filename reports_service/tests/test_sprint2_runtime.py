"""Tests for the Sprint II runtime configuration and error handling (Reports).

Author: Serena Stephan
Covers serena_shared/service_runtime.py as used by reports_service/serve.py:
configuration from the environment (secrets never logged) and the JSON
error format for unknown routes and wrong methods.
"""
import pytest

import common.auth as auth
import common.db as shared_db
from serena_shared import service_runtime


@pytest.fixture
def restore_globals(monkeypatch):
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(auth, name, getattr(auth, name))
    monkeypatch.setattr(shared_db, "DB_PATH", shared_db.DB_PATH)


def test_configure_from_env_requires_secrets(monkeypatch, restore_globals, capsys):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.setenv("SERVICE_KEY", "k" * 64)
    with pytest.raises(SystemExit) as exc:
        service_runtime.configure_from_env("Reports")
    assert exc.value.code == 78
    assert "missing required environment variable(s): JWT_SECRET" in capsys.readouterr().err


def test_configure_from_env_injects_values_without_logging_them(monkeypatch, restore_globals,
                                                                tmp_path, capsys):
    monkeypatch.setenv("JWT_SECRET", "s" * 64)
    monkeypatch.setenv("SERVICE_KEY", "internal-key-value")
    monkeypatch.setenv("AUDIT_URL", "http://audit:5003")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "r.db"))
    service_runtime.configure_from_env("Reports")
    assert auth.SECRET_KEY == "s" * 64 and auth.SERVICE_KEY == "internal-key-value"
    assert auth.AUDIT_URL == "http://audit:5003" and shared_db.DB_PATH.endswith("r.db")
    log = capsys.readouterr().err
    assert "[Reports] configuration loaded" in log and "JWT_SECRET=<64 chars>" in log
    assert "s" * 64 not in log and "internal-key-value" not in log


def test_unknown_route_404_and_wrong_method_405_are_json(client, admin_headers):
    resp = client.get("/reports/unknown", headers=admin_headers)
    assert resp.status_code == 404 and resp.get_json()["status"] == "error"
    resp = client.post("/reports/summary", headers=admin_headers)
    assert resp.status_code == 405 and resp.is_json


def test_unexpected_exception_is_generic_500(client, admin_headers, monkeypatch):
    import reports_service.app as reports_app

    def broken():
        raise RuntimeError("secret internal detail")
    monkeypatch.setattr(reports_app.ReportModel, "summary", staticmethod(broken))
    resp = client.get("/reports/summary", headers=admin_headers)
    assert resp.status_code == 500 and "secret internal detail" not in resp.get_data(as_text=True)
