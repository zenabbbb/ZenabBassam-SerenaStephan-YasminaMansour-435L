"""Tests for the Sprint II entry point reports_service/serve.py.

Author: Serena Stephan
Imports serve.py the way gunicorn does (with the secrets in the environment)
and checks that it assembles the app: configuration from the environment,
corrections, optimised model, analytics endpoints and JSON error handlers.
"""
import importlib
import sys

import pytest

import common.auth as auth
import common.db as shared_db
import reports_service.app as reports_app
from reports_service.sprint2 import optimizations


@pytest.fixture
def serve_module(monkeypatch, tmp_path):
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(auth, name, getattr(auth, name))
    monkeypatch.setattr(shared_db, "DB_PATH", shared_db.DB_PATH)
    monkeypatch.setenv("JWT_SECRET", "j" * 64)
    monkeypatch.setenv("SERVICE_KEY", "service-key")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "serve.db"))
    sys.modules.pop("reports_service.serve", None)
    module = importlib.import_module("reports_service.serve")
    yield module
    optimizations.uninstall(reports_app)
    sys.modules.pop("reports_service.serve", None)


def test_serve_assembles_the_sprint2_app(serve_module):
    app = serve_module.app
    assert app is reports_app.app
    assert auth.SECRET_KEY == "j" * 64 and shared_db.DB_PATH.endswith("serve.db")
    assert reports_app.ReportModel is optimizations.OptimizedReportModel
    assert app.config["REPORTS_CORRECTED"] is True
    assert app.config["REPORTS_ERROR_CLASSIFIER"] is True
    assert "reports_analytics" in app.blueprints
    assert app.config["PROPAGATE_EXCEPTIONS"] is False


def test_serve_refuses_to_start_without_secrets(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.delenv("SERVICE_KEY", raising=False)
    sys.modules.pop("reports_service.serve", None)
    with pytest.raises(SystemExit) as exc:
        importlib.import_module("reports_service.serve")
    assert exc.value.code == 78
    sys.modules.pop("reports_service.serve", None)
