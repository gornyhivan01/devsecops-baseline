"""Production-режим: документация и OpenAPI должны быть отключены."""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

import app.main as main_module
from app.core.config import Settings


def test_docs_and_openapi_disabled_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """В production /docs и /openapi.json недоступны, health — работает."""
    production = Settings(
        environment="production",
        secret_key=secrets.token_urlsafe(32),
    )
    monkeypatch.setattr(main_module, "get_settings", lambda: production)

    production_app = main_module.create_app()

    with TestClient(production_app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/health/live").status_code == 200


def test_production_rejects_debug() -> None:
    """DEBUG=true несовместим с production и отклоняется настройками."""
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            debug=True,
            secret_key=secrets.token_urlsafe(32),
        )


def test_environment_is_normalized() -> None:
    """Окружение приводится к нижнему регистру."""
    settings = Settings(
        environment="PRODUCTION",
        secret_key=secrets.token_urlsafe(32),
    )

    assert settings.environment == "production"
