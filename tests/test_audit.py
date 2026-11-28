"""Тесты аудита безопасности: запись в БД, события и отсутствие секретов."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.user import UserRole
from app.services import audit_service as audit_service_module
from tests.utils import auth_header, seed_user

PASSWORD = "SuperSecret123!"
EMAIL = "user@example.com"


async def _events(db: AsyncSession, event: str | None = None) -> list[AuditLog]:
    statement = select(AuditLog).order_by(AuditLog.created_at)
    if event is not None:
        statement = statement.where(AuditLog.event == event)
    result = await db.execute(statement)
    return list(result.scalars().all())


async def _login(
    client: AsyncClient,
    email: str = EMAIL,
    password: str = PASSWORD,
) -> Any:
    return await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )


async def test_register_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Успешная регистрация создаёт событие auth.register."""
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "new@example.com", "full_name": "New User", "password": PASSWORD},
    )

    assert response.status_code == 201
    events = await _events(db, "auth.register")
    assert len(events) == 1
    event = events[0]
    assert event.outcome == "success"
    assert event.email == "new@example.com"
    assert event.actor_id is not None
    assert event.target_user_id == event.actor_id
    assert event.ip_address == "127.0.0.1"


async def test_duplicate_register_writes_failure(client: AsyncClient, db: AsyncSession) -> None:
    """Повторная регистрация фиксируется как failure."""
    await seed_user(db, email=EMAIL)

    response = await client.post(
        "/api/v1/auth/register",
        json={"email": EMAIL, "full_name": "Dup", "password": PASSWORD},
    )

    assert response.status_code == 409
    events = await _events(db, "auth.register")
    assert len(events) == 1
    assert events[0].outcome == "failure"
    assert events[0].details == {"reason": "email_exists"}


async def test_login_success_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Успешный вход фиксируется с actor_id."""
    user = await seed_user(db, password=PASSWORD)

    response = await _login(client)

    assert response.status_code == 200
    events = await _events(db, "auth.login")
    assert len(events) == 1
    assert events[0].outcome == "success"
    assert events[0].actor_id == user.id
    assert events[0].email == EMAIL


async def test_login_wrong_password_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Неверный пароль фиксируется с причиной invalid_password."""
    user = await seed_user(db, password=PASSWORD)

    response = await _login(client, password="wrong-password")  # noqa: S106 — тестовые данные

    assert response.status_code == 401
    events = await _events(db, "auth.login")
    assert len(events) == 1
    assert events[0].outcome == "failure"
    assert events[0].actor_id == user.id
    assert events[0].details == {"reason": "invalid_password"}


async def test_login_unknown_email_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Неизвестный email фиксируется без actor_id."""
    response = await _login(client, email="nobody@example.com")

    assert response.status_code == 401
    events = await _events(db, "auth.login")
    assert len(events) == 1
    assert events[0].outcome == "failure"
    assert events[0].email == "nobody@example.com"
    assert events[0].actor_id is None
    assert events[0].details == {"reason": "unknown_email"}


async def test_refresh_writes_success_and_failure(client: AsyncClient, db: AsyncSession) -> None:
    """Ротация фиксирует успех, повтор старого токена — failure."""
    await seed_user(db, password=PASSWORD)
    login = await _login(client)
    refresh_token = login.json()["refresh_token"]

    first = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    second = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})

    assert first.status_code == 200
    assert second.status_code == 401
    events = await _events(db, "auth.refresh")
    assert [event.outcome for event in events] == ["success", "failure"]
    assert events[1].details == {"reason": "invalid_or_expired"}


async def test_logout_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Logout фиксируется как успешное событие."""
    user = await seed_user(db, password=PASSWORD)
    login = await _login(client)
    body = login.json()

    response = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": body["refresh_token"]},
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )

    assert response.status_code == 200
    events = await _events(db, "auth.logout")
    assert len(events) == 1
    assert events[0].outcome == "success"
    assert events[0].actor_id == user.id


async def test_rbac_denial_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Отказ RBAC фиксируется с ролью и путём."""
    user = await seed_user(db, password=PASSWORD, role=UserRole.USER)

    response = await client.get("/api/v1/users", headers=auth_header(user))

    assert response.status_code == 403
    events = await _events(db, "authz.denied")
    assert len(events) == 1
    event = events[0]
    assert event.outcome == "failure"
    assert event.actor_id == user.id
    assert event.details == {
        "required_roles": ["admin"],
        "actual_role": "user",
        "method": "GET",
        "path": "/api/v1/users",
    }


async def test_admin_update_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Изменение роли/активности администратором фиксируется."""
    admin = await seed_user(db, email="admin@example.com", role=UserRole.ADMIN)
    target = await seed_user(db, email="target@example.com")

    response = await client.patch(
        f"/api/v1/users/{target.id}",
        json={"role": "auditor", "is_active": False},
        headers=auth_header(admin),
    )

    assert response.status_code == 200
    events = await _events(db, "admin.user_updated")
    assert len(events) == 1
    event = events[0]
    assert event.actor_id == admin.id
    assert event.target_user_id == target.id
    assert event.details == {
        "fields": ["role", "is_active"],
        "role": "auditor",
        "is_active": False,
    }


async def test_invalid_token_writes_audit(client: AsyncClient, db: AsyncSession) -> None:
    """Невалидный access-токен фиксируется в аудите."""
    response = await client.get(
        "/api/v1/users/me",
        headers={"Authorization": "Bearer not-a-jwt"},
    )

    assert response.status_code == 401
    events = await _events(db, "auth.token_rejected")
    assert len(events) == 1
    assert events[0].outcome == "failure"
    assert events[0].details == {"reason": "invalid_token"}


async def test_audit_does_not_store_secrets(client: AsyncClient, db: AsyncSession) -> None:
    """В аудите нет ни пароля, ни access/refresh-токена."""
    await seed_user(db, password=PASSWORD)
    login = await _login(client)
    body = login.json()

    events = await _events(db)
    dump = " ".join(
        str(getattr(event, column.name))
        for event in events
        for column in AuditLog.__table__.columns
    )

    assert PASSWORD not in dump
    assert body["access_token"] not in dump
    assert body["refresh_token"] not in dump


async def test_audit_event_is_logged(
    client: AsyncClient,
    db: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Событие дублируется в logger с action, но без секретов."""
    calls: list[tuple[str, dict[str, object]]] = []

    class _CaptureLogger:
        def info(self, event: str, **kwargs: object) -> None:
            calls.append((event, kwargs))

        def exception(self, event: str, **kwargs: object) -> None:
            calls.append((event, kwargs))

    monkeypatch.setattr(audit_service_module, "logger", _CaptureLogger())
    await seed_user(db, password=PASSWORD)

    response = await _login(client)

    assert response.status_code == 200
    assert len(calls) == 1
    event, fields = calls[0]
    assert event == "audit_event"
    assert fields["action"] == "auth.login"
    assert fields["outcome"] == "success"
    assert PASSWORD not in str(fields)
