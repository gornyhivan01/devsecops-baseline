"""Тесты смены пароля (A-07, вариант B)."""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from tests.utils import auth_header, seed_user

OLD_PASSWORD = "SuperSecret123!"
NEW_PASSWORD = "NewSuperSecret456!"
EMAIL = "user@example.com"


async def _login(client: AsyncClient, password: str = OLD_PASSWORD):
    return await client.post(
        "/api/v1/auth/login",
        json={"email": EMAIL, "password": password},
    )


async def _change(
    client: AsyncClient,
    access_token: str,
    current_password: str = OLD_PASSWORD,
    new_password: str = NEW_PASSWORD,
):
    return await client.post(
        "/api/v1/auth/password/change",
        json={"current_password": current_password, "new_password": new_password},
        headers={"Authorization": f"Bearer {access_token}"},
    )


async def _events(db: AsyncSession) -> list[AuditLog]:
    result = await db.execute(select(AuditLog).where(AuditLog.event == "auth.password_changed"))
    return list(result.scalars().all())


async def test_change_password_success(client: AsyncClient, db: AsyncSession) -> None:
    """Пароль меняется, старый не работает, refresh отозван."""
    await seed_user(db, password=OLD_PASSWORD)
    login = await _login(client)
    body = login.json()

    response = await _change(client, body["access_token"])

    assert response.status_code == 200
    assert response.json()["detail"] == "Password changed"
    assert (await _login(client, OLD_PASSWORD)).status_code == 401
    assert (await _login(client, NEW_PASSWORD)).status_code == 200
    old_refresh = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": body["refresh_token"]},
    )
    assert old_refresh.status_code == 401

    events = await _events(db)
    assert len(events) == 1
    assert events[0].outcome == "success"
    assert events[0].details["refresh_tokens_revoked"] >= 1


async def test_change_password_wrong_current(client: AsyncClient, db: AsyncSession) -> None:
    """Неверный текущий пароль не меняет пароль и пишется в аудит."""
    await seed_user(db, password=OLD_PASSWORD)
    login = await _login(client)

    response = await _change(
        client,
        login.json()["access_token"],
        current_password=OLD_PASSWORD + "-wrong",
    )

    assert response.status_code == 403
    assert (await _login(client, OLD_PASSWORD)).status_code == 200
    events = await _events(db)
    assert len(events) == 1
    assert events[0].outcome == "failure"
    assert events[0].details == {"reason": "invalid_current_password"}


async def test_change_password_rejects_common(client: AsyncClient, db: AsyncSession) -> None:
    """Распространённый новый пароль отклоняется валидацией."""
    await seed_user(db, password=OLD_PASSWORD)
    login = await _login(client)

    response = await _change(
        client,
        login.json()["access_token"],
        new_password="qwerty123456",
    )

    assert response.status_code == 422
    assert (await _login(client, OLD_PASSWORD)).status_code == 200
    assert await _events(db) == []


async def test_change_password_rejects_same(client: AsyncClient, db: AsyncSession) -> None:
    """Новый пароль не может совпадать с текущим."""
    await seed_user(db, password=OLD_PASSWORD)
    login = await _login(client)

    response = await _change(
        client,
        login.json()["access_token"],
        current_password=OLD_PASSWORD,
        new_password=OLD_PASSWORD,
    )

    assert response.status_code == 422


async def test_change_password_rejects_short(client: AsyncClient, db: AsyncSession) -> None:
    """Новый пароль короче 12 символов отклоняется."""
    await seed_user(db, password=OLD_PASSWORD)
    login = await _login(client)

    response = await _change(
        client,
        login.json()["access_token"],
        new_password="short",
    )

    assert response.status_code == 422


async def test_change_password_requires_auth(client: AsyncClient) -> None:
    """Без access-токена смена пароля недоступна."""
    response = await client.post(
        "/api/v1/auth/password/change",
        json={"current_password": OLD_PASSWORD, "new_password": NEW_PASSWORD},
    )

    assert response.status_code == 401


async def test_old_access_token_remains_until_ttl(client: AsyncClient, db: AsyncSession) -> None:
    """Access-токен после смены пароля живёт до истечения TTL (документировано)."""
    user = await seed_user(db, password=OLD_PASSWORD)
    headers = auth_header(user)

    response = await _change(client, headers["Authorization"].removeprefix("Bearer "))

    assert response.status_code == 200
    assert (await client.get("/api/v1/users/me", headers=headers)).status_code == 200
