"""Тесты DSR: экспорт данных и удаление собственного аккаунта."""

from __future__ import annotations

from typing import Any

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.item import Item
from app.models.refresh_token import RefreshToken
from app.models.user import User
from tests.utils import auth_header, seed_user

PASSWORD = "SuperSecret123!"


async def _login(client: AsyncClient, email: str) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": PASSWORD},
    )
    assert response.status_code == 200
    return response.json()


async def _audit_events(db: AsyncSession, event: str) -> list[AuditLog]:
    result = await db.execute(select(AuditLog).where(AuditLog.event == event))
    return list(result.scalars().all())


async def test_export_returns_user_and_items(client: AsyncClient, db: AsyncSession) -> None:
    """GET /users/me/export отдаёт профиль и items без пароля."""
    user = await seed_user(db, email="export@example.com", password=PASSWORD)
    created = await client.post(
        "/api/v1/items",
        json={"title": "Мой item", "description": "Описание"},
        headers=auth_header(user),
    )
    assert created.status_code == 201

    response = await client.get("/api/v1/users/me/export", headers=auth_header(user))

    assert response.status_code == 200
    body = response.json()
    assert body["user"]["email"] == "export@example.com"
    assert body["items"][0]["title"] == "Мой item"
    assert "hashed_password" not in body["user"]
    assert "password" not in body["user"]
    events = await _audit_events(db, "user.exported")
    assert len(events) == 1
    assert events[0].details == {"items": 1}


async def test_delete_requires_correct_password(client: AsyncClient, db: AsyncSession) -> None:
    """Неверный пароль не удаляет аккаунт и фиксируется в аудите."""
    user = await seed_user(db, email="delete-wrong@example.com", password=PASSWORD)

    response = await client.request(
        "DELETE",
        "/api/v1/users/me",
        json={"password": PASSWORD + "-wrong"},
        headers=auth_header(user),
    )

    assert response.status_code == 403
    assert await db.get(User, user.id) is not None
    events = await _audit_events(db, "user.deleted")
    assert len(events) == 1
    assert events[0].outcome == "failure"
    assert events[0].details == {"reason": "invalid_password"}


async def test_delete_account_cascades_and_anonymizes(
    client: AsyncClient, db: AsyncSession
) -> None:
    """DELETE /users/me удаляет items/refresh, анонимизирует аудит."""
    user = await seed_user(db, email="delete-ok@example.com", password=PASSWORD)
    user_id = user.id
    email = user.email

    item = await client.post(
        "/api/v1/items",
        json={"title": "Удалится"},
        headers=auth_header(user),
    )
    assert item.status_code == 201
    await _login(client, email)

    response = await client.request(
        "DELETE",
        "/api/v1/users/me",
        json={"password": PASSWORD},
        headers=auth_header(user),
    )

    assert response.status_code == 200
    user_row = await db.execute(select(User).where(User.id == user_id))
    assert user_row.scalar_one_or_none() is None
    items = (await db.execute(select(Item).where(Item.owner_id == user_id))).scalars().all()
    tokens = (
        (await db.execute(select(RefreshToken).where(RefreshToken.user_id == user_id)))
        .scalars()
        .all()
    )
    assert items == []
    assert tokens == []

    events = (await db.execute(select(AuditLog))).scalars().all()
    assert all(event.email is None for event in events)
    assert all(event.actor_id is None for event in events)
    assert all(event.target_user_id is None for event in events)
    deleted = [
        event for event in events if event.event == "user.deleted" and event.outcome == "success"
    ]
    assert len(deleted) == 1
    assert deleted[0].details == {"user_id": str(user_id), "self": True}

    # Старый access-токен больше не работает: пользователя нет.
    after = await client.get("/api/v1/users/me", headers=auth_header(user))
    assert after.status_code == 401
