"""Тесты retention: очистка refresh-токенов и audit-логов."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.refresh_token import RefreshToken
from app.services.retention_service import RetentionService
from tests.utils import seed_user

NOW = datetime.now(timezone.utc)


async def test_purge_expired_refresh_tokens(db: AsyncSession) -> None:
    """Удаляются только токены, истёкшие более 7 дней назад."""
    user = await seed_user(db)
    old = RefreshToken(
        user_id=user.id,
        jti="old-jti",
        token_hash="a" * 64,
        expires_at=NOW - timedelta(days=8),
    )
    fresh = RefreshToken(
        user_id=user.id,
        jti="fresh-jti",
        token_hash="b" * 64,
        expires_at=NOW + timedelta(days=1),
    )
    db.add_all([old, fresh])
    await db.commit()

    removed = await RetentionService(db).purge_refresh_tokens(now=NOW)

    assert removed == 1
    remaining = (await db.execute(select(RefreshToken))).scalars().all()
    assert [token.jti for token in remaining] == ["fresh-jti"]


async def test_purge_old_audit_logs(db: AsyncSession) -> None:
    """Удаляются audit-события старше 180 дней."""
    old = AuditLog(
        event="old.event",
        outcome="success",
        created_at=NOW - timedelta(days=181),
    )
    fresh = AuditLog(
        event="fresh.event",
        outcome="success",
        created_at=NOW - timedelta(days=10),
    )
    db.add_all([old, fresh])
    await db.commit()

    removed = await RetentionService(db).purge_audit_logs(now=NOW)

    assert removed == 1
    remaining = (await db.execute(select(AuditLog))).scalars().all()
    assert [event.event for event in remaining] == ["fresh.event"]


async def test_run_all_returns_counts(db: AsyncSession) -> None:
    """run_all выполняет обе очистки и возвращает статистику."""
    user = await seed_user(db)
    db.add(
        RefreshToken(
            user_id=user.id,
            jti="old-run",
            token_hash="c" * 64,
            expires_at=NOW - timedelta(days=30),
        )
    )
    db.add(
        AuditLog(
            event="old.run",
            outcome="success",
            created_at=NOW - timedelta(days=200),
        )
    )
    await db.commit()

    result = await RetentionService(db).run_all(now=NOW)

    assert result == {"refresh_tokens": 1, "audit_logs": 1}
