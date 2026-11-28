"""Retention cleanup: refresh-токены и audit-логи.

Политика: refresh-токены хранятся до expiry + 7 дней, audit_log — 180 дней.
Application-логи живут во внешнем сборщике и здесь не удаляются.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.refresh_token import RefreshToken

REFRESH_TOKEN_RETENTION = timedelta(days=7)
AUDIT_LOG_RETENTION = timedelta(days=180)


class RetentionService:
    """Удаляет данные, срок хранения которых истёк."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def purge_refresh_tokens(self, now: datetime | None = None) -> int:
        """Удаляет refresh-токены, истёкшие более 7 дней назад."""
        cutoff = (now or datetime.now(timezone.utc)) - REFRESH_TOKEN_RETENTION
        result = await self.db.execute(
            delete(RefreshToken).where(RefreshToken.expires_at <= cutoff)
        )
        await self.db.commit()
        return int(getattr(result, "rowcount", 0) or 0)

    async def purge_audit_logs(self, now: datetime | None = None) -> int:
        """Удаляет audit-события старше 180 дней."""
        cutoff = (now or datetime.now(timezone.utc)) - AUDIT_LOG_RETENTION
        result = await self.db.execute(delete(AuditLog).where(AuditLog.created_at < cutoff))
        await self.db.commit()
        return int(getattr(result, "rowcount", 0) or 0)

    async def run_all(self, now: datetime | None = None) -> dict[str, int]:
        """Выполняет обе очистки и возвращает количество удалённых записей."""
        return {
            "refresh_tokens": await self.purge_refresh_tokens(now),
            "audit_logs": await self.purge_audit_logs(now),
        }
