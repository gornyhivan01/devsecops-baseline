"""Сервис аудита: запись события в PostgreSQL и structlog."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.models.audit import AuditLog

logger = get_logger("app.audit")


def _client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


def _user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    value = request.headers.get("user-agent")
    return value[:512] if value else None


def _normalize_email(value: str | None) -> str | None:
    if not value:
        return None
    return value[:320]


class AuditService:
    """Пишет событие аудита и коммитит сессию.

    Вызывающий код должен закоммитить бизнес-изменения до вызова: ``record``
    выполняет собственный ``commit``. Ошибка записи аудита логируется, но не
    превращает успешный запрос в 500 и не скрывает основное исключение.
    """

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def record(
        self,
        event: str,
        outcome: str,
        *,
        actor_id: uuid.UUID | None = None,
        target_user_id: uuid.UUID | None = None,
        email: str | None = None,
        request: Request | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Сохраняет событие и дублирует его в лог приложения."""
        entry = AuditLog(
            event=event,
            outcome=outcome,
            actor_id=actor_id,
            target_user_id=target_user_id,
            email=_normalize_email(email),
            ip_address=_client_ip(request),
            user_agent=_user_agent(request),
            details=details,
        )
        self.db.add(entry)
        try:
            await self.db.commit()
        except SQLAlchemyError:
            await self.db.rollback()
            logger.exception("audit_write_failed", action=event, outcome=outcome)
            return

        # event — зарезервированное поле structlog, поэтому действие пишем в action.
        logger.info(
            "audit_event",
            action=event,
            outcome=outcome,
            actor_id=str(actor_id) if actor_id else None,
            target_user_id=str(target_user_id) if target_user_id else None,
            email=entry.email,
            ip_address=entry.ip_address,
        )
