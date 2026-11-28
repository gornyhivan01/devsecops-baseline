"""CLI retention: ``python -m app.management.retention``.

Запускается по cron/GitHub Actions с ``DATABASE_URL`` и ``SECRET_KEY``.
Удаляет refresh-токены (expiry + 7 дней) и audit-логи (180 дней).
"""

from __future__ import annotations

import asyncio

from app.core.logging import get_logger
from app.db.session import get_session_factory
from app.services.retention_service import RetentionService


async def main() -> dict[str, int]:
    """Выполняет очистку и возвращает статистику."""
    factory = get_session_factory()
    async with factory() as db:
        result = await RetentionService(db).run_all()

    get_logger("app.retention").info("retention_completed", **result)
    return result


if __name__ == "__main__":
    print(asyncio.run(main()))
