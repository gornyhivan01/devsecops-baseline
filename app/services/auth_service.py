"""Сервис аутентификации: регистрация, вход, ротация refresh-токенов, выход.

Алгоритмические детали JWT и Argon2 вынесены в :mod:`app.core.security`; здесь —
оркестрация и работа с БД.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timezone
from functools import lru_cache

import jwt
from fastapi import Request
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.schemas.auth import RegisterRequest, TokenResponse
from app.services.audit_service import AuditService
from app.services.exceptions import (
    EmailAlreadyExistsError,
    InactiveUserError,
    InvalidCredentialsError,
)


def hash_refresh_token(token: str) -> str:
    """SHA-256 хеш refresh-токена для хранения в БД (необратим без токена)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _as_aware_utc(value: datetime) -> datetime:
    """Приводит datetime к timezone-aware UTC.

    SQLite хранит datetime без часового пояса, тогда как PostgreSQL (``timezone=True``)
    возвращает aware-значения. Нормализация делает сравнения корректными в обеих
    СУБД: наивные значения трактуются как UTC.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _expires_in() -> int:
    from app.core.config import get_settings

    return get_settings().access_token_expire_minutes * 60


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    """Хеш случайного пароля для выравнивания времени ответа.

    Нужен, чтобы для неизвестного email выполнялась такая же дорогая проверка
    Argon2id, как и для существующего пользователя с неверным паролем.
    Кэшируется: генерация нужна один раз на процесс. Значение не совпадает
    ни с одним паролем и не используется для аутентификации.
    """
    return hash_password(secrets.token_urlsafe(32))


def warm_up_auth_timing() -> None:
    """Готовит dummy-хеш заранее, чтобы первый запрос не выделялся по времени."""
    _dummy_password_hash()


class AuthService:
    """Бизнес-логика аутентификации поверх async-сессии."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.audit = AuditService(db)

    async def _get_user_by_email(self, email: str) -> User | None:
        result = await self.db.execute(select(User).where(User.email == email))
        return result.scalar_one_or_none()

    async def register(self, data: RegisterRequest, request: Request | None = None) -> User:
        if await self._get_user_by_email(data.email) is not None:
            await self.audit.record(
                "auth.register",
                "failure",
                email=data.email,
                request=request,
                details={"reason": "email_exists"},
            )
            raise EmailAlreadyExistsError("Email already registered")

        user = User(
            email=data.email,
            full_name=data.full_name,
            hashed_password=hash_password(data.password),
        )
        self.db.add(user)
        await self.db.commit()
        await self.db.refresh(user)
        await self.audit.record(
            "auth.register",
            "success",
            actor_id=user.id,
            target_user_id=user.id,
            email=user.email,
            request=request,
        )
        return user

    async def login(
        self, email: str, password: str, request: Request | None = None
    ) -> TokenResponse:
        user = await self._get_user_by_email(email)
        if user is None:
            # Выполняем проверку против dummy-хеша, чтобы время ответа для
            # неизвестного email не отличалось от неверного пароля.
            verify_password(password, _dummy_password_hash())
            await self.audit.record(
                "auth.login",
                "failure",
                email=email,
                request=request,
                details={"reason": "unknown_email"},
            )
            raise InvalidCredentialsError("Invalid email or password")
        if not verify_password(password, user.hashed_password):
            await self.audit.record(
                "auth.login",
                "failure",
                actor_id=user.id,
                target_user_id=user.id,
                email=user.email,
                request=request,
                details={"reason": "invalid_password"},
            )
            raise InvalidCredentialsError("Invalid email or password")
        if not user.is_active:
            await self.audit.record(
                "auth.login",
                "failure",
                actor_id=user.id,
                target_user_id=user.id,
                email=user.email,
                request=request,
                details={"reason": "inactive_user"},
            )
            raise InactiveUserError("User is inactive")

        response = await self._issue_pair(user)
        await self.audit.record(
            "auth.login",
            "success",
            actor_id=user.id,
            target_user_id=user.id,
            email=user.email,
            request=request,
        )
        return response

    async def change_password(
        self,
        user: User,
        current_password: str,
        new_password: str,
        request: Request | None = None,
    ) -> None:
        """Меняет пароль после проверки текущего и отзывает refresh-токены."""
        if not verify_password(current_password, user.hashed_password):
            await self.audit.record(
                "auth.password_changed",
                "failure",
                actor_id=user.id,
                target_user_id=user.id,
                email=user.email,
                request=request,
                details={"reason": "invalid_current_password"},
            )
            raise InvalidCredentialsError("Invalid current password")

        if current_password == new_password:
            await self.audit.record(
                "auth.password_changed",
                "failure",
                actor_id=user.id,
                target_user_id=user.id,
                email=user.email,
                request=request,
                details={"reason": "same_password"},
            )
            raise InvalidCredentialsError("New password must differ from current")

        now = datetime.now(timezone.utc)
        user.hashed_password = hash_password(new_password)
        result = await self.db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await self.db.commit()

        await self.audit.record(
            "auth.password_changed",
            "success",
            actor_id=user.id,
            target_user_id=user.id,
            email=user.email,
            request=request,
            details={"refresh_tokens_revoked": int(getattr(result, "rowcount", 0) or 0)},
        )

    async def _issue_pair(self, user: User) -> TokenResponse:
        access_token, _ = create_access_token(str(user.id), user.role)
        refresh_token, refresh_expires = create_refresh_token(str(user.id), user.role)
        claims = decode_token(refresh_token)

        record = RefreshToken(
            user_id=user.id,
            jti=claims["jti"],
            token_hash=hash_refresh_token(refresh_token),
            expires_at=refresh_expires,
        )
        self.db.add(record)
        await self.db.commit()

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="bearer",  # noqa: S106 — метка типа, не пароль
            expires_in=_expires_in(),
        )

    async def refresh(self, refresh_token: str, request: Request | None = None) -> TokenResponse:
        """Ротация refresh-токена: старый отзывается, выпускается новая пара."""
        try:
            claims = decode_token(refresh_token)
        except jwt.InvalidTokenError as exc:
            await self.audit.record(
                "auth.refresh",
                "failure",
                request=request,
                details={"reason": "invalid_token"},
            )
            raise InvalidCredentialsError("Invalid refresh token") from exc

        if claims.get("type") != "refresh":
            await self.audit.record(
                "auth.refresh",
                "failure",
                request=request,
                details={"reason": "wrong_token_type"},
            )
            raise InvalidCredentialsError("Token is not a refresh token")

        result = await self.db.execute(
            select(RefreshToken).where(RefreshToken.jti == claims["jti"])
        )
        record = result.scalar_one_or_none()

        now = datetime.now(timezone.utc)
        if (
            record is None
            or record.revoked_at is not None
            or record.token_hash != hash_refresh_token(refresh_token)
            or _as_aware_utc(record.expires_at) <= now
        ):
            await self.audit.record(
                "auth.refresh",
                "failure",
                actor_id=record.user_id if record is not None else None,
                target_user_id=record.user_id if record is not None else None,
                request=request,
                details={"reason": "invalid_or_expired"},
            )
            raise InvalidCredentialsError("Refresh token is invalid or expired")

        user = await self.db.get(User, record.user_id)
        if user is None or not user.is_active:
            await self.audit.record(
                "auth.refresh",
                "failure",
                actor_id=record.user_id,
                target_user_id=record.user_id,
                email=user.email if user is not None else None,
                request=request,
                details={"reason": "inactive_user"},
            )
            raise InactiveUserError("User is inactive")

        access_token, _ = create_access_token(str(user.id), user.role)
        new_refresh_token, new_refresh_expires = create_refresh_token(str(user.id), user.role)
        new_claims = decode_token(new_refresh_token)

        # Ротация: отзываем старый и связываем с новым для аудита повторного использования.
        record.revoked_at = now
        record.replaced_by_jti = new_claims["jti"]

        self.db.add(
            RefreshToken(
                user_id=user.id,
                jti=new_claims["jti"],
                token_hash=hash_refresh_token(new_refresh_token),
                expires_at=new_refresh_expires,
            )
        )
        await self.db.commit()
        await self.audit.record(
            "auth.refresh",
            "success",
            actor_id=user.id,
            target_user_id=user.id,
            email=user.email,
            request=request,
        )

        return TokenResponse(
            access_token=access_token,
            refresh_token=new_refresh_token,
            token_type="bearer",  # noqa: S106 — метка типа, не пароль
            expires_in=_expires_in(),
        )

    async def logout(self, refresh_token: str, request: Request | None = None) -> None:
        """Отзывает refresh-токен (идемпотентно)."""
        try:
            claims = decode_token(refresh_token)
        except jwt.InvalidTokenError:
            return

        if claims.get("type") != "refresh":
            return

        result = await self.db.execute(
            select(RefreshToken).where(RefreshToken.jti == claims["jti"])
        )
        record = result.scalar_one_or_none()
        if record is not None and record.revoked_at is None:
            record.revoked_at = datetime.now(timezone.utc)
            await self.db.commit()
            await self.audit.record(
                "auth.logout",
                "success",
                actor_id=record.user_id,
                target_user_id=record.user_id,
                request=request,
                details={"jti": claims["jti"]},
            )

    async def purge_expired_tokens(self, user_id: uuid.UUID) -> None:
        """Удаляет истёкшие записи refresh-токенов пользователя (гигиена БД)."""
        now = datetime.now(timezone.utc)
        await self.db.execute(
            delete(RefreshToken)
            .where(RefreshToken.user_id == user_id)
            .where(RefreshToken.expires_at <= now)
        )
        await self.db.commit()
