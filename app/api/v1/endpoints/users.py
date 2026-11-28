"""Эндпоинты пользователей и администрирования (RBAC).

Покрытие OWASP Top 10 2025 — **A01 Broken Access Control**:
- ``GET /users`` и ``PATCH /users/{id}`` доступны только администраторам;
- пользователь может менять исключительно собственный профиль.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Request, status
from sqlalchemy import or_, select, update

from app.api.deps import CurrentUser, DbSession, require_roles
from app.api.responses import FORBIDDEN, NOT_FOUND, UNAUTHORIZED, VALIDATION, merge
from app.core.security import verify_password
from app.models.audit import AuditLog
from app.models.item import Item
from app.models.user import User, UserRole
from app.schemas.common import Message
from app.schemas.item import ItemRead
from app.schemas.user import DeleteAccountRequest, UserExport, UserRead, UserUpdate
from app.services.audit_service import AuditService

router = APIRouter()

CurrentAdmin = Depends(require_roles(UserRole.ADMIN))

UserId = Annotated[
    uuid.UUID,
    Path(description="UUID пользователя", examples=["00000000-0000-0000-0000-000000000001"]),
]


@router.get(
    "/me",
    response_model=UserRead,
    summary="Текущий пользователь",
    responses=merge(UNAUTHORIZED),
)
async def read_me(current_user: CurrentUser) -> UserRead:
    """Возвращает профиль пользователя, определённого по access-токену."""
    return UserRead.model_validate(current_user)


@router.patch(
    "/me",
    response_model=UserRead,
    summary="Обновление собственного профиля",
    description="Обновляет только ``full_name``; поле ``role`` игнорируется (RBAC).",
    responses=merge(UNAUTHORIZED, VALIDATION),
)
async def update_me(
    data: UserUpdate,
    db: DbSession,
    current_user: CurrentUser,
    request: Request,
) -> UserRead:
    """Пользователь меняет только собственные данные; роль менять нельзя."""
    changed: list[str] = []
    if data.full_name is not None:
        current_user.full_name = data.full_name
        changed.append("full_name")
    await db.commit()
    await db.refresh(current_user)
    if changed:
        await AuditService(db).record(
            "user.profile_updated",
            "success",
            actor_id=current_user.id,
            target_user_id=current_user.id,
            email=current_user.email,
            request=request,
            details={"fields": changed},
        )
    return UserRead.model_validate(current_user)


@router.get(
    "/me/export",
    response_model=UserExport,
    summary="Экспорт своих данных (DSR)",
    description="""Возвращает профиль и все items пользователя в JSON.

Ручка поддерживает право на доступ и переносимость данных (GDPR Art. 15/20).
Факт экспорта фиксируется в аудите.
""",
    responses=merge(UNAUTHORIZED),
)
async def export_me(
    db: DbSession,
    current_user: CurrentUser,
    request: Request,
) -> UserExport:
    """Экспортирует профиль и items текущего пользователя."""
    result = await db.execute(
        select(Item).where(Item.owner_id == current_user.id).order_by(Item.created_at)
    )
    items = [ItemRead.model_validate(item) for item in result.scalars().all()]
    exported_at = datetime.now(timezone.utc)

    await AuditService(db).record(
        "user.exported",
        "success",
        actor_id=current_user.id,
        target_user_id=current_user.id,
        email=current_user.email,
        request=request,
        details={"items": len(items)},
    )

    return UserExport(
        user=UserRead.model_validate(current_user),
        items=items,
        exported_at=exported_at,
    )


@router.delete(
    "/me",
    response_model=Message,
    summary="Удалить свой аккаунт",
    description="""Удаляет аккаунт, все items и refresh-токены.

Для подтверждения требуется текущий пароль. Audit-записи, связанные с
пользователем, анонимизируются: email и ссылки на пользователя обнуляются,
события сохраняются для безопасности.
""",
    responses=merge(UNAUTHORIZED, FORBIDDEN, VALIDATION),
)
async def delete_me(
    data: Annotated[DeleteAccountRequest, Body(description="Подтверждение паролем")],
    db: DbSession,
    current_user: CurrentUser,
    request: Request,
) -> Message:
    """Удаляет собственный аккаунт после повторной проверки пароля."""
    if not verify_password(data.password, current_user.hashed_password):
        await AuditService(db).record(
            "user.deleted",
            "failure",
            actor_id=current_user.id,
            target_user_id=current_user.id,
            email=current_user.email,
            request=request,
            details={"reason": "invalid_password"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid password",
        )

    user_id = current_user.id
    email = current_user.email

    # Анонимизируем аудит до удаления: FK и email не должны указывать на PII.
    await db.execute(
        update(AuditLog)
        .where(
            or_(
                AuditLog.actor_id == user_id,
                AuditLog.target_user_id == user_id,
                AuditLog.email == email,
            )
        )
        .values(email=None, actor_id=None, target_user_id=None)
    )

    await db.delete(current_user)
    await db.commit()

    await AuditService(db).record(
        "user.deleted",
        "success",
        request=request,
        details={"user_id": str(user_id), "self": True},
    )
    return Message(detail="Account deleted")


@router.get(
    "",
    response_model=list[UserRead],
    summary="Список пользователей (admin)",
    responses=merge(UNAUTHORIZED, FORBIDDEN),
)
async def list_users(db: DbSession, _: User = CurrentAdmin) -> list[UserRead]:
    """Возвращает всех пользователей; доступно только администратору."""
    result = await db.execute(select(User).order_by(User.created_at))
    return [UserRead.model_validate(user) for user in result.scalars().all()]


@router.patch(
    "/{user_id}",
    response_model=UserRead,
    summary="Управление пользователем (admin)",
    description="Администратор может менять ``full_name``, ``role`` и ``is_active``.",
    responses=merge(UNAUTHORIZED, FORBIDDEN, NOT_FOUND, VALIDATION),
)
async def update_user(
    user_id: UserId,
    data: UserUpdate,
    db: DbSession,
    request: Request,
    current_admin: User = CurrentAdmin,
) -> UserRead:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    changed: list[str] = []
    if data.full_name is not None:
        user.full_name = data.full_name
        changed.append("full_name")
    if data.role is not None:
        user.role = data.role.value
        changed.append("role")
    if data.is_active is not None:
        user.is_active = data.is_active
        changed.append("is_active")

    await db.commit()
    await db.refresh(user)
    if changed:
        details: dict[str, object] = {"fields": changed}
        if data.role is not None:
            details["role"] = data.role.value
        if data.is_active is not None:
            details["is_active"] = data.is_active
        await AuditService(db).record(
            "admin.user_updated",
            "success",
            actor_id=current_admin.id,
            target_user_id=user.id,
            email=user.email,
            request=request,
            details=details,
        )
    return UserRead.model_validate(user)
