"""Тесты набора распространённых паролей."""

from __future__ import annotations

from app.core.common_passwords import COMMON_PASSWORDS, is_common_password


def test_blocklist_contains_at_least_top_3000() -> None:
    """Набор покрывает минимум top-3000 и длинные пароли из NCSC."""
    assert len(COMMON_PASSWORDS) >= 3000


def test_common_password_is_case_insensitive() -> None:
    """Проверка не зависит от регистра."""
    assert is_common_password("Qwerty123456")


def test_unique_password_is_not_common() -> None:
    """Уникальный пароль не входит в набор."""
    assert not is_common_password("u7Vq!2mZ#pL9xR4t")
