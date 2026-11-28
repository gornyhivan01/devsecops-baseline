"""Проверка пароля по набору распространённых паролей.

Источник (MIT License) — SecLists:
- ``10k-most-common.txt`` — первые 3000 значений;
- ``100k-most-used-passwords-NCSC.txt`` — все значения длиной не менее 12.

Файл нормализован в нижний регистр и дедуплицирован. Подробности и ссылки —
в ``app/core/data/README.md``.
"""

from __future__ import annotations

from pathlib import Path

_DATA_FILE = Path(__file__).with_name("data") / "common_passwords.txt"

COMMON_PASSWORDS: frozenset[str] = frozenset(
    line.strip().casefold()
    for line in _DATA_FILE.read_text(encoding="utf-8").splitlines()
    if line.strip()
)


def is_common_password(password: str) -> bool:
    """Возвращает ``True``, если пароль входит в набор распространённых."""
    return password.casefold() in COMMON_PASSWORDS
