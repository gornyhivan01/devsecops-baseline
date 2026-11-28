# Демо: уязвимая зависимость (SCA)

**Цель.** Показать, что pip-audit блокирует PR с уязвимой зависимостью.

**Время:** ~3 минуты.

## До исправления

```bash
printf 'requests==2.19.1\n' > /tmp/demo-requirements.txt
uvx pip-audit==2.9.0 -r /tmp/demo-requirements.txt
```

**Фактический результат (2026-11-28):**

```text
Found 19 known vulnerabilities in 3 packages
requests 2.19.1  PYSEC-2018-28   2.20.0
requests 2.19.1  PYSEC-2023-74   2.31.0
requests 2.19.1  PYSEC-2026-1873 2.32.0
requests 2.19.1  PYSEC-2026-1872 2.32.4
exit: 1
```

## Исправление

```bash
printf 'requests>=2.32,<3\n' > /tmp/demo-requirements.txt
uvx pip-audit==2.9.0 -r /tmp/demo-requirements.txt
```

**Фактический результат после:**

```text
No known vulnerabilities found
exit: 0
```

## В PR

1. Ветка `demo/sca`, добавить `requests==2.19.1` в `pyproject.toml`,
   выполнить `uv lock`.
2. Job `scan` (pip-audit) падает; merge заблокирован.
3. Обновить зависимость (`uv add "requests>=2.32,<3"` или `uv lock
   --upgrade-package requests`), запушить — `scan` зелёный.

## Очистка

```bash
rm /tmp/demo-requirements.txt
```

**Вывод.** SCA проверяет реальный lock-файл, а не только прямые зависимости;
уязвимость блокирует merge до обновления.
