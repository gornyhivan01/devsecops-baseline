# Сценарий демонстрации (15–20 минут)

Для защиты проекта. Все демо — на синтетических данных, реальные секреты не
используются.

Подробные пошаговые сценарии с командами, ожидаемым выводом и fallback-планом —
в [defense-scenarios.md](defense-scenarios.md).

| Минуты | Блок | Демо |
|---|---|---|
| 0–2 | Введение | архитектура, этапы 1–4, security pipeline |
| 2–5 | Утечка секрета | [demo-secret-leak.md](demo-secret-leak.md) |
| 5–8 | Уязвимая зависимость | [demo-sca.md](demo-sca.md) |
| 8–11 | SAST | [demo-sast.md](demo-sast.md) |
| 11–15 | Waiver | [demo-waiver.md](demo-waiver.md) |
| 15–18 | Артефакты | SBOM, Trivy, audit_log, ASVS/риски |
| 18–20 | Вопросы | ограничения, handover |

## Подготовка

```bash
docker compose up -d postgres
uv sync
uv run alembic upgrade head
```

Нужны Docker, `uv`, образ `ghcr.io/gitleaks/gitleaks:v8.30.1`.

## Порядок

1. **Secret leak** — показать finding Gitleaks, удалить файл, показать
   `no leaks found`.
2. **SCA** — `requests==2.19.1` → 19 уязвимостей; обновить → clean.
3. **SAST** — `subprocess(..., shell=True)` → B602 Medium; исправить на список
   аргументов → gate зелёный.
4. **Waiver** — fake HIGH → gate fail; waiver с owner/expiry → pass;
   просроченный → fail.
5. **Артефакты** — открыть job `scan`, скачать `security-reports-*`, показать
   SBOM и `audit_log`.

## Ключевые тезисы

- gate fail-closed: без waiver находка блокирует merge;
- waiver имеет owner и срок, просроченный ломает сборку;
- severity-политика: Medium/High блокируют, Low — только отчёт;
- аудит и retention работают в БД;
- остаточные риски — в `docs/risk-register.md`.

## Очистка

```bash
docker compose stop postgres
rm -rf /tmp/demo-*
```
