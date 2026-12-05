# Handover

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline |
| Версия | 0.1.0 |
| Дата | 2026-11-28 |
| Репозиторий | <https://github.com/gornyhivan01/devsecops-baseline> |
| Владелец | `@gornyhivan01` |
| Code owner / reviewer | `@reSSSno` |

## 1. Что передаётся

| Артефакт | Где |
|---|---|
| Исходный код | `main` |
| Образ | `ghcr.io/gornyhivan01/devsecops-baseline:v0.1.0` (после tag) |
| CI | `.github/workflows/ci.yml` |
| Security pipeline | `.github/workflows/security.yml` |
| Reusable pipeline | `gornyhivan01/devsecops-workflows@v1.0.1` |
| Демонстрация вызова | `.github/workflows/reusable-scan.yml` |
| Release/supply chain | `.github/workflows/release.yml` |
| Retention | `.github/workflows/retention.yml` + `app/management/retention.py` |
| Документация | `docs/` (архитектура, угрозы, ASVS, WSTG, data policy, риски, решения) |
| Демо | `docs/demo-script.md` и `docs/demo-*.md` |
| Презентация | `docs/presentation.md` |

## 2. Обязательные настройки GitHub

| Настройка | Значение |
|---|---|
| Ruleset `protect-main` | PR-only, status checks `ruff`, `mypy`, `pytest`, `integration`, `scan` |
| Required approvals | **1** (сейчас 0 по ADR-010 — переключить перед handover) |
| Code Owners review | включить (CODEOWNERS) |
| Linear history | включить, force-push/delete запрещены |
| Visibility | **public до сдачи**, затем **private** (C.10; ADR-019) |
| Secrets | `RETENTION_DATABASE_URL`, `RETENTION_SECRET_KEY` — только для staging |
| GHCR package | private по умолчанию; public — только для внешней демонстрации |
| Security advisories | включены |

> `approvals=1` важно: автор PR не может одобрить свой PR. Если `@reSSSno`
> недоступен, правило заблокирует изменения. Альтернатива — оставить `0` с
> задокументированным исключением ADR-010, но это слабее для handover.
>
> `private` важно для формального C.10. До сдачи репозиторий остаётся public
> для проверки и демонстрации (ADR-019), затем переключается в private.
> Публичный portfolio-пример после сдачи делается отдельным санитизированным
> зеркалом, а не за счёт канонического репозитория.

## 3. Runbook

### Локальный запуск

```bash
cp .env.example .env                 # SECRET_KEY >= 32
docker compose up -d postgres
uv sync
uv run alembic upgrade head
uv run uvicorn app.main:app --reload
```

### Тесты и качество

```bash
uv run pytest
uv run ruff check .
uv run black --check .
uv run mypy app
```

### Retention

```bash
# локально, внутри app-контейнера
docker compose exec app python -m app.management.retention

# staging
# Actions → Retention → Run workflow
```

### Release

```bash
git tag v0.1.0
git push origin v0.1.0
# Actions → Release → publish
```

Проверка подписи и provenance — в [supply-chain.md](supply-chain.md).

### Откат

1. Взять предыдущий digest/тег из GHCR.
2. Развернуть его вместо текущего.
3. Проверить `/health/ready` и smoke-сценарий.

## 4. Секреты

| Имя | Где | Значение |
|---|---|---|
| `SECRET_KEY` | `.env` / GitHub secret | JWT-подпись, ≥32 |
| `DATABASE_URL` | `.env` / compose | PostgreSQL DSN |
| `RETENTION_DATABASE_URL` | GitHub secret | DSN для retention job |
| `RETENTION_SECRET_KEY` | GitHub secret | random ≥32 только для Settings |
| `GITHUB_TOKEN` | автоматически | GHCR/CI, не PAT |

Секреты не коммитятся; `.env` в `.gitignore`; Gitleaks проверяет историю.

## 5. Известные ограничения

- password reset не реализован (A-07, принят до 2026-12-31);
- нет MFA; нет inactivity timeout; нет lockout сверх rate limit;
- access-токен после смены пароля живёт до 15 минут;
- `/metrics` публичен до этапа 5;
- 53 HIGH в Debian 13 под waiver до 2027-02-28;
- actions закреплены по SHA, Docker-образы — по digest; обновления через
  Dependabot;
- нет SIEM/алертов и внешнего сбора логов (R-13/D-02);
- release workflow требует первого прогона на теге;
- reusable workflow вынесен в `devsecops-workflows@v1.0.1`; `uses:` и
  `workflow-ref` закреплены на одном commit SHA и проверяются
  `security/check_reusable_ref.py`; поддержка monorepo и других стеков — вне
  scope.

## 6. Чек-лист приёмки

- [ ] `main` зелёный: `ruff`, `mypy`, `pytest`, `integration`, `scan`.
- [ ] Ruleset: все 5 checks обязательны; `approvals=1`; Code Owners.
- [x] Visibility **public до сдачи** (ADR-019).
- [x] `SECURITY.md` и `CONTRIBUTORS.md` на месте.
- [ ] `v0.1.0` опубликован, `cosign verify` и `gh attestation verify` проходят.
- [ ] GHCR pull работает (private — с авторизацией; public — только по решению).
- [ ] Retention secrets настроены или cron на хосте.
- [x] Демо проверены, `docs/demo-script.md` актуален.
- [x] Презентация `docs/presentation.md` готова.
- [ ] После сдачи visibility переключена в **private** (C.10, ADR-019), публичное зеркало — отдельно.
- [ ] Остаточные риски и gap A-07 приняты владельцем.

## 7. Контакты

- `@gornyhivan01` — maintainer.
- `@reSSSno` — code owner / reviewer.
- Уязвимости — через GitHub Security Advisories, не публичный issue.
