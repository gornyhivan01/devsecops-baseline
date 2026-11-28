# DevSecOps Baseline — эталонный FastAPI-сервис

[![CI](https://github.com/gornyhivan01/devsecops-baseline/actions/workflows/ci.yml/badge.svg)](https://github.com/gornyhivan01/devsecops-baseline/actions/workflows/ci.yml)

Эталонный репозиторий, демонстрирующий полный путь безопасной поставки
Python-сервиса: от коммита до продакшена. Выполнены **Этапы 1–4** —
безопасный FastAPI-сервис (OWASP Top 10 2025), воспроизводимый Docker-образ, CI
и security pipeline (SAST/SCA/SBOM). Этапы 5–6 закрыты частично: публикация в
GHCR, Cosign keyless, build provenance и SBOM attestation, reusable workflow в
[`devsecops-workflows`](https://github.com/gornyhivan01/devsecops-workflows);
staging, smoke-тесты и откат — следующий шаг. Детали — в разделе
[«План этапов»](#план-этапов).

> SIEM/алерты и RS256/keyless JWT пока не входят в поставку; ограничения
> зафиксированы в [`docs/risk-register.md`](docs/risk-register.md) и
> [`docs/handover.md`](docs/handover.md).

## Архитектура

**Стек.** Python 3.12, FastAPI, async SQLAlchemy 2.0 (драйвер `asyncpg`),
PostgreSQL 16, Alembic, Pydantic v2, PyJWT (HS256), Argon2id, structlog, slowapi,
prometheus-fastapi-instrumentator, `fastapi-offline` (ассеты Swagger UI локально).

**Слои и путь запроса.** Запрос проходит middleware сверху вниз, затем эндпоинт,
бизнес-логику и слой доступа к данным:

```
Клиент
  │
  ├─ CORS                     # явный allow-лист origin'ов
  ├─ SecurityHeaders          # самый внешний слой: заголовки на все ответы
  ├─ RateLimit (slowapi)
  │
  ├─ API v1 (app/api/v1/endpoints)   # валидация Pydantic, коды ответов
  │    └─ deps.py                    # сессия БД, текущий пользователь, require_roles
  ├─ Services (app/services)         # бизнес-логика, не знает про HTTP
  ├─ Models / Schemas                # ORM-модели и Pydantic-контракты
  └─ DB (app/db)                     # async engine, sessionmaker, Base
        │
        └─ PostgreSQL 16
```

`api` зависит от `services`, но не наоборот; `services` не знает про HTTP. Логика
аутентификации вынесена в `app/services/auth_service.py`; CRUD-эндпоинты
`users`/`items` в текущей версии работают с сессией SQLAlchemy напрямую —
осознанный компромисс для простого CRUD. При усложнении логику выносят в
`services`.

**Модели данных.**

| Таблица | Ключевые поля | Назначение |
|---|---|---|
| `users` | `id` (UUID), `email` (unique), `full_name`, `hashed_password`, `role`, `is_active`, `created_at`, `updated_at` | пользователи и их роли (`admin` / `user` / `auditor`) |
| `items` | `id` (UUID), `owner_id` → `users.id` (`ON DELETE CASCADE`), `title`, `description`, `created_at`, `updated_at` | пользовательский ресурс с контролем владения |
| `refresh_tokens` | `id`, `user_id` → `users.id` (`ON DELETE CASCADE`), `jti`, `token_hash` (SHA-256), `expires_at`, `revoked_at`, `replaced_by_jti` | refresh-сессии с ротацией и отзывом |
| `audit_log` | `event`, `outcome`, `actor_id`, `target_user_id`, `email`, `ip_address`, `user_agent`, `details` | аудит auth/authz/admin-событий |

**Аутентификация и авторизация.**

- Access-токен — JWT (HS256), TTL 15 минут, содержит `iss`/`aud`.
- Refresh-токен — TTL 7 дней; в БД хранится только SHA-256 хеш, при обновлении
  старый отзывается (ротация), при `logout` — явный отзыв.
- RBAC — зависимость `require_roles(...)` ограничивает эндпоинт по ролям,
  объектный уровень контролируется владением; чужой объект возвращает **404**
  (анти-энумерация, OWASP A01).
- Аудит — `audit_log` + structlog: регистрация, вход, refresh, logout, отказы
  RBAC и изменения пользователя администратором; пароли и токены не пишутся.
- Пароль при регистрации проверяется по blocklist из 4259 распространённых
  значений (SecLists); короткие и частые пароли отклоняются.
- Смена пароля — `POST /auth/password/change` (текущий + новый, blocklist,
  отзыв refresh-токенов); забытый reset — принятый gap A-07.
- DSR — `GET /users/me/export` (профиль + items) и `DELETE /users/me`
  (подтверждение паролем, каскадное удаление, анонимизация аудита).

**Конфигурация и наблюдаемость.**

- Настройки — `pydantic-settings` (`app/core/config.py`), обязательный
  `SECRET_KEY ≥ 32` символа, кэш через `lru_cache`.
- Логи — structlog (JSON в проде) с ред-акцией чувствительных полей.
- Метрики — стандартные HTTP на `/metrics`; health — `/health/live` и
  `/health/ready`.
- Документация (`/docs`, `/openapi.json`) включается вне `production`.

## План этапов

Проект строится поэтапно: от безопасного сервиса до подписанной поставки.
Нумерация этапов 4 и 6 соответствует ссылкам в
[`docs/owasp-top10.md`](docs/owasp-top10.md).

| Этап | Содержание | Результат | Статус |
|---|---|---|---|
| **1. Сервис** | FastAPI + async SQLAlchemy 2.0 + PostgreSQL, JWT/refresh, RBAC, rate limiting, security-заголовки, структурированные логи, стандартные HTTP-метрики, OWASP Top 10, unit- и интеграционные тесты | Безопасный фундамент приложения | ✅ выполнен |
| **2. Контейнеризация** | multi-stage `Dockerfile`, запуск от non-root, `HEALTHCHECK`, `.dockerignore`, compose «app + postgres» | Воспроизводимый образ сервиса | ✅ выполнен |
| **3. CI** | GitHub Actions: `ruff`, `black`, `mypy`, unit-тесты с покрытием и интеграционные тесты с сервисным PostgreSQL, кэш `uv` | Автоматические проверки на каждый PR | ✅ выполнен |
| **4. SCA/SAST/SBOM** | `security.yml`: Bandit, Semgrep, pip-audit, Checkov, Gitleaks, Trivy, Syft SBOM, release gate с waivers | Уязвимости и секреты блокируют merge; неустранимые — под waiver с owner и expiry | ✅ выполнен |
| **5. CD** | публикация образа в GHCR, staging, `alembic upgrade head`, smoke-тесты, ограничение `/metrics`, откат | Воспроизводимый деплой | 🟨 частично: GHCR publish; staging/smoke/rollback — далее |
| **6. Supply chain** | pinned actions/digests, Cosign keyless, build provenance/SLSA attestation, SBOM attestation, проверка подписи, RS256/keyless JWT | Подписанная и проверяемая поставка | 🟨 частично: pinning + cosign + provenance/SBOM в `release.yml`; проверка после tag; RS256 — далее |

**Принцип порядка:** сначала артефакт (2), затем автоматические ворота качества (3),
сканирование (4), доставка (5) и подпись того, что доставляем (6).

**Метрики.** Сервис отдаёт стандартные HTTP-метрики (запросы, латентность,
in-flight, размер ответа) и не содержит бизнес-метрик. Ограничение доступа к
`/metrics` (внутренняя сеть, отдельный порт, auth/mTLS) — на этапе 5.

## Разработка и CI

Пайплайн — [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Задачи
выполняются параллельно и не зависят друг от друга.

Отдельный workflow [`security.yml`](.github/workflows/security.yml) выполняет
SAST/SCA/IaC/secret scanning, Trivy, SBOM и release gate с waivers; описание —
в [README-SECURITY.md](README-SECURITY.md).

### Когда запускается

| Действие | Запуск CI |
|---|---|
| push в `main` | ✅ |
| любой коммит в открытый Pull Request | ✅ |
| push в ветку **без** открытого PR | ❌ не запускается |
| вручную: `Actions → CI → Run workflow` | ✅ (`workflow_dispatch`) |

Практическое следствие: **сначала push ветки, сразу за ним — Pull Request**, тогда
каждый следующий коммит в ветку проверяется автоматически до самого мержа.

### Задачи

| Задача | Что проверяет | Локально |
|---|---|---|
| `ruff` | линтер и форматирование | `uv run ruff check . && uv run black --check .` |
| `mypy` | типы, строгий режим | `uv run mypy app` |
| `pytest` | юнит-тесты и покрытие (порог 75%) | `uv run pytest -m "not integration" --cov=app` |
| `integration` | миграции Alembic и диалектные особенности на PostgreSQL 16 | `docker compose up -d postgres`<br>`INTEGRATION_DATABASE_URL=postgresql+asyncpg://app:app@localhost:5432/app uv run pytest -m integration` |

Все четыре задачи настраиваются в ruleset ветки как обязательные статус-чеки для
мержа в `main`. Отчёт о покрытии выгружается артефактом `coverage-xml`.

### Порядок работы

```bash
git switch -c feature/<краткое-имя>     # или fix/…, docs/…, ci/…
# … изменения …

uv run ruff check . && uv run black --check . && uv run mypy app && uv run pytest

git push -u origin feature/<краткое-имя>
# → открыть Pull Request → ревью → Squash and merge
```

- Ветка `main` защищена: прямые push запрещены, изменения — только через Pull Request.
- Слияние — **Squash and merge**, история линейная (без merge-коммитов).
- Ветка после мержа удаляется.
- Префиксы коммитов: `feat:`, `fix:`, `refactor:`, `docs:`, `ci:`, `test:`, `chore:`.
- Шаблон Pull Request ([`.github/pull_request_template.md`](.github/pull_request_template.md))
  подставляется автоматически и содержит чек-лист проверок.

## Совместная работа

Репозиторий публичный: читать и форкать может любой, права на запись выдаются
приглашением.

**Приглашение:** `Settings → Collaborators and teams → Add people` → GitHub-логин
или e-mail → роль → приглашённый принимает (приглашение действует 7 дней).

| Роль | Возможности | Кому |
|---|---|---|
| Read | чтение, клонирование, PR из форка | наблюдатель, проверяющий |
| Triage | + управление issues/PR без доступа к коду | ведущий задач |
| Write | + push веток и merge PR | разработчик |
| Maintain | + настройки репозитория (без управления участниками) | старший разработчик |
| Admin | полный доступ: секреты, Actions, правила ветки, удаление репозитория | администратор |

Для разработки достаточно **Write**: `Admin` дополнительно позволяет менять правила
ветки и содержимое секретов CI.

**Владельцы кода.** [`.github/CODEOWNERS`](.github/CODEOWNERS) назначает ревьюеров
автоматически: по умолчанию — весь репозиторий, отдельно отмечены критичные модули
(`core/security.py`, `core/security_headers.py`, `core/config.py`, `core/ssrf.py`,
`services/auth_service.py`, `api/`, `db/`, `models/`, `alembic/`). Чтобы ревью
владельца стало обязательным, в ruleset включается **Require review from Code
Owners** вместе с минимум одним одобрением.

**Защита ветки `main`** (ruleset):

- изменения только через Pull Request;
- обязательные статус-чеки `ruff`, `mypy`, `pytest`, `integration`, `scan`;
- линейная история, запрет force-push и удаления ветки.

> **Режим handover.** На период разработки `Required approvals` были 0
> (ADR-010). По ADR-018 перед передачей возвращается **1** и включается review
> Code Owners: автор PR не может одобрить собственный PR. На 2026-11-28
> настройка ещё не применена — это ручной шаг в GitHub Settings по чек-листу
> [`docs/handover.md`](docs/handover.md). История: ADR-006 (PR #6), ADR-009
> (PR #8/#9), ADR-010 (разработка), ADR-018 (handover).

Внешним участникам, которым не нужны права на запись, подходит штатный путь
**fork → Pull Request**: работа идёт в личной копии, а изменения попадают в `main`
только после ревью.

## Handover

| Документ | Назначение |
|---|---|
| [`docs/handover.md`](docs/handover.md) | чек-лист приёмки, runbook, секреты, ограничения |
| [`CONTRIBUTORS.md`](CONTRIBUTORS.md) | maintainers и порядок вклада |
| [`SECURITY.md`](SECURITY.md) | как сообщить об уязвимости |
| [`docs/defense-slides.md`](docs/defense-slides.md) | слайды защиты |
| [`docs/defense-speech.md`](docs/defense-speech.md) | полный текст доклада |
| [`docs/presentation.md`](docs/presentation.md) | тайминг и ссылки на материалы |
| [`docs/demo-script.md`](docs/demo-script.md) | сценарий демонстрации |
| [`devsecops-workflows`](https://github.com/gornyhivan01/devsecops-workflows) | reusable security workflow `v1.0.0` |

Перед передачей вручную применяются настройки GitHub: `Required approvals=1`,
Code Owners review, обязательный `scan`. До сдачи репозиторий остаётся
**public** для проверки и демонстрации, после сдачи переключается в **private**
по C.10 (ADR-019). Публичный portfolio-пример после сдачи — только отдельным
санитизированным зеркалом.

## Возможности

- **FastAPI + async SQLAlchemy 2.0 + PostgreSQL** (драйвер `asyncpg`), миграции Alembic.
- **JWT-аутентификация**: короткоживущий access-токен (15 мин) и refresh-токены с
  ротацией и отзывом (7 дней, хранится только SHA-256 хеш).
- **RBAC-авторизация** на уровне эндпоинтов (`admin`, `user`, `auditor`) и
  объектный контроль владения ресурсами.
- **Rate limiting** (slowapi), **CORS** с явным allow-листом и **security-заголовки**.
- **Структурированное логирование** structlog с обязательной ред-акцией секретов.
- **Prometheus-метрики** (стандартные HTTP) на `/metrics` и health-эндпоинты `/health/live`, `/health/ready`.
- **Документация без CDN**: Swagger UI отдаётся самим сервисом (пакет `fastapi-offline`),
  работает офлайн, не делает запросов к сторонним доменам и содержит примеры
  запросов/ответов и описание кодов ошибок.
- **Охват OWASP Top 10 2025** тестом или пояснением — см. [`docs/owasp-top10.md`](docs/owasp-top10.md).
- **CI на GitHub Actions**: `ruff` + `black`, `mypy` (strict), юнит-тесты с покрытием
  и интеграционные тесты против сервисного PostgreSQL.
- **Security pipeline и supply chain**: SAST/SCA/Trivy/SBOM/gate, reusable
  workflow в [`devsecops-workflows`](https://github.com/gornyhivan01/devsecops-workflows)
  с демонстрацией вызова из `reusable-scan.yml`, pinned actions/digests,
  Dependabot, GHCR, Cosign keyless, build provenance и SBOM attestation.
- **Аудит и DSR**: `audit_log`, export/delete аккаунта, смена пароля, retention
  refresh/audit.

## Требования

- Python **3.12** (см. `.python-version`).
- Менеджер зависимостей [`uv`](https://docs.astral.sh/uv/).
- Docker + Docker Compose — только для локального PostgreSQL.

## Быстрый старт

```bash
# 1. Поднять PostgreSQL локально
docker compose up -d postgres

# 2. Создать окружение и сгенерировать SECRET_KEY
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(64))"   # вставьте в SECRET_KEY

# 3. Установить зависимости
uv sync

# 4. Применить миграции
uv run alembic upgrade head

# 5. Запустить сервис
uv run uvicorn app.main:app --reload
```

После старта доступны:

- Swagger UI — <http://localhost:8000/docs>
- Схема OpenAPI — <http://localhost:8000/openapi.json>
- Health — <http://localhost:8000/health/live>, <http://localhost:8000/health/ready>
- Метрики — <http://localhost:8000/metrics>

> Документация (`/docs`, `/openapi.json`) включается вне `production`. При
> `ENVIRONMENT=production` она отключается намеренно (OWASP A05).

## Контейнеризация (этап 2)

Воспроизводимый образ сервиса. **Multi-stage `Dockerfile`**: в build-слое
собирается только venv (`uv sync --frozen --no-dev --no-install-project`), в
runtime попадает готовый `.venv` и исходники — в образе нет компилятора и
лишних утилит. Запуск — от непривилегированного пользователя (UID 10001),
healthcheck — `python3 -c urllib...` по `/health/live` без внешних инструментов.

Сборка образа не входит в CI на этапе 1 (это сфера этапов 4–5), поэтому
проверяется локально вручную.

### Сборка и запуск (вариант 1: compose)

```bash
docker compose up -d --build
```

- `SECRET_KEY` обязателен — compose упадёт со внятной ошибкой, если его нет в
  `.env` (который compose читает автоматически для интерполяции):
  ```bash
  echo "SECRET_KEY=$(python -c 'import secrets; print(secrets.token_urlsafe(64))')" >> .env
  docker compose up -d --build
  ```
- entrypoint накатывает миграции (`alembic upgrade head`), затем запускает
  uvicorn; приложение ходит в БД по адресу `app@postgres:5432` (имя сервиса).
- `ENVIRONMENT=development` в compose — Swagger UI доступен на
  <http://localhost:8000/docs>.

### Вариант 2: только app-образ

```bash
docker build -t devsecops-baseline .
docker run --rm -p 8000:8000 \
  -e SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')" \
  -e DATABASE_URL=postgresql+asyncpg://app:app@localhost:5432/app \
  devsecops-baseline
```

### Что внутри (практики безопасности образа)

| Требование | Реализация |
| --- | --- |
| Воспроизводимость | `uv.lock` + `uv sync --frozen` (зафиксированные версии) |
| Не root | пользователь `app` (UID 10001), `USER app`, без шелла |
| Healthcheck | `HEALTHCHECK` по `/health/live` (только stdlib, без curl) |
| Меньше поверхности | `.dockerignore` (кэши, тесты, `.env`), slim-база, без компилятора |
| Миграции при старте | `docker/entrypoint.sh`: `alembic upgrade head` → uvicorn |

## Переменные окружения

Полный перечень — в [`.env.example`](.env.example). Ключевые:

| Переменная | Назначение | По умолчанию |
|---|---|---|
| `SECRET_KEY` | Ключ подписи JWT, **≥ 32 символа** (обязательна) | — |
| `DATABASE_URL` | Строка подключения SQLAlchemy (async) | `postgresql+asyncpg://app:app@localhost:5432/app` |
| `DATABASE_POOL_DISABLED` | Отключить пул соединений (`NullPool`) — для тестов/serverless | `false` |
| `ENVIRONMENT` | `development` / `staging` / `production` | `development` |
| `DEBUG` | Подробный вывод SQL и логи | `false` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | TTL access-токена | `15` |
| `REFRESH_TOKEN_EXPIRE_DAYS` | TTL refresh-токена | `7` |
| `CORS_ORIGINS` | Разрешённые origins (через запятую или JSON-список) | `http://localhost:3000` |
| `RATE_LIMIT_DEFAULT` | Лимит для обычных эндпоинтов | `100/minute` |
| `RATE_LIMIT_AUTH` | Лимит для `login`/`register` | `5/minute` |
| `LOG_LEVEL` / `LOG_JSON` | Уровень и формат логов | `INFO` / `true` |

## API (v1)

| Метод | Путь | Доступ |
|---|---|---|
| GET | `/health/live`, `/health/ready` | публичный |
| GET | `/metrics` | публичный (ограничение — этап 5) |
| POST | `/api/v1/auth/register` | публичный (rate limit) |
| POST | `/api/v1/auth/login` | публичный (rate limit) |
| POST | `/api/v1/auth/password/change` | аутентифицированный |
| POST | `/api/v1/auth/refresh` | по refresh-токену |
| POST | `/api/v1/auth/logout` | access + refresh |
| GET / PATCH | `/api/v1/users/me` | аутентифицированный |
| GET | `/api/v1/users/me/export` | аутентифицированный |
| DELETE | `/api/v1/users/me` | аутентифицированный (пароль) |
| GET | `/api/v1/users/{user_id}` | аутентифицированный |
| GET | `/api/v1/users` | `admin` |
| PATCH | `/api/v1/users/{user_id}` | `admin` |
| GET | `/api/v1/items` | владелец своих; `admin`/`auditor` — всех |
| POST | `/api/v1/items` | `admin`, `user` |
| GET | `/api/v1/items/{item_id}` | владелец, `admin`, `auditor` |
| PUT / DELETE | `/api/v1/items/{item_id}` | владелец, `admin` |

Чужой объект возвращает **404** (анти-энумерация, OWASP A01).

### Первый администратор

Регистрация всегда создаёт пользователя с ролью `user`. Первого администратора
назначают вручную:

```bash
docker compose exec postgres psql -U app -d app \
  -c "UPDATE users SET role='admin' WHERE email='you@example.com';"
```

## База данных и миграции

```bash
docker compose up -d postgres       # приложение отдельно
uv run alembic upgrade head         # накатить схему
uv run alembic downgrade -1         # откат на одну миграцию
uv run alembic revision -m "..."    # новая миграция
```

## Retention

- refresh-токены — expiry + 7 дней;
- `audit_log` — 180 дней;
- application-логи — внешний сборщик (30 дней), приложение их не хранит.

Для локальной БД используется cron/systemd на хосте:

```cron
0 3 * * * cd /home/gornyh/proekt1 && /home/gornyh/.local/bin/uv run python -m app.management.retention >> /tmp/retention.log 2>&1
```

Или разовый запуск внутри `app`-контейнера:

```bash
docker compose exec app python -m app.management.retention

# если контейнер ещё не запущен:
docker compose run --rm --entrypoint python app -m app.management.retention
```

В контейнере `DATABASE_URL` уже указывает на `postgres:5432`, поэтому `localhost`
там не нужен. `RETENTION_DATABASE_URL`/`RETENTION_SECRET_KEY` — только для
GitHub Actions (staging/self-hosted runner); для локального контейнера
используются переменные compose.

`retention.yml` оставлен для ручного запуска против staging/remote DB:
**Actions → Retention → Run workflow**. Нужны secrets `RETENTION_DATABASE_URL`
и `RETENTION_SECRET_KEY`. GitHub-hosted runner не видит `localhost` — для
локальной БД используйте cron.

## Тесты

Быстрый слой (юнит/контракт) — на SQLite (файл) с `NullPool`
(`DATABASE_POOL_DISABLED=true`) и пониженной стоимостью Argon2id: PostgreSQL для
прогона не требуется.

```bash
uv run pytest                       # быстрые тесты; интеграционные пропускаются
uv run pytest -q                    # краткий вывод
uv run pytest --cov=app             # с покрытием (pytest-cov)
```

Отдельный **интеграционный слой** (маркер `integration`, 7 тестов) выполняется
против **реального PostgreSQL** и закрывает «слепые зоны» SQLite: проверку
миграций Alembic (`upgrade head` / `downgrade base`), диалектные особенности
(`ILIKE` для кириллицы, `timestamptz`) и каскады внешних ключей на уровне СУБД.

```bash
docker compose up -d postgres
INTEGRATION_DATABASE_URL=postgresql+asyncpg://app:app@localhost:5432/app \
    uv run pytest -m integration
```

На сервере создаётся **временная** база `devsecops_it_*`, на неё накатываются
миграции; по завершении она удаляется. Рабочая база приложения не затрагивается,
а без переменной `INTEGRATION_DATABASE_URL` интеграционные тесты пропускаются.

## Качество кода

```bash
uv run ruff check .        # линтер (E/F/I/B/UP/S/C4/ASYNC)
uv run ruff format .       # форматирование
uv run black --check .     # проверка форматирования
uv run mypy app            # строгая проверка типов (strict)
```

## Структура проекта

```
.
├── .github/
│   ├── workflows/ci.yml          # пайплайн CI (4 задачи)
│   ├── workflows/security.yml    # SAST/SCA/Trivy/SBOM + release gate
│   ├── workflows/reusable-scan.yml # demo: вызов devsecops-workflows
│   ├── workflows/release.yml     # GHCR + Cosign + provenance/SBOM
│   ├── workflows/retention.yml   # manual + local cron
│   ├── dependabot.yml            # обновление actions и Docker-образов
│   ├── CODEOWNERS                # владельцы кода для авто-ревью
│   ├── ISSUE_TEMPLATE/           # шаблоны issue (bug, feature)
│   └── pull_request_template.md  # чек-лист Pull Request
├── alembic/
│   ├── env.py                    # асинхронное окружение миграций
│   └── versions/                 # миграции (0001_initial, 0002_audit_log)
├── app/
│   ├── api/
│   │   ├── deps.py               # зависимости: сессия БД, текущий пользователь, RBAC
│   │   ├── responses.py          # типовые ответы об ошибках для OpenAPI
│   │   └── v1/
│   │       ├── endpoints/        # auth, users, items, health
│   │       └── router.py         # сборка префикса /api/v1
│   ├── core/
│   │   ├── config.py             # настройки (pydantic-settings)
│   │   ├── common_passwords.py   # blocklist распространённых паролей
│   │   ├── security.py           # Argon2id, JWT
│   │   ├── logging.py            # structlog + ред-акция секретов
│   │   ├── rate_limit.py         # slowapi
│   │   ├── security_headers.py   # заголовки безопасности
│   │   └── ssrf.py               # guard для исходящих URL
│   ├── db/
│   │   ├── base.py               # Declarative Base
│   │   └── session.py            # async engine и sessionmaker (ленивые)
│   ├── models/                   # User, RefreshToken, Item, AuditLog
│   ├── schemas/                  # Pydantic v2 (extra="forbid", валидация)
│   ├── services/                 # AuthService, AuditService, RetentionService
│   ├── management/retention.py   # CLI очистки refresh/audit
│   └── main.py                   # сборка приложения, middleware, метрики
├── docs/
│   ├── architecture.md           # C4, ERD, RBAC, ADR
│   ├── asvs-compliance.md        # 44 требования ASVS 5.0.0
│   ├── data-policy.md            # классификация, retention, GDPR
│   ├── decision-log.md           # журнал решений и исключений
│   ├── demo-script.md            # сценарий защиты 15–20 мин
│   ├── demo-secret-leak.md       # демо Gitleaks
│   ├── demo-sca.md               # демо pip-audit
│   ├── demo-sast.md              # демо Bandit
│   ├── demo-waiver.md            # демо waiver
│   ├── defense-scenarios.md      # подробные сценарии защиты
│   ├── defense-slides.md         # слайды для Marp
│   ├── defense-slides.html       # слайды для браузера
│   ├── defense-slides.pdf        # слайды для показа
│   ├── defense-slides.pptx       # редактируемые слайды
│   ├── defense-speech.md         # текст доклада
│   ├── defense-speech.docx       # текст доклада для печати
│   ├── handover.md               # чек-лист приёмки и runbook
│   ├── manual-security-testing.md # WSTG-отчёт
│   ├── presentation.md           # тайминг и ссылки на доклад
│   ├── risk-register.md          # реестр рисков и приоритеты
│   ├── reusable-workflow.md      # workflow_call для других сервисов
│   ├── supply-chain.md           # GHCR, Cosign, provenance, SBOM
│   ├── threat-model.md           # STRIDE, DFD, риски
│   ├── traceability-matrix.md    # угроза → ASVS → контроль → тест
│   └── owasp-top10.md            # соответствие OWASP Top 10 2025
├── security/
│   ├── check_pinning.py          # запрет тегов вместо SHA/digest
│   ├── release_gate.py           # fail-closed gate + waivers
│   └── render_reports.py         # HTML/Markdown из security-reports.zip
├── security-waivers.yaml         # исключения с owner/expiry
├── CONTRIBUTORS.md               # maintainers и порядок вклада
├── SECURITY.md                   # политика раскрытия уязвимостей
├── README-SECURITY.md            # описание security pipeline
├── tests/
│   ├── integration/              # против реального PostgreSQL (маркер `integration`)
│   └── test_*.py                 # юнит/контракт на SQLite, покрытие OWASP
├── docker-compose.yml            # app + PostgreSQL 16 для локальной разработки
├── Dockerfile                    # multi-stage образ (этап 2): non-root, HEALTHCHECK
├── .dockerignore                 # что не попадает в образ
├── docker/entrypoint.sh          # миграции Alembic + запуск uvicorn
├── pyproject.toml                # зависимости и настройки инструментов
├── uv.lock                       # зафиксированные версии (воспроизводимость)
└── .env.example                  # шаблон переменных окружения
```

## Практики безопасности (кратко)

| OWASP Top 10 2025 | Реализация |
|---|---|
| A01 Broken Access Control | RBAC (`require_roles`) + объектный доступ + `404` anti-enumeration |
| A02 Security Misconfiguration | security-заголовки, CORS allow-list, запрет `DEBUG` в production, docs off, локальные Swagger-ассеты |
| A03 Software Supply Chain Failures | `uv.lock`, pip-audit, Trivy, SBOM, Gitleaks, release gate с waivers |
| A04 Cryptographic Failures | Argon2id, подписанный JWT, CSPRNG `jti`, HSTS |
| A05 Injection | параметризованный SQLAlchemy, Pydantic, без eval/subprocess |
| A06 Insecure Design | rate limiting, пароль min 12 + blocklist, refresh rotation, DSR |
| A07 Authentication Failures | короткий TTL access, dummy-verify, ротация/отзыв refresh, смена пароля |
| A08 Software or Data Integrity Failures | lock/SBOM, подпись JWT, audit log; Cosign keyless, provenance и SBOM attestation в `release.yml` |
| A09 Security Logging and Alerting Failures | structlog + redaction, `audit_log`, метрики; SIEM — вне scope |
| A10 Mishandling of Exceptional Conditions | generic `401/403/404`, `422`, readiness `503`, без stack trace |

Подробное соответствие и допущения — в [`docs/owasp-top10.md`](docs/owasp-top10.md).
