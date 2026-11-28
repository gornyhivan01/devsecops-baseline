# Архитектура сервиса

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Статус | черновик для ревью |
| Связанные документы | [Модель угроз](threat-model.md), [OWASP Top 10](owasp-top10.md), [Security Baseline](../README-SECURITY.md) |

> Примечание: `README-SECURITY.md` и `.github/workflows/security.yml` появляются
> в `main` после мержа PR #6; на ветке документации ссылка может быть недоступна.

## 1. Назначение и границы

Сервис демонстрирует безопасный фундамент Python-приложения и воспроизводимую
поставку: аутентификацию, RBAC, работу с пользовательскими ресурсами,
наблюдаемость, контейнеризацию и автоматические проверки.

**В документе описаны:**

- контекст и контейнеры системы;
- слои приложения и правило зависимостей;
- модель данных и API;
- матрица RBAC;
- потоки аутентификации;
- конфигурация, сборка и развёртывание;
- принятые архитектурные решения и ограничения.

**Не описаны:** облачная инфраструктура, SIEM, Kubernetes, staging-деплой и
проверка подписи перед выкаткой. Подпись образа, build provenance и SBOM
attestation описаны в [supply-chain.md](supply-chain.md).

**Secure by Design.** Безопасность заложена в структуру, а не добавляется после:
роли и владение проверяются на уровне зависимостей, пароли хешируются Argon2id,
access-токен живёт 15 минут, refresh ротируется, чужой объект возвращает 404,
а документация и Swagger-ассеты не зависят от внешнего CDN.

## 2. Контекст системы (C4, уровень 1)

```mermaid
flowchart LR
    User[Пользователь] -->|HTTPS| API[FastAPI-сервис]
    Admin[Администратор] -->|HTTPS| API
    Auditor[Аудитор] -->|HTTPS| API
    API -->|asyncpg| DB[("PostgreSQL 16")]
    API -->|stdout| Logs[Логи JSON]
    API -->|HTTP| Metrics["/metrics"]
    CI[GitHub Actions] -->|build, test, scan| Image[Container image]
    Image -->|deploy| API
    CI -->|pip-audit, Trivy, SBOM| Reports[Security reports]
```

Внешние участники:

- **клиенты** — браузер/SPA или интеграция, работают по HTTPS;
- **PostgreSQL** — единственное хранилище состояния;
- **GitHub Actions** — сборка, тесты и сканирование;
- **потребители метрик и логов** — Prometheus/лог-коллектор (вне scope).

## 3. Контейнеры и компоненты (C4, уровень 2)

```mermaid
flowchart TB
    subgraph Edge["Edge"]
        Proxy[Reverse proxy / TLS]
    end

    subgraph App["app container (non-root UID 10001)"]
        MW["CORS · SecurityHeaders · RateLimit"]
        API["API v1"]
        SVC["Services"]
        DAL["DB session / SQLAlchemy 2.0"]
    end

    subgraph Data["Data"]
        PG[("PostgreSQL 16")]
    end

    Proxy --> MW --> API --> SVC --> DAL --> PG
```

| Компонент | Ответственность | Код |
|---|---|---|
| Middleware | security headers, CORS, лимиты | `app/core/security_headers.py`, `app/core/rate_limit.py`, `app/main.py` |
| API v1 | валидация, коды ответов, OpenAPI | `app/api/v1/endpoints/` |
| Зависимости | сессия БД, текущий пользователь, RBAC | `app/api/deps.py` |
| Services | бизнес-логика, не знает про HTTP | `app/services/` |
| Models / Schemas | ORM и Pydantic-контракты | `app/models/`, `app/schemas/` |
| Core | конфигурация, JWT/Argon2, логи, SSRF | `app/core/` |
| DB | async engine, sessionmaker, Base | `app/db/` |
| Миграции | версионирование схемы | `alembic/versions/` |

## 4. Слои и правило зависимостей

```text
app/api ──► app/services ──► app/db
   │             │              ▲
   │             ▼              │
   └────────► app/schemas ──► app/models
```

- `services` не импортирует FastAPI и не знает про HTTP;
- логика аутентификации вынесена в `app/services/auth_service.py`;
- CRUD-эндпоинты `users` и `items` в текущей версии работают с `AsyncSession`
  и ORM напрямую — осознанный компромисс для простого CRUD;
- `schemas` используют `models` для enum-типов (например, `UserRole`);
- `core` не зависит от `api`.

Правило не догма: при усложнении логики (аудит, уведомления, доменные
инварианты) её выносят в `services`, не меняя контракт API.

## 5. Путь запроса

Порядок middleware (снаружи внутрь):

```text
SecurityHeadersMiddleware   # самый внешний: заголовки на все ответы
  └─ CORSMiddleware          # allow-list origin'ов
       └─ slowapi            # лимиты на уровне эндпоинтов
            └─ API v1        # Pydantic-валидация, JWT, RBAC
                 └─ Services
                      └─ AsyncSession → PostgreSQL
```

`SecurityHeaders` добавлен последним, поэтому оборачивает CORS и применяет
заголовки даже к preflight-ответам. Rate limiting реализован декоратором
slowapi, а не отдельным middleware; превышение даёт `429`.

## 6. Модель данных

```mermaid
erDiagram
    USERS ||--o{ ITEMS : owns
    USERS ||--o{ REFRESH_TOKENS : has
    USERS ||--o{ AUDIT_LOG : actor
    USERS ||--o{ AUDIT_LOG : target

    USERS {
        uuid id PK
        string email UK
        string full_name
        string hashed_password
        string role
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    ITEMS {
        uuid id PK
        uuid owner_id FK
        string title
        text description
        timestamptz created_at
        timestamptz updated_at
    }

    REFRESH_TOKENS {
        uuid id PK
        uuid user_id FK
        string jti UK
        string token_hash UK
        timestamptz expires_at
        timestamptz revoked_at
        string replaced_by_jti
        timestamptz created_at
    }

    AUDIT_LOG {
        uuid id PK
        timestamptz created_at
        string event
        string outcome
        uuid actor_id FK
        uuid target_user_id FK
        string email
        string ip_address
        string user_agent
        json details
    }
```

| Таблица | Ключевые ограничения | Назначение |
|---|---|---|
| `users` | `email` unique; `role` ∈ `admin/user/auditor`; `is_active` | учётные записи и RBAC |
| `items` | `owner_id → users.id ON DELETE CASCADE` | пользовательский ресурс |
| `refresh_tokens` | `jti` unique; `token_hash` unique; `user_id → users.id ON DELETE CASCADE` | refresh-сессии, ротация, отзыв |
| `audit_log` | `event`, `outcome`; `actor_id`/`target_user_id → users.id ON DELETE SET NULL` | события auth/authz/admin, IP и user-agent |

Пароль хранится только как Argon2id-хеш. Refresh-токен хранится только как
SHA-256-хеш: по базе нельзя восстановить действующий токен.

## 7. API и RBAC

Базовый префикс — `/api/v1` (настраивается `API_V1_PREFIX`).

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/auth/register` | регистрация, роль по умолчанию `user` |
| POST | `/auth/login` | вход, выдача access + refresh |
| POST | `/auth/password/change` | смена пароля по текущему |
| POST | `/auth/refresh` | ротация refresh-токена |
| POST | `/auth/logout` | отзыв refresh-токена |
| GET | `/users/me` | текущий профиль |
| GET | `/users/me/export` | экспорт профиля и items (DSR) |
| PATCH | `/users/me` | изменение своего `full_name` |
| DELETE | `/users/me` | удаление аккаунта (подтверждение паролем) |
| GET | `/users` | список пользователей (admin) |
| PATCH | `/users/{user_id}` | роль/активность/имя (admin) |
| GET | `/items` | свои items; admin/auditor — все |
| POST | `/items` | создание item (user/admin) |
| GET | `/items/{item_id}` | чтение с проверкой владения |
| PUT | `/items/{item_id}` | изменение (owner/admin) |
| DELETE | `/items/{item_id}` | удаление (owner/admin) |
| GET | `/health/live` | liveness |
| GET | `/health/ready` | readiness + проверка БД |
| GET | `/metrics` | стандартные HTTP-метрики |
| GET | `/docs`, `/openapi.json` | документация вне production |

### Матрица доступа

| Ручка | Anonymous | `user` | `auditor` | `admin` |
|---|---|---|---|---|
| `POST /auth/register` | ✓ (лимит) | ✓ | ✓ | ✓ |
| `POST /auth/login` | ✓ (лимит) | ✓ | ✓ | ✓ |
| `POST /auth/password/change` | — | ✓ | ✓ | ✓ |
| `POST /auth/refresh` | ✓ с refresh | ✓ | ✓ | ✓ |
| `POST /auth/logout` | — | ✓ | ✓ | ✓ |
| `GET /users/me` | — | ✓ | ✓ | ✓ |
| `GET /users/me/export` | — | ✓ | ✓ | ✓ |
| `PATCH /users/me` | — | ✓ (только имя) | ✓ (только имя) | ✓ (только имя) |
| `DELETE /users/me` | — | ✓ (свой аккаунт) | ✓ (свой аккаунт) | ✓ (свой аккаунт) |
| `GET /users` | — | — | — | ✓ |
| `PATCH /users/{id}` | — | — | — | ✓ |
| `GET /items` | — | свои | все | все |
| `POST /items` | — | ✓ | — | ✓ |
| `GET /items/{id}` | — | свои | все | все |
| `PUT /items/{id}` | — | свои | — | все |
| `DELETE /items/{id}` | — | свои | — | все |
| `/health/*`, `/metrics` | ✓ | ✓ | ✓ | ✓ |

Объектный доступ: чужой `item` возвращает **404**, а не 403 — чтобы не
раскрывать факт его существования (anti-enumeration). Роль берётся из БД, а не
из claim `role` в токене.

## 8. Аутентификация и сессии

### 8.1 Вход

Для неизвестного email сервис выполняет проверку против dummy-хеша, чтобы время
ответа не зависело от существования аккаунта (anti-enumeration).

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент
    participant A as API /auth/login
    participant S as AuthService
    participant D as PostgreSQL

    C->>A: POST {email, password}
    A->>S: login(email, password)
    S->>D: SELECT users WHERE email
    D-->>S: user | null
    S->>S: verify_password (Argon2id)
    alt неверные данные
        S-->>A: InvalidCredentialsError
        A-->>C: 401 (единое сообщение)
    else верные
        S->>S: access (15 мин) + refresh (7 дней)
        S->>D: INSERT refresh_tokens(jti, sha256, exp)
        S-->>A: TokenResponse
        A-->>C: 200 {access_token, refresh_token, expires_in}
    end
```

### 8.2 Ротация refresh-токена

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент
    participant A as API /auth/refresh
    participant S as AuthService
    participant D as PostgreSQL

    C->>A: POST {refresh_token}
    A->>S: refresh(token)
    S->>S: decode JWT (подпись, iss/aud, exp, type=refresh)
    S->>D: SELECT refresh_tokens WHERE jti
    D-->>S: record | null
    alt revoked/expired/hash mismatch
        S-->>A: InvalidCredentialsError
        A-->>C: 401
    else валиден
        S->>D: UPDATE old (revoked_at, replaced_by_jti)
        S->>D: INSERT new refresh
        S-->>A: новая пара токенов
        A-->>C: 200
    end
```

### 8.3 Защищённый запрос

Все события входа, ротации, выхода, отказов RBAC и изменений пользователя
администратором пишутся в `audit_log` и structlog (`app/services/audit_service.py`).

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент
    participant A as API
    participant Deps as get_current_user
    participant D as PostgreSQL

    C->>A: GET /items (Authorization: Bearer access)
    A->>Deps: decode + type=access + sub
    Deps->>D: SELECT user by id
    D-->>Deps: user
    Deps->>Deps: is_active? role?
    alt нет токена / невалиден / неактивен
        Deps-->>C: 401
    else ok
        Deps-->>A: current_user
        A->>D: SELECT items (scope по роли/владению)
        A-->>C: 200
    end
```

## 9. Контроли безопасности

| Контроль | Реализация | Тесты |
|---|---|---|
| Пароли | Argon2id + blocklist 4259 значений | `tests/test_owasp_crypto.py`, `tests/test_common_passwords.py` |
| JWT | HS256, `iss`/`aud`/`jti`/`nbf`/`exp`, allowlist алгоритмов | `tests/test_owasp_crypto.py` |
| Refresh-сессии | SHA-256-хеш, ротация, отзыв, `replaced_by_jti` | `tests/test_owasp_auth.py` |
| RBAC | `require_roles`, роль из БД | `tests/test_owasp_rbac.py` |
| Объектный доступ | проверка владельца, 404 anti-enumeration | `tests/test_owasp_rbac.py` |
| Валидация входа | Pydantic `extra="forbid"`, длины, `EmailStr` | `tests/test_input_validation.py` |
| SQL-инъекции | параметризованный SQLAlchemy | `tests/test_owasp_injection.py` |
| Rate limiting | slowapi, 5/min на auth | `tests/test_rate_limit.py` |
| Security headers | CSP, HSTS, nosniff, DENY, no-store | `tests/test_security_headers.py` |
| CORS | явный allow-list | `tests/test_security_headers.py` |
| Логи | structlog JSON + redaction | `tests/test_owasp_logging.py` |
| Аудит | `audit_log` + structlog: auth/authz/admin, IP и user-agent | `tests/test_audit.py` |
| Метрики и health | Instrumentator, `/health/live`, `/health/ready` | `tests/test_metrics.py`, `tests/test_health.py` |
| SSRF | сервис не делает исходящих запросов; helper с проверкой IP | `tests/test_ssrf.py` |
| Контейнер | multi-stage, non-root, HEALTHCHECK | CI-сборка, Trivy (PR #6) |
| Supply chain | pip-audit, Trivy, SBOM, gate, waivers | `tests/test_release_gate.py` (PR #6) |

## 10. Конфигурация и окружения

Настройки — `pydantic-settings` (`app/core/config.py`), читаются из окружения и
`.env`, кэшируются через `lru_cache`.

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `ENVIRONMENT` | `development` | `development` / `staging` / `production`; в production docs выключены |
| `SECRET_KEY` | нет, обязателен | подпись JWT, минимум 32 символа |
| `DATABASE_URL` | `postgresql+asyncpg://app:app@localhost:5432/app` | подключение к БД |
| `JWT_ALGORITHM` | `HS256` | allowlist алгоритмов в коде |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | TTL access-токена |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | TTL refresh-токена |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `devsecops-baseline` / `...-clients` | проверка claims |
| `CORS_ORIGINS` | `http://localhost:3000` | allow-list origin'ов |
| `RATE_LIMIT_DEFAULT` | `100/minute` | общий лимит API |
| `RATE_LIMIT_AUTH` | `5/minute` | login/register |
| `ARGON2_TIME_COST` | `3` | Argon2id |
| `ARGON2_MEMORY_COST` | `65536` (64 MiB) | Argon2id |
| `ARGON2_PARALLELISM` | `4` | Argon2id |
| `LOG_LEVEL` / `LOG_JSON` | `INFO` / `true` | structlog |
| `DEBUG` | `false` | запрещён при `ENVIRONMENT=production` |

Секреты не имеют безопасных значений по умолчанию: без `SECRET_KEY` приложение
не стартует. В разработке допустим `.env`; в production — переменные окружения
или секрет-хранилище.

## 11. Сборка и развёртывание

```mermaid
flowchart LR
    Src[Исходники] --> Builder["builder: uv sync --frozen"]
    Builder --> Runtime["runtime: python:3.12-slim + .venv"]
    Runtime --> User["USER app (UID 10001)"]
    User --> Health[HEALTHCHECK /health/live]
    Health --> Entry["entrypoint: alembic upgrade + uvicorn"]
    Entry --> Compose["compose: app + postgres"]
```

- **Multi-stage Dockerfile**: зависимости собираются в builder, в runtime
  попадает только `.venv` и исходники.
- **Non-root**: процесс работает от `app` (UID 10001).
- **HEALTHCHECK**: встроенный Python-однострочник, без `curl`.
- **Entrypoint**: `alembic upgrade head`, затем `uvicorn` как PID 1 (`exec`).
- **Compose**: `app` + `postgres`, healthcheck БД, `SECRET_KEY` обязателен,
  `DATABASE_URL` указывает на сервис `postgres`.
- **CI**: `ruff`, `black`, `mypy`, unit- и интеграционные тесты; security
  pipeline из PR #6 добавляет SAST/SCA/Trivy/SBOM/gate.

Ограничения текущей поставки: staging-деплой и smoke-тесты не входят в
реализованный объём; публикация в registry описана в `release.yml`.

## 12. Принятые решения (ADR)

| ID | Решение | Причина | Альтернативы |
|---|---|---|---|
| ADR-01 | FastAPI + Pydantic v2 | async, OpenAPI из коробки, строгая валидация | Flask, Django |
| ADR-02 | async SQLAlchemy 2.0 + asyncpg | неблокирующий I/O, типобезопасные запросы | sync SQLAlchemy, psycopg2 |
| ADR-03 | PostgreSQL 16 | UUID, `timestamptz`, ограничения, транзакции | SQLite, MySQL |
| ADR-04 | JWT HS256, access 15 мин | простота; короткий TTL снижает риск | RS256/keyless — этап 6 |
| ADR-05 | Refresh-ротация + SHA-256-хеш | отзыв и защита от replay | долгоживущий access |
| ADR-06 | Argon2id | memory-hard, устойчив к GPU-перебору | bcrypt, PBKDF2 |
| ADR-07 | Чужой объект → 404 | anti-enumeration | 403 |
| ADR-08 | Swagger-ассеты локально | supply chain, offline | CDN |
| ADR-09 | Rate limit в памяти | простота этапа 1 | Redis сразу |
| ADR-10 | Слой services | тестируемость и разделение ответственности | логика в эндпоинтах |

## 13. Ограничения и non-goals

- нет MFA, сброса пароля и верификации email;
- нет multi-tenancy и row-level security;
- rate limit не общий для реплик, за proxy нужен trusted-proxy;
- `/metrics` публичен до этапа 5;
- подпись образа и provenance есть в `release.yml`, но проверка подписи перед
  деплоем ещё не автоматизирована (этап 5/6);
- нет Kubernetes-развёртывания;
- политика хранения PII и удаления — отдельный data policy (задача 1.5).

## 14. Ссылки

- [Модель угроз](threat-model.md)
- [OWASP Top 10](owasp-top10.md)
- [Data Policy](data-policy.md)
- [Security Baseline](../README-SECURITY.md)
- [План этапов](../README.md#план-этапов)
