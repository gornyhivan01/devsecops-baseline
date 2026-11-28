# Модель угроз (Threat Model)

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Статус | черновик для ревью |
| Методика | STRIDE + DFD (Data Flow Diagram) |
| Связанные документы | [Архитектура](architecture.md), [OWASP Top 10](owasp-top10.md), [Data Policy](data-policy.md), [Security Baseline](../README-SECURITY.md) |

> Примечание: `README-SECURITY.md` и `.github/workflows/security.yml` появляются
> в `main` после мержа PR #6; на ветке документации ссылка может быть недоступна.

## 1. Цель и область

Документ фиксирует угрозы для сервиса и процесса его поставки, чтобы каждая
мера защиты имела обоснование, владельца и проверку.

**В области анализа:**

- FastAPI-сервис (этап 1): аутентификация, RBAC, работа с `items`, логирование,
  метрики, health;
- контейнеризация (этап 2): Dockerfile, non-root, compose;
- CI (этап 3) и security pipeline (PR #6): SAST, SCA, secret scanning, Trivy,
  SBOM, release gate с waivers.

**Вне области:**

- облачная инфраструктура, сеть и физическая безопасность;
- MFA, сброс пароля по email, верификация email;
- SIEM, дежурства и алертинг (вне scope);
- подпись образов и SLSA provenance (этап 6);
- соответствие GDPR/152-ФЗ в части сроков хранения (отдельный data policy).

**Допущения:**

- снаружи сервис доступен только по HTTPS через reverse proxy;
- PostgreSQL не опубликован в интернет;
- `SECRET_KEY` и пароль БД передаются через окружение, не через git;
- злоумышленник не имеет доступа к хосту и CI-секретам;
- сервис работает в одном регионе и без multi-tenancy.

## 2. Активы

| ID | Актив | Где находится | Почему важен |
|---|---|---|---|
| A-1 | Пароли пользователей | ввод клиента → Argon2id-хеш в `users` | компрометация даёт доступ к аккаунтам |
| A-2 | `SECRET_KEY` (ключ подписи JWT) | переменная окружения | позволяет выпускать любые токены |
| A-3 | Access- и refresh-токены | клиент, БД (`token_hash`) | доступ к API и продление сессии |
| A-4 | PII: email, full_name | `users` | утечка персональных данных |
| A-5 | Содержимое `items` | `items` | пользовательские данные, IDOR |
| A-6 | База PostgreSQL | том `pgdata` | целостность и доступность сервиса |
| A-7 | Логи и метрики | stdout, `/metrics` | расследование инцидентов, утечки |
| A-8 | Образ и артефакты CI | registry, artifacts | подмена поставки |
| A-9 | CI-секреты и `GITHUB_TOKEN` | GitHub Actions | доступ к репозиторию и registry |
| A-10 | Зависимости и базовые образы | PyPI, Docker Hub, GHCR | supply-chain атака |

## 3. Акторы

| Актор | Возможности | Доверять? |
|---|---|---|
| Анонимный клиент | регистрация, логин, health | нет |
| Пользователь (`user`) | свои `items`, свой профиль | ограниченно |
| Аудитор (`auditor`) | чтение всех `items` | ограниченно |
| Администратор (`admin`) | список/изменение пользователей, все `items` | да, но аккаунт — цель атаки |
| Оператор | доступ к окружению и секретам | да, с аудитом |
| CI-runner | сборка, тесты, сканирование | ограниченно (least privilege) |
| Внешний атакующий | сеть, вредоносные зависимости, фишинг | нет |
| Инсайдер с доступом к БД | чтение/изменение таблиц | нет |

## 4. Границы доверия и DFD

```mermaid
flowchart LR
    subgraph TB1["TB1: Интернет"]
        Client[Клиент]
        Attacker[Атакующий]
    end

    subgraph TB2["TB2: Edge"]
        Proxy[Reverse proxy / TLS]
    end

    subgraph TB3["TB3: Приложение"]
        MW["Middleware: SecurityHeaders, CORS, RateLimit"]
        API["API v1: auth, users, items, health"]
        SVC[Services]
    end

    subgraph TB4["TB4: Данные"]
        DB[("PostgreSQL 16")]
        Logs[stdout JSON]
        Metrics["/metrics"]
    end

    subgraph TB5["TB5: Supply chain"]
        CI[GitHub Actions]
        Deps[PyPI / базовые образы]
        Registry[Registry / artifacts]
    end

    Client --> Proxy --> MW --> API --> SVC --> DB
    Attacker --> Proxy
    API --> Logs
    API --> Metrics
    CI --> Deps
    CI --> Registry
    Registry --> API
```

| Граница | Что пересекает | Контроль |
|---|---|---|
| TB1 → TB2 | HTTP-запросы | TLS, лимиты, security headers |
| TB2 → TB3 | уже разобранный запрос | CORS, валидация Pydantic, JWT |
| TB3 → TB4 | SQL, логи, метрики | параметризация, redaction |
| TB5 → TB3 | образ, зависимости | lock-файл, SCA/Trivy, SBOM, gate |
| Оператор → CI | секреты, настройки | least privilege, review |

## 5. Шкала оценки

**Вероятность (P):** Low — нужен доступ к инфраструктуре или редкий сценарий;
Medium — достижимо из сети при наличии учётной записи; High — достижимо
анонимно и массово.

**Влияние (I):** Low — деградация без раскрытия данных; Medium — утечка
ограниченного объёма или простой; High — компрометация аккаунтов, PII или
целостности поставки.

**Риск:** High — P Medium/High и I High; Medium — сочетание Medium/High;
Low — остальные комбинации.

## 6. Угрозы

### 6.1 Spoofing (подмена субъекта)

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| S-1 | Брутфорс и credential stuffing на `/auth/login` и `/auth/register` | High | High | **High** | лимит 5/minute, Argon2id, blocklist паролей, единый `401` | `app/api/v1/endpoints/auth.py`, `app/core/rate_limit.py`, `app/core/security.py`, `app/core/common_passwords.py`; `tests/test_rate_limit.py`, `tests/test_owasp_auth.py`, `tests/test_common_passwords.py` |
| S-2 | Подделка или изменение JWT (подпись, claims) | Low | High | Medium | HS256-подпись, allowlist алгоритмов, `iss`/`aud`, `exp`/`nbf`, `type=access` | `app/core/security.py`, `app/api/deps.py`; `tests/test_owasp_crypto.py` |
| S-3 | Кража и повторное использование refresh-токена | Medium | High | **High** | ротация, хранение SHA-256, проверка `jti`/`revoked_at`/`expires_at`, отзыв при logout | `app/services/auth_service.py`; `tests/test_owasp_auth.py` |

### 6.2 Tampering (изменение данных)

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| T-1 | Mass assignment и эскалация роли через `PATCH /users/me` | Medium | High | **High** | `extra="forbid"`, `/me` меняет только `full_name`, роль — только admin | `app/schemas/user.py`, `app/api/v1/endpoints/users.py`; `tests/test_input_validation.py`, `tests/test_owasp_rbac.py` |
| T-2 | IDOR: доступ к чужому `item` | Medium | High | **High** | проверка владельца, `admin`/`auditor` по роли, чужой объект → `404` | `app/api/v1/endpoints/items.py`; `tests/test_owasp_rbac.py` |
| T-3 | SQL-инъекция через `search` или поля `item` | Low | High | Medium | параметризованный SQLAlchemy, `ilike` без конкатенации, лимит длины | `app/api/v1/endpoints/items.py`; `tests/test_owasp_injection.py` |
| T-4 | Подмена `role`/`sub` в JWT | Low | High | Medium | подпись, `type=access`, роль читается из БД, а не из токена | `app/core/security.py`, `app/api/deps.py`; `tests/test_owasp_crypto.py`, `tests/test_owasp_rbac.py` |
| T-5 | Изменение записей `refresh_tokens` при доступе к БД | Low | High | Medium | хеш токена, `jti`, отзыв; доступ к БД — вне приложения | `app/models/refresh_token.py`, `app/services/auth_service.py`; теста нет (инфраструктурный контроль) |

### 6.3 Repudiation (отрицание действий)

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| R-1 | Нет доказательств действий администратора (смена роли, деактивация) | Medium | Medium | Medium | `audit_log` + structlog: события auth/admin/DSR с actor, target, IP | `app/services/audit_service.py`, `app/api/v1/endpoints/users.py`; `tests/test_audit.py`, `tests/test_dsr.py` |
| R-2 | Инцидент не замечают: нет внешнего сбора логов и алертов | Medium | Medium | Medium | события аудита, `/metrics`, `/health/*`; SIEM/алертов нет | `app/services/audit_service.py`, `app/main.py`; `tests/test_audit.py`, `tests/test_metrics.py` |

### 6.4 Information Disclosure (раскрытие информации)

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| I-1 | Энумерация пользователей по ответам или времени | Medium | Medium | Medium | единый `401`, `404` для чужих объектов, dummy-verify Argon2id для неизвестного email | `app/services/auth_service.py`, `app/api/v1/endpoints/items.py`; `tests/test_owasp_auth.py`, `tests/test_owasp_rbac.py` |
| I-2 | Пароли/токены/PII в логах | Low | High | Medium | процессор `redact`, JSON-логи, запрет логирования тел запросов | `app/core/logging.py`; `tests/test_owasp_logging.py` |
| I-3 | `/docs` и `/openapi.json` в production | Low | Medium | Low | документация отключается при `ENVIRONMENT=production`, `DEBUG=true` запрещён валидацией; приложение собирается на обычном FastAPI | `app/main.py`, `app/core/config.py`; `tests/test_production_mode.py` |
| I-4 | Публичный `/metrics` | Medium | Low | Low | только стандартные HTTP-метрики, эндпоинт исключён из схемы; ограничение — этап 5 | `app/main.py`; `tests/test_metrics.py` |
| I-5 | PII в ответах API | Low | Medium | Low | `UserRead` без пароля; список пользователей — только admin | `app/schemas/user.py`, `app/api/v1/endpoints/users.py`; `tests/test_owasp_auth.py`, `tests/test_owasp_rbac.py` |
| I-6 | Уязвимости базового образа и пакетов | High | High | **High** | Trivy, SBOM, non-root, waivers с owner/expiry; 53 HIGH без фикса | `.github/workflows/security.yml`, `security-waivers.yaml`, `Dockerfile`; `tests/test_release_gate.py` (PR #6) |

### 6.5 Denial of Service (отказ в обслуживании)

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| D-1 | Обход лимита или общий лимит из-за IP reverse proxy | Medium | Medium | Medium | slowapi `get_remote_address`; доверенный proxy и Redis не настроены | `app/core/rate_limit.py`; `tests/test_rate_limit.py` |
| D-2 | Большой payload или дорогой Argon2-хеш | Medium | Medium | Medium | лимиты длины Pydantic, `5/minute` на auth, Argon2 64 MiB; лимита тела на уровне приложения нет | `app/schemas/*.py`, `app/core/config.py`; `tests/test_input_validation.py` |
| D-3 | Исчерпание соединений с БД | Low | Medium | Low | `pool_pre_ping`, readiness, закрытие сессии на запрос; явных pool size/timeout нет | `app/db/session.py`, `app/api/v1/endpoints/health.py`; `tests/test_db_session.py`, `tests/test_health.py` |

### 6.6 Elevation of Privilege (повышение привилегий)

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| E-1 | Обход RBAC и получение admin-функций | Low | High | Medium | `require_roles`, роль из БД, default `user`, admin-only ручки | `app/api/deps.py`, `app/api/v1/endpoints/users.py`; `tests/test_owasp_rbac.py` |
| E-2 | Деактивированный пользователь продолжает работать по access-токену | Low | Medium | Low | `is_active` проверяется на каждом запросе; TTL access — 15 минут | `app/api/deps.py`, `app/services/auth_service.py`; `tests/test_owasp_auth.py`, `tests/test_dsr.py` |
| E-3 | Компрометация admin-аккаунта | Medium | High | **High** | Argon2id, rate limit, аудит admin-действий; MFA отсутствует | `app/core/security.py`, `app/core/rate_limit.py`, `app/services/audit_service.py`; частично `tests/test_owasp_auth.py`, `tests/test_audit.py` |

### 6.7 Supply Chain

| ID | Угроза | P | I | Риск | Контроль | Код и тест |
|---|---|---|---|---|---|---|
| SC-1 | Вредоносная или уязвимая зависимость (typosquatting) | Medium | High | **High** | `uv.lock`, pip-audit, SBOM, gate с waivers | `.github/workflows/security.yml`, `security/release_gate.py`; `tests/test_release_gate.py` (PR #6) |
| SC-2 | Подмена CI-action или базового образа | Medium | High | **High** | `permissions: contents: read`, `persist-credentials: false`, SHA/digest pinning, Dependabot, `security/check_pinning.py` | `.github/workflows/*.yml`, `Dockerfile`; проверяется в `scan` |
| SC-3 | Секрет в истории git | Medium | High | **High** | Gitleaks с `fetch-depth: 0`, секреты только в окружении | `.github/workflows/security.yml`; проверяется пайплайном |

## 7. Остаточные риски и пробелы

| ID | Пробел | Почему остаётся | План | Этап |
|---|---|---|---|---|
| R-02 | Нет MFA и сброса пароля | Вне скоупа этапа 1 | TOTP/WebAuthn, reset по email | — |
| R-04 | Rate limit в памяти процесса и по IP прокси | Нет Redis и trusted-proxy конфигурации | Redis, `X-Forwarded-For` только от доверенного proxy | 5 |
| R-05 | 53 HIGH без исправления в Debian 13 | Нет патча upstream | Waivers до 2027-02-28, пересмотр при обновлении образа | 4 |
| R-06 | HS256 с общим секретом | Проще для старта | RS256/keyless + ротация | 6 |
| R-07 | Actions и базовый образ не pinned | Нет SHA/digest pinning | SHA/digest pinning + Dependabot | — |
| R-08 | Нет лимита размера тела запроса на уровне приложения | Рассчитываем на reverse proxy | `client_max_body_size`, лимит в ASGI | 5 |
| R-09 | `/metrics` публичен | Ограничение запланировано на этап 5 | Внутренняя сеть/отдельный порт/auth | 5 |
| R-10 | Нет семейного отзыва refresh-токенов при reuse | Ротация отзывает только конкретный токен | `family_id` + отзыв всей семьи + алерт | 4/5 |
| R-13 | Нет SIEM и алертов по событиям аудита | События пишутся в БД и stdout, но не собираются и не алертятся | Отправка логов в SIEM, alert rules | — |

Закрыто в ходе ревью:

- **R-01** (timing-энумерация email) — dummy-verify в `app/services/auth_service.py`,
  тест `test_unknown_email_still_verifies_password`.
- **R-03** (отсутствие аудита) — `AuditService` пишет события auth/authz/admin
  в `audit_log` и structlog, тесты `tests/test_audit.py`.
- **R-11** (docs в production) — production-сборка на обычном FastAPI без
  `/docs` и `/openapi.json`, тест `test_docs_and_openapi_disabled_in_production`.
- **R-12** (нет теста на деактивированного пользователя) — тесты
  `test_login_inactive_user_returns_403` и
  `test_deactivated_user_access_token_rejected`.

## 8. Трассировка

Каждая угроза из раздела 6 связана с контролем в коде и, где возможно, с
тестом. Полная матрица «риск → требование ASVS → контроль → тест → результат»
ведётся в отдельном документе `docs/traceability-matrix.md` (задача 1.4).

Из 25 угроз 23 покрыты автоматическими тестами (14 полностью, 9 частично);
2 инфраструктурных пробела (T-5, SC-2) вынесены в раздел 7 и должны попасть в
риск-регистр (задача 1.6).

## 9. Пересмотр

Документ пересматривается:

- при изменении архитектуры, аутентификации или модели данных;
- при появлении нового внешнего интерфейса или типа актора;
- перед каждым релизом и не реже одного раза в квартал;
- при истечении waiver из `security-waivers.yaml`.
