# Соответствие OWASP Top 10 (2025)

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Стандарт | OWASP Top 10 2025 |
| Источник | <https://owasp.org/Top10/2025/>, <https://github.com/OWASP/Top10/tree/master/2025/docs/en> |
| Связанные документы | [Модель угроз](threat-model.md), [ASVS](asvs-compliance.md), [Реестр рисков](risk-register.md), [Data Policy](data-policy.md) |

Документ связывает каждую категорию OWASP Top 10 2025 с реализацией в коде,
тестами и остаточными рисками.

## 1. Что изменилось с 2021

| 2021 | 2025 | Комментарий |
|---|---|---|
| A01 Broken Access Control | **A01 Broken Access Control** | остаётся №1 |
| A02 Cryptographic Failures | **A04 Cryptographic Failures** | сместилась |
| A03 Injection | **A05 Injection** | сместилась |
| A04 Insecure Design | **A06 Insecure Design** | сместилась |
| A05 Security Misconfiguration | **A02 Security Misconfiguration** | поднялась на №2 |
| A06 Vulnerable and Outdated Components | **A03 Software Supply Chain Failures** | расширена до supply chain |
| A07 Identification and Authentication Failures | **A07 Authentication Failures** | переименована |
| A08 Software and Data Integrity Failures | **A08 Software or Data Integrity Failures** | без существенных изменений |
| A09 Security Logging and Monitoring Failures | **A09 Security Logging and Alerting Failures** | акцент на alerting |
| A10 Server-Side Request Forgery | — | отдельной категории нет; SSRF закрывается A01/A05 и helper'ом |

Новые акценты 2025: **software supply chain** (A03) и **mishandling of
exceptional conditions** (A10).

## 2. A01:2025 — Broken Access Control

**Риск.** Пользователь получает доступ к чужим функциям или данным.

**Реализация.**

- Ролевой доступ: `require_roles(...)` (`app/api/deps.py`), роли `admin`,
  `user`, `auditor`.
- Объектный доступ: владелец видит только свои items; `admin`/`auditor` —
  все; чужой объект возвращает **404**, а не 403 (`app/api/v1/endpoints/items.py`).
- Административные ручки отделены: `GET /users`, `PATCH /users/{id}`.
- DSR: удалить/экспортировать можно только свой аккаунт (`/users/me`).
- SSRF helper: `app/core/ssrf.py` (в 2025 SSRF не отдельная категория).

**Тесты.** `tests/test_owasp_rbac.py`, `tests/test_dsr.py`,
`tests/test_ssrf.py`.

**Остаточные риски.** Нет row-level security в БД; доступ к БД — на уровне
инфраструктуры. В dev-compose PostgreSQL опубликован на 5432 — в production
порт закрывается.

## 3. A02:2025 — Security Misconfiguration

**Риск.** Небезопасные настройки приложения, контейнера или CI.

**Реализация.**

- `SECRET_KEY` обязателен и не имеет production-default
  (`app/core/config.py`).
- `DEBUG=true` запрещён при `ENVIRONMENT=production`; окружение
  нормализуется (`model_validator`).
- В production отключены `/docs` и `/openapi.json`, приложение собирается на
  обычном `FastAPI` (`app/main.py`); development использует локальные
  Swagger-ассеты `fastapi-offline`.
- Security-заголовки: CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`
  (`app/core/security_headers.py`).
- CORS — явный allow-list, не `*` (`app/main.py`).
- Контейнер: non-root UID 10001, `HEALTHCHECK`, multi-stage, `--no-server-header`
  (`Dockerfile`, `docker/entrypoint.sh`).
- Нет default-учёток; первый администратор назначается вручную.

**Тесты.** `tests/test_production_mode.py`, `tests/test_security_headers.py`,
`tests/test_config.py`.

**Остаточные риски.** В dev-compose PostgreSQL 5432 опубликован; `/metrics`
публичен до этапа 5; базовый образ закреплён тегом, не digest (этап 6).

## 4. A03:2025 — Software Supply Chain Failures

**Риск.** Компрометация зависимости, образа, CI-action или артефакта.

**Реализация.**

- `uv.lock` фиксирует зависимости; установка `uv sync --frozen`.
- CI security pipeline (`.github/workflows/security.yml`):
  - pip-audit — SCA;
  - Bandit/Semgrep — SAST;
  - Checkov — IaC/Dockerfile;
  - Gitleaks — секреты (CLI v8.30.1, `.gitleaks.toml`);
  - Trivy — образ и конфигурация;
  - Syft — CycloneDX/SPDX SBOM;
  - `security/release_gate.py` — fail-closed gate.
- Waivers только с owner/expiry (`security-waivers.yaml`).
- Actions обновлены, `uv` закреплён на 0.13.1, `GITHUB_TOKEN` — `contents: read`,
  `persist-credentials: false`.

**Тесты.** `tests/test_release_gate.py`; CI job `scan`.

**Остаточные риски.** 53 HIGH без фикса в Debian 13 — waivers до 2027-02-28.
Actions закреплены по SHA, Docker-образы — по digest, обновления — через
Dependabot. Cosign keyless, build provenance и SBOM attestation добавлены в
`release.yml`, но первый прогон ещё не выполнен и проверка подписи перед
деплоем не автоматизирована.

## 5. A04:2025 — Cryptographic Failures

**Риск.** Слабое хранение секретов, паролей или токенов.

**Реализация.**

- Пароли — Argon2id с настройками `time_cost=3`, `memory_cost=64 MiB`,
  `parallelism=4` (`app/core/security.py`).
- Refresh-токен хранится только как SHA-256-хеш
  (`app/services/auth_service.py`).
- JWT HS256 с `iss`/`aud`/`jti`/`nbf`/`exp`; allowlist алгоритмов;
  `jti` — `secrets.token_hex(16)` (128 бит).
- TLS терминируется reverse proxy; приложение отдаёт HSTS.
- `SECRET_KEY` обязателен; секреты не в git.

**Тесты.** `tests/test_owasp_crypto.py`, `tests/test_owasp_auth.py`,
`tests/test_config.py`.

**Остаточные риски.** HS256 с общим секретом — RS256/keyless на этапе 6;
ротации `SECRET_KEY` нет; encryption at rest — ответственность платформы
(D-03).

## 6. A05:2025 — Injection

**Риск.** SQL/NoSQL/OS/шаблонные инъекции.

**Реализация.**

- SQLAlchemy 2.0, параметризованные запросы; `ilike` без конкатенации
  (`app/api/v1/endpoints/items.py`).
- Pydantic-валидация, `extra="forbid"`, ограничения длины
  (`app/schemas/`).
- Нет `eval`, `exec`, `subprocess` и динамических шаблонов.
- `validate_url_for_ssrf` ограничивает схемы и приватные IP.
- CSP ограничивает исполнение в браузере.

**Тесты.** `tests/test_owasp_injection.py`, `tests/test_input_validation.py`,
`tests/test_ssrf.py`.

**Остаточные риски.** Нет DAST (ZAP); файловых загрузок нет; DNS-rebinding
для SSRF не покрыт (V1.3.6).

## 7. A06:2025 — Insecure Design

**Риск.** Ошибки проектирования: отсутствие лимитов, слабая политика паролей,
небезопасные сценарии.

**Реализация.**

- Модель угроз STRIDE, ASVS 5.0.0, реестр рисков и decision log.
- Rate limiting: 5/minute на auth, 100/minute по умолчанию.
- Пароль: минимум 12, blocklist 4259 значений.
- Access-токен 15 минут, refresh 7 дней с ротацией.
- Anti-enumeration: единый `401`, `404` для чужих объектов, dummy-verify.
- DSR: export/delete, анонимизация аудита; retention refresh/audit.
- CI security gates и аудит.

**Тесты.** `tests/test_rate_limit.py`, `tests/test_owasp_auth.py`,
`tests/test_common_passwords.py`, `tests/test_dsr.py`.

**Остаточные риски.** Нет MFA (R-02), нет password reset (A-07 принят), нет
inactivity timeout (V7.3.1), нет lockout сверх rate limit.

## 8. A07:2025 — Authentication Failures

**Риск.** Подбор паролей, кража/повтор токенов, обход входа.

**Реализация.**

- Argon2id, rate limit, единый `401`, dummy-verify для неизвестного email.
- JWT с типом токена, подписью, `iss`/`aud`, TTL.
- Refresh rotation, SHA-256-хеш, отзыв при logout.
- `is_active` проверяется на каждом запросе; деактивация прекращает доступ.
- Смена пароля `POST /auth/password/change` с текущим паролем; refresh
  отзываются.
- Удаление аккаунта требует пароль.

**Тесты.** `tests/test_owasp_auth.py`, `tests/test_password_change.py`,
`tests/test_audit.py`, `tests/test_dsr.py`.

**Остаточные риски.** Нет MFA; password reset не реализован (A-07 принят до
2026-12-31); access-токен после смены пароля живёт до 15 минут; HS256.

## 9. A08:2025 — Software or Data Integrity Failures

**Риск.** Подмена артефактов, десериализация, отсутствие проверки целостности.

**Реализация.**

- `uv.lock`, SBOM CycloneDX/SPDX, проверка JWT-подписи.
- Нет `pickle` и небезопасной десериализации.
- Audit log фиксирует auth/authz/DSR/password/admin события.
- Gitleaks и release gate в CI.
- DSR удаляет данные каскадно и анонимизирует аудит.

**Тесты.** `tests/test_owasp_crypto.py`, `tests/test_audit.py`,
`tests/test_dsr.py`, `tests/test_release_gate.py`.

**Остаточные риски.** Cosign keyless, build provenance и SBOM attestation
описаны в `release.yml`, но workflow ещё не прогнан на теге; проверка подписи
перед деплоем не автоматизирована; SBOM в artifact не подписан отдельно.

## 10. A09:2025 — Security Logging and Alerting Failures

**Риск.** Инцидент не обнаруживается, логов недостаточно или они содержат
секреты.

**Реализация.**

- structlog JSON, redaction password/token/authorization
  (`app/core/logging.py`).
- `audit_log` + stdout: auth register/login/refresh/logout, token rejected,
  authz denied, password change, DSR export/delete, admin update.
- `/metrics` — стандартные HTTP-метрики; `/health/live`, `/health/ready`.
- Retention: refresh expiry+7 дней, audit 180 дней.

**Тесты.** `tests/test_owasp_logging.py`, `tests/test_audit.py`,
`tests/test_metrics.py`, `tests/test_retention.py`.

**Остаточные риски.** Нет SIEM и алертов (R-13); логи
30 дней хранит внешний сборщик, который пока не настроен (D-02).

## 11. A10:2025 — Mishandling of Exceptional Conditions

**Риск.** Ошибки обрабатываются небезопасно: stack trace, fail-open,
неконсистентные коды, утечка внутренних деталей.

**Реализация.**

- Pydantic возвращает `422` с описанием полей, без секретов.
- Единые `401`/`403`/`404` без внутренних деталей.
- `/health/ready` возвращает `503` при недоступности БД.
- Ошибка записи аудита логируется, но не превращает успешный запрос в `500`
  (`AuditService`).
- Rate limit возвращает `429`.
- Нет `eval`, `subprocess` и необработанных пользовательских исключений.

**Тесты.** `tests/test_input_validation.py`, `tests/test_health.py`,
`tests/test_audit.py`, `tests/test_rate_limit.py`.

**Остаточные риски.** Нет last-resort error handler (V16.5.1); нет лимита
размера тела на уровне приложения (R-08); нет circuit breaker для БД.

## 12. Ссылки

- [OWASP Top 10 2025](https://owasp.org/Top10/2025/)
- [ASVS 5.0.0](asvs-compliance.md)
- [Модель угроз](threat-model.md)
- [Реестр рисков](risk-register.md)
- [Data Policy](data-policy.md)
- [Manual Security Testing (WSTG)](manual-security-testing.md)
