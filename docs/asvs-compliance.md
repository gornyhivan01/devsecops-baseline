# Соответствие OWASP ASVS 5.0.0

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Стандарт | OWASP Application Security Verification Standard 5.0.0 |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Уровни | L1/L2, отдельные требования L3 |
| Метод | ручная проверка кода, тестов, конфигурации и CI |
| Источник требований | <https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0/en> |

## 1. Область и обозначения

Проверялись требования, применимые к API-сервису: аутентификация, сессии и
токены, авторизация, валидация, заголовки, криптография, конфигурация, защита
данных, логирование и supply chain.

**Вне области:** MFA, сброс пароля, OIDC/OAuth, WebRTC, загрузка файлов,
multi-tenancy. Для неприменимых требований приведено обоснование.

| Статус | Значение |
|---|---|
| ✅ | Compliant — контроль реализован и подтверждён тестом или проверкой |
| 🟡 | Partial — контроль есть, но остаётся ограничение или residual risk |
| ⬜ | Gap — не реализовано, занесено в план |
| ➖ | N/A — неприменимо, с обоснованием |

**Сводка:** 44 требования; ✅ 33, 🟡 7, ⬜ 2, ➖ 2.
Полностью выполнено 33 из 42 применимых (79%), с учётом частичных — 40 из 42
(95%). Пробелы: V6.4.3 (password reset), V7.3.1 (inactivity timeout).

## 2. Encoding and Sanitization (V1)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V1.2.4 | 1 | Запросы к БД используют параметризацию или ORM, защита от SQL-инъекций | ✅ | SQLAlchemy 2.0, `ilike` без конкатенации: `app/api/v1/endpoints/items.py`; `tests/test_owasp_injection.py` |
| V1.3.6 | 2 | Защита от SSRF: allowlist протоколов/доменов, запрет внутренних адресов | 🟡 | `app/core/ssrf.py` проверяет схему и приватные IP; `tests/test_ssrf.py`. Сервис не делает исходящих запросов; DNS-rebinding не покрыт |

## 3. Validation and Business Logic (V2)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V2.2.1 | 1 | Входные данные валидируются по структуре, длине и формату | ✅ | Pydantic v2, `extra="forbid"`, ограничения длин: `app/schemas/`; `tests/test_input_validation.py` |
| V2.4.1 | 2 | Anti-automation для дорогих и чувствительных вызовов | ✅ | slowapi: `5/minute` на login/register, `100/minute` по умолчанию: `app/core/rate_limit.py`; `tests/test_rate_limit.py` |

## 4. Web Frontend Security (V3)

Сервис — API; HTML-фронтенда нет. Проверены заголовки, которые применяются ко
всем ответам.

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V3.4.1 | 1 | HSTS с max-age не менее года, для L2 — includeSubDomains | ✅ | `Strict-Transport-Security: max-age=31536000; includeSubDomains`: `app/core/security_headers.py`; `tests/test_security_headers.py` |
| V3.4.2 | 1 | CORS: фиксированный origin или allowlist | ✅ | `CORSMiddleware` с `settings.cors_origins`: `app/main.py`; `tests/test_security_headers.py` |
| V3.4.3 | 2 | CSP ограничивает загрузку и выполнение контента, включает `base-uri` | 🟡 | `default-src 'none'` покрывает `object-src`, `base-uri 'none'`, `frame-ancestors 'none'`: `app/core/security_headers.py`. Нет `report-uri` (L3) и явного `object-src` |
| V3.4.6 | 2 | CSP `frame-ancestors` запрещает встраивание | ✅ | `frame-ancestors 'none'` в строгой и docs-политике: `app/core/security_headers.py`; `tests/test_security_headers.py` |

## 5. Authentication (V6)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V6.1.1 | 1 | Документация описывает rate limiting и anti-automation против credential stuffing | ✅ | `docs/threat-model.md` (S-1), `docs/architecture.md` (контроли), `app/core/rate_limit.py` |
| V6.2.1 | 1 | Пароль не короче 8 символов (рекомендуется 15) | ✅ | Минимум 12, максимум 128: `app/schemas/auth.py`; `tests/test_input_validation.py` |
| V6.2.2 | 1 | Пользователь может сменить пароль | ✅ | `POST /auth/password/change`: `app/api/v1/endpoints/auth.py`; `tests/test_password_change.py` |
| V6.2.3 | 1 | Смена пароля требует текущий и новый пароль | ✅ | `PasswordChangeRequest` + `AuthService.change_password`: `app/schemas/auth.py`, `app/services/auth_service.py`; `tests/test_password_change.py` |
| V6.2.4 | 1 | Проверка пароля по набору минимум top-3000 распространённых паролей | ✅ | Blocklist 4259 значений (SecLists top-3000 + длинные NCSC): `app/core/common_passwords.py`, `app/core/data/common_passwords.txt`; `tests/test_common_passwords.py`, `tests/test_input_validation.py` |
| V6.3.1 | 1 | Контроли против credential stuffing и brute force | ✅ | Rate limit, Argon2id, единый `401`: `app/api/v1/endpoints/auth.py`, `app/services/auth_service.py`; `tests/test_rate_limit.py`, `tests/test_owasp_auth.py` |
| V6.3.3 | 2 | MFA или комбинация факторов | ➖ | Вне скоупа этапа 1; MFA запланирована на этап 7+. Сейчас один фактор — пароль |
| V6.3.8 | 3 | Пользователя нельзя вычислить по сообщению, коду или времени ответа | ✅ | Единый `401`, `404` для чужих объектов, dummy-verify Argon2id для неизвестного email: `app/services/auth_service.py`; `tests/test_owasp_auth.py` |
| V6.4.3 | 2 | Безопасный сброс забытого пароля без обхода MFA | ⬜ | Не реализовано. WSTG-ATHN-09 → gap; план: одноразовый токен, TTL, инвалидация, уведомление |

## 6. Session Management (V7)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V7.2.1 | 1 | Проверка токена выполняется доверенным backend-сервисом | ✅ | JWT проверяется на сервере: `app/core/security.py`, `app/api/deps.py`; `tests/test_owasp_crypto.py` |
| V7.3.1 | 2 | Inactivity timeout с повторной аутентификацией | ⬜ | Есть только absolute TTL: access 15 минут, refresh 7 дней. Inactivity timeout не реализован; план — отдельная настройка/сессия |
| V7.4.1 | 1 | После logout/истечения сессия больше не используется | 🟡 | Logout отзывает refresh-токен: `app/services/auth_service.py`; `tests/test_owasp_auth.py`. Access-токен остаётся валиден до истечения 15 минут (stateless JWT) |
| V7.4.2 | 1 | При деактивации/удалении аккаунта все сессии прекращаются | ✅ | `is_active` проверяется на каждом запросе: `app/api/deps.py`; `tests/test_owasp_auth.py::test_deactivated_user_access_token_rejected` |

## 7. Authorization (V8)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V8.2.1 | 1 | Function-level доступ ограничен явными правами | ✅ | `require_roles(...)`: `app/api/deps.py`, `app/api/v1/endpoints/users.py`; `tests/test_owasp_rbac.py` |
| V8.2.2 | 1 | Data-specific доступ ограничен владельцем/правами (IDOR/BOLA) | ✅ | Проверка `owner_id`, `404` для чужих items: `app/api/v1/endpoints/items.py`; `tests/test_owasp_rbac.py` |
| V8.2.3 | 2 | Field-level доступ ограничен по роли | 🟡 | `/users/me` игнорирует `role`; `role`/`is_active` меняет только admin: `app/api/v1/endpoints/users.py`; `tests/test_owasp_rbac.py`. Формальной матрицы полей пока нет |
| V8.3.2 | 3 | Изменения прав применяются немедленно | ✅ | Роль читается из БД, а не из JWT; `is_active` проверяется на каждом запросе: `app/api/deps.py`; `tests/test_owasp_auth.py` |

## 8. Self-contained Tokens (V9)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V9.1.1 | 1 | Подпись или MAC проверяется до принятия содержимого токена | ✅ | `decode_token` проверяет подпись HS256: `app/core/security.py`; `tests/test_owasp_crypto.py` |
| V9.1.2 | 1 | Используется allowlist алгоритмов | ✅ | `VALID_ALGORITHMS`, `settings.jwt_algorithm`: `app/core/security.py` |
| V9.2.2 | 2 | Проверяется тип токена и его назначение | ✅ | `type=access`/`type=refresh` и отдельные проверки: `app/api/deps.py`, `app/services/auth_service.py` |
| V9.2.3 | 2 | Проверяется audience токена | ✅ | `jwt_audience` в `decode_token`: `app/core/security.py`; `tests/test_owasp_crypto.py` |

## 9. Cryptography (V11)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V11.4.2 | 2 | Пароли хранятся с использованием вычислительно дорогой KDF | ✅ | Argon2id, параметры в настройках: `app/core/security.py`, `app/core/config.py`; `tests/test_owasp_crypto.py` |
| V11.5.1 | 2 | Непредсказуемые значения — CSPRNG, не менее 128 бит | ✅ | `jti = secrets.token_hex(16)` (128 бит, 32 hex-символа): `app/core/security.py`; `tests/test_owasp_crypto.py` |

## 10. Secure Communication (V12)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V12.2.1 | 1 | TLS для всех внешних HTTP-соединений, без fallback на HTTP | ➖ | TLS терминируется на reverse proxy (вне приложения); HSTS включён: `app/core/security_headers.py`. Требование закрывается на уровне инфраструктуры |

## 11. Configuration (V13)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V13.3.1 | 2 | Секреты хранятся в защищённом хранилище | 🟡 | `SECRET_KEY` обязателен, секреты не в git: `app/core/config.py`, `.env.example`. Vault/secret manager не используется; план — этап 5/6 |
| V13.4.2 | 2 | Debug-режим отключён во всех production-компонентах | ✅ | `model_validator` запрещает `DEBUG=true` при `ENVIRONMENT=production`; docs/OpenAPI отключены: `app/core/config.py`, `app/main.py`; `tests/test_production_mode.py` |

## 12. Data Protection (V14)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V14.1.1 | 2 | Все чувствительные данные идентифицированы и классифицированы по уровням | ✅ | `docs/data-policy.md`, раздел 3: Public / Internal / PII / Restricted |
| V14.1.2 | 2 | Для уровней защиты определены требования | ✅ | `docs/data-policy.md`, разделы 5–9: retention, доступ, меры защиты |
| V14.2.2 | 2 | Чувствительные данные не кэшируются серверными компонентами | ✅ | `Cache-Control: no-store` на всех ответах; серверного кэша нет: `app/core/security_headers.py`; `tests/test_security_headers.py` |
| V14.2.6 | 3 | Возвращается минимум чувствительных данных | ✅ | Пароль и хеш не попадают в ответы; список пользователей — только admin: `app/schemas/user.py`, `app/api/v1/endpoints/users.py`; `tests/test_owasp_auth.py`, `tests/test_owasp_rbac.py` |
| V14.2.7 | 3 | Retention-классификация и автоматическое удаление устаревших данных | 🟡 | Политика и сроки — `docs/data-policy.md`; БД очищается `RetentionService` + `retention.yml`, внешние логи пока не собираются (D-02) |

## 13. Secure Coding and Architecture (V15)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V15.1.2 | 2 | Ведётся SBOM всех сторонних библиотек | ✅ | Syft формирует CycloneDX и SPDX в `.github/workflows/security.yml`; отчёты — артефакты |

## 14. Security Logging and Error Handling (V16)

| ID | L | Требование | Статус | Реализация и доказательства |
|---|---|---|---|---|
| V16.2.5 | 2 | Логирование чувствительных данных соответствует уровню защиты | ✅ | `redact` удаляет password/token/authorization: `app/core/logging.py`; `tests/test_owasp_logging.py` |
| V16.3.1 | 2 | Логируются успешные и неуспешные аутентификации | ✅ | `AuditService` пишет `auth.register/login/refresh/logout` в `audit_log` и structlog: `app/services/audit_service.py`, `app/services/auth_service.py`; `tests/test_audit.py` |
| V16.3.2 | 2 | Логируются неуспешные попытки авторизации | ✅ | `require_roles` пишет `authz.denied` с ролью, путём и методом: `app/api/deps.py`; `tests/test_audit.py` |
| V16.5.1 | 2 | Потребитель получает generic-ошибку без stack trace и секретов | 🟡 | FastAPI возвращает generic `500`; Pydantic раскрывает только имена полей. Кастомного last-resort обработчика нет |

## 15. Пробелы и улучшения

| ID | Что улучшить | Приоритет |
|---|---|---|
| V6.4.3 | Password reset с одноразовым токеном и TTL | P1 |
| V7.3.1 | Inactivity timeout для сессии | P2 |
| V14.2.7 | Планировщик retention для audit/refresh/логов | P1 |
| V1.3.6 | Защита от DNS-rebinding при исходящих запросах | P3 |
| V3.4.3 | Явный `object-src 'none'` и `report-uri` | P2 |
| V7.4.1 | Сократить окно жизни access-токена или добавить denylist | P2 |
| V8.2.3 | Формализовать матрицу field-level доступа | P2 |
| V13.3.1 | Перейти на secret manager/Vault | P3 |
| V16.5.1 | Добавить last-resort error handler | P2 |

V6.2.4, V11.5.1 и V13.4.2 закрыты P1-hardening: blocklist паролей, CSPRNG `jti`,
запрет `DEBUG=true` в production. V16.3.1 и V16.3.2 закрыты аудитом.

## 16. Пересмотр

Документ пересматривается при изменении аутентификации, авторизации, модели
данных, конфигурации или CI, а также перед каждым релизом. Связь требований с
угрозами и тестами — в [traceability-matrix.md](traceability-matrix.md).
