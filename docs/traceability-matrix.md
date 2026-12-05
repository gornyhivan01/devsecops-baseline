# Матрица трассировки

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Связанные документы | [Модель угроз](threat-model.md), [ASVS 5.0.0](asvs-compliance.md) |
| Метод | угроза → требование ASVS → контроль → тест → результат |

## 1. Как читать матрицу

Каждая угроза из [модели угроз](threat-model.md) связана с требованием ASVS,
контролем в коде и тестом. Если прямого теста нет, это явно указано и вынесено
в раздел 3.

| Статус | Значение |
|---|---|
| ✅ | Угроза закрыта контролем, есть прямой тест |
| 🟡 | Контроль есть, но остаётся residual risk |
| ⬜ | Прямого контроля/теста нет — пробел, нужен план |

**Сводка:** 25 угроз; ✅ 14, 🟡 9, ⬜ 2. С тестом связано 23 угрозы (14 полностью,
9 частично); у 2 угроз прямого теста нет.

## 2. Матрица

| Угроза | ASVS | Контроль | Тест | Статус |
|---|---|---|---|---|
| S-1 Brute force / credential stuffing | V6.3.1, V2.4.1, V6.1.1, V6.2.4 | Rate limit 5/min, Argon2id, blocklist паролей, единый `401` | `tests/test_rate_limit.py`, `tests/test_owasp_auth.py`, `tests/test_common_passwords.py` | ✅ |
| S-2 Подделка/изменение JWT | V9.1.1, V9.1.2, V9.2.2, V9.2.3 | Подпись, allowlist алгоритмов, `type`, `aud` | `tests/test_owasp_crypto.py` | ✅ |
| S-3 Кража/повтор refresh-токена | V7.2.1, V7.4.1, V9.1.1 | Ротация, SHA-256-хеш, `revoked_at`, `jti` | `tests/test_owasp_auth.py` | 🟡 residual R-10: нет family revocation |
| T-1 Mass assignment / эскалация роли | V8.2.3, V2.2.1 | `extra="forbid"`, `/me` игнорирует `role`, RBAC | `tests/test_input_validation.py`, `tests/test_owasp_rbac.py` | ✅ |
| T-2 IDOR | V8.2.1, V8.2.2 | Проверка владельца, `404` для чужих items | `tests/test_owasp_rbac.py` | ✅ |
| T-3 SQL-инъекция | V1.2.4, V2.2.1 | SQLAlchemy, параметризованный `ilike` | `tests/test_owasp_injection.py` | ✅ |
| T-4 Подмена `role`/`sub` в JWT | V9.1.1, V8.3.2 | Подпись, роль из БД, `is_active` | `tests/test_owasp_crypto.py`, `tests/test_owasp_rbac.py` | ✅ |
| T-5 Изменение `refresh_tokens` в БД | V8.2.2, V14.2.2 | Доступ к БД вне приложения; хеш токена | — (инфраструктурный контроль) | ⬜ |
| R-1 Нет доказательств действий admin | V16.3.1, V16.3.2 | `audit_log` + structlog, события auth/authz/admin | `tests/test_audit.py` | ✅ |
| R-2 Инцидент не замечают | V16.3.1, V16.3.2, V16.5.1 | События аудита есть; SIEM/алертов нет | `tests/test_audit.py`, `tests/test_metrics.py` | 🟡 |
| I-1 Энумерация пользователей | V6.3.8 | Единый `401`, `404`, dummy-verify | `tests/test_owasp_auth.py`, `tests/test_owasp_rbac.py` | ✅ |
| I-2 Секреты/PII в логах | V16.2.5 | Redaction password/token/authorization | `tests/test_owasp_logging.py` | ✅ |
| I-3 Docs/OpenAPI в production | V13.4.2 | В production — обычный FastAPI без docs | `tests/test_production_mode.py` | ✅ |
| I-4 Публичный `/metrics` | V13.4.2 | Только стандартные HTTP-метрики; ограничение — этап 5 | `tests/test_metrics.py` (только контракт) | 🟡 |
| I-5 PII в ответах | V14.2.6 | `UserRead` без пароля; список — только admin | `tests/test_owasp_auth.py`, `tests/test_owasp_rbac.py` | ✅ |
| I-6 Уязвимости образа/пакетов | V15.1.2 | Trivy, SBOM, waivers; 53 HIGH без фикса | `tests/test_release_gate.py` | 🟡 |
| D-1 Обход rate limit за proxy | V2.4.1 | slowapi по IP; trusted proxy/Redis нет | `tests/test_rate_limit.py` | 🟡 |
| D-2 Большой payload / дорогой Argon2 | V2.4.1, V2.2.1 | Лимиты Pydantic, 5/min, Argon2 64 MiB | `tests/test_input_validation.py`, `tests/test_rate_limit.py` | 🟡 |
| D-3 Исчерпание соединений БД | V16.5.1 | `pool_pre_ping`, readiness, закрытие сессии | `tests/test_health.py`, `tests/test_db_session.py` | 🟡 |
| E-1 Обход RBAC | V8.2.1, V8.3.2 | `require_roles`, роль из БД | `tests/test_owasp_rbac.py` | ✅ |
| E-2 Access-токен деактивированного | V7.4.2, V8.3.2 | `is_active` на каждом запросе; удаление аккаунта | `tests/test_owasp_auth.py::test_deactivated_user_access_token_rejected`, `tests/test_dsr.py` | ✅ |
| E-3 Компрометация admin-аккаунта | V6.3.1, V6.3.3 | Argon2id, rate limit; MFA/аудита нет | `tests/test_owasp_auth.py` | 🟡 |
| SC-1 Уязвимая/вредоносная зависимость | V15.1.2 | `uv.lock`, pip-audit, SBOM, gate | `tests/test_release_gate.py` | ✅ |
| SC-2 Подмена CI-action/образа | V15.1.2 | SHA/digest pinning, Dependabot, `security/check_pinning.py`, синхронный `workflow-ref` | `security/check_pinning.py`, `security/check_reusable_ref.py`; `scan` | ✅ |
| SC-3 Секрет в истории git | V16.2.5, V15.1.2 | Gitleaks с `fetch-depth: 0` | — (проверяется пайплайном) | 🟡 |

## 3. Пробелы

| Угроза | Чего не хватает | План | Приоритет |
|---|---|---|---|
| T-5 | Контроль доступа к БД и аудит изменений | Отдельный DBA-доступ, шифрование at rest, аудит БД | P2 |
| SC-2 | Pinning actions по SHA и базового образа по digest | Выполнено: SHA/digest + Dependabot + `check_pinning.py` + `check_reusable_ref.py` | ✅ |

## 4. Частичные покрытия

| Угроза | Residual risk | План |
|---|---|---|
| S-3 | Нет отзыва всей семьи refresh-токенов при reuse | `family_id` + отзыв семьи + алерт (R-10) |
| I-4 | `/metrics` доступен публично до этапа 5 | Внутренняя сеть/отдельный порт/auth |
| I-6 | 53 HIGH без фикса в Debian 13 | Waivers до 2027-02-28, смена базового образа |
| D-1 | Нет trusted-proxy и общего Redis-хранилища лимитов | Настройка proxy + Redis |
| D-2 | Нет лимита размера тела на уровне приложения | `client_max_body_size`/ASGI-лимит |
| D-3 | Нет явных pool size/timeout | Настройки пула и таймауты |
| E-3 | Нет MFA | MFA (вне scope); аудит admin-действий уже есть |
| R-2 | Нет SIEM и алертов по событиям аудита | Сбор логов + alert rules (вне scope) |
| SC-3 | Gitleaks-демо и локальный тест не автоматизированы | Демо-сценарий secret leak (P1) |

## 5. Поддержание матрицы

Матрица обновляется одновременно с:

- изменением [модели угроз](threat-model.md);
- добавлением/изменением требования в [ASVS-документе](asvs-compliance.md);
- изменением контроля или теста;
- закрытием residual risk или waiver.

Автоматической проверки полноты матрицы пока нет; в будущем можно добавить
скрипт, который сверяет ID угроз из threat-model с этой таблицей.
