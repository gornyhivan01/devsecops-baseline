# Manual Security Testing Report (WSTG)

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Методика | OWASP WSTG 4.2, выборочные кейсы для API |
| Стенд | локальный PostgreSQL 16 + uvicorn, синтетические данные |
| Инструменты | `httpx`/`curl`, SQL-проверки, автоматические pytest-тесты |
| Связанные документы | [Модель угроз](threat-model.md), [ASVS](asvs-compliance.md), [Data Policy](data-policy.md) |

## 1. Область и ограничения

Проверялись аутентификация, авторизация, сессии, инъекции, rate limiting,
security-заголовки, DSR и аудит. Это **не полный пентест**: нет DAST (ZAP),
фаззинга, проверки TLS-конфигурации на реальном edge и тестов на инфраструктуру
облака. HTTPS терминируется reverse proxy; локально использовался HTTP.

Данные — только синтетические. После прогона БД очищена
(`TRUNCATE audit_log, items, refresh_tokens, users RESTART IDENTITY CASCADE`).

## 2. Сводка

| Результат | Кол-во |
|---|---|
| PASS | 19 |
| GAP | 1 |
| N/A | 1 |
| NOTE | 1 |
| Всего кейсов | 22 |
| Дополнительно | rate limit: 6-я попытка → `429` |

## 3. Кейсы WSTG

| ID | Проверка | Процедура | Ожидание | Факт | Статус |
|---|---|---|---|---|---|
| WSTG-ATHN-01 | Передача учётных данных | Логин по HTTP на локальном стенде; в production — TLS на proxy | Пароль не в URL; HSTS | `POST /auth/login` JSON body; `Strict-Transport-Security` присутствует | ✅ PASS (HTTPS — infra) |
| WSTG-ATHN-02 | Default credentials | Проверка наличия `admin/admin`, пустых паролей | Нет дефолтных учёток | Пользователи создаются только регистрацией; админ — повышением роли в БД | ✅ PASS |
| WSTG-ATHN-03 | Lockout / brute force | 6 неверных логинов подряд | Ограничение попыток | 5 × `401`, 6-я → `429` | ✅ PASS (rate limit, без lockout) |
| WSTG-ATHN-04 | Bypass authentication | Запрос `/users/me` без токена, с `Bearer invalid`, с токеном неактивного пользователя | `401` | `401` во всех случаях; логин неактивного → `403` | ✅ PASS |
| WSTG-ATHN-06 | Browser cache | Проверка заголовков ответа | `Cache-Control: no-store` | Заголовок присутствует | ✅ PASS |
| WSTG-ATHN-07 | Weak password policy | Регистрация с `short` и `qwerty123456` | `422` | `422` для обоих | ✅ PASS |
| WSTG-ATHN-09 | Password change | `POST /auth/password/change` с текущим и новым паролем | `200`; старый пароль `401`; old refresh `401` | Совпадает; access-токен живёт до TTL | ✅ PASS |
| WSTG-ATHN-09 | Password reset | `POST /auth/reset` | Функция есть или обоснованный N/A | `404` — не реализовано; gap A-07 принят до 2026-12-31 | ⬜ GAP (accepted) |
| WSTG-IDNT-04 | Account enumeration | Логин с неверным паролем и неизвестным email | Одинаковый ответ и время | Одинаковый `401`; dummy-verify Argon2id | ✅ PASS |
| WSTG-AUTHZ-02 | Bypass authorization | `user` → `GET /users` (admin-only) | `403` | `403`, событие `authz.denied` | ✅ PASS |
| WSTG-AUTHZ-04 | IDOR | Пользователь A читает item пользователя B | `404` | `404` | ✅ PASS |
| WSTG-SESS-01 | Session schema | Запрос без токена и с изменённой подписью | `401` | `401` | ✅ PASS |
| WSTG-SESS-06 | Logout / rotation | Повторное использование старого refresh; logout и повторный refresh | `401` | rotation: `200` → `401`; logout: `200` → `401` | ✅ PASS |
| WSTG-SESS-07 | Session timeout | Access TTL 15 минут, refresh 7 дней | Истечение и `401` | Покрыто `test_owasp_auth.py`; TTL из настроек | ✅ PASS (по тестам) |
| WSTG-INPV-05 | SQL injection | `search="'; DROP TABLE items; --"` | `200`, таблица цела | `200`, `to_regclass('items') = items` | ✅ PASS |
| WSTG-INPV-01 | Reflected XSS | API отдаёт JSON, не HTML | Нет HTML-контекста | JSON + CSP; XSS неприменим | ➖ N/A |
| WSTG-BUSL-05 | Function use limits | 6 логинов за минуту | `429` после лимита | `429` на 6-й | ✅ PASS |
| WSTG-ERRH-01 | Error handling | Неверный пароль, чужая запись, невалидный токен | Generic-ошибки без stack trace | `401/403/404`, без внутренних деталей | ✅ PASS (last-resort handler — gap) |
| WSTG-CONF-07 | HSTS | Проверка заголовка | `max-age` ≥ 1 год | `max-age=31536000; includeSubDomains` | ✅ PASS (HTTPS — infra) |
| WSTG-CONF-01 | Network exposure | Порты compose: 5432/8000 | В prod БД не публична | В dev 5432 опубликован; в prod — закрыть | 🟡 NOTE (dev only) |
| DSR | Export / delete | `GET /users/me/export`, `DELETE /users/me` с неверным и верным паролем | export `200`; wrong `403`; delete `200`; повторный login `401` | Совпадает; audit анонимизирован | ✅ PASS |
| Audit | События безопасности | Проверка `audit_log` после прогона | auth/authz/DSR события | 46 событий в тестовом прогоне | ✅ PASS |

## 4. Наблюдения

### PASS

- Парольная политика: min 12 + blocklist 4259 значений.
- Единый `401` для неверного пароля и неизвестного email; dummy-verify
  выравнивает время ответа.
- RBAC и объектный доступ работают: `403` на admin-ручку, `404` на чужой item.
- Refresh-ротация и logout корректно отзывают старые токены.
- SQL-инъекция через `search` не проходит: SQLAlchemy + параметризованный `ilike`.
- Security-заголовки: CSP, HSTS, `nosniff`, `Referrer-Policy`, `no-store`.
- DSR: экспорт и удаление работают; аудит анонимизируется.
- Audit пишет auth/authz/DSR события без паролей и токенов.

### GAP / NOTE

1. **Password reset отсутствует** (WSTG-ATHN-09). Это осознанно принятый gap
   A-07 до появления SMTP/провайдера; смена пароля по текущему реализована.
2. **Нет lockout**, только rate limit. За reverse-proxy лимит зависит от
   trusted-proxy конфигурации (риск R-04).
3. **HTTPS и HSTS** зависят от reverse proxy; приложение отдаёт HSTS, но не
   терминирует TLS.
4. **`/metrics` публичен** до этапа 5.
5. **Нет last-resort error handler** (WSTG-ERRH-01, частично).
6. **PostgreSQL 5432 опубликован в dev-compose**; в production порт должен быть
   закрыт (firewall/private network).
7. **MFA отсутствует** — вне скоупа, риск R-02.
8. **Access-токен после смены пароля** действует до истечения TTL (15 минут);
   refresh-токены отзываются сразу.

## 5. Рекомендации

| Приоритет | Действие |
|---|---|
| P1 | — (A-07 принят до 2026-12-31; при появлении SMTP — реализовать reset) |
| P1 | Настроить trusted-proxy/Redis для rate limit |
| P2 | Закрыть `/metrics` и PostgreSQL в production |
| P2 | Добавить last-resort error handler |
| P2 | Настроить retention-секреты и внешний сбор логов |
| P3 | MFA / WebAuthn, DAST (ZAP) на staging |

## 6. Воспроизводимость

- Автоматические тесты: `uv run pytest` (100 passed, 7 skipped).
- Ручной прогон: локальный uvicorn + PostgreSQL 16, `httpx`/`curl`.
- Ключевые тесты: `tests/test_owasp_auth.py`, `test_owasp_rbac.py`,
  `test_owasp_injection.py`, `test_owasp_crypto.py`, `test_rate_limit.py`,
  `test_security_headers.py`, `test_dsr.py`, `test_audit.py`.
- После прогона БД очищена; артефакты — этот отчёт и CI-логи.
