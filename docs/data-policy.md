# Политика обработки данных (Data Policy)

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Владелец | `gornyhivan01` |
| Связанные документы | [Модель угроз](threat-model.md), [ASVS](asvs-compliance.md), [Реестр рисков](risk-register.md), [Архитектура](architecture.md) |

## 1. Цель и область

Документ описывает, какие данные сервис собирает, зачем, где хранит, сколько
хранит и как защищает. Проект учебный: используются только синтетические данные,
реальные PII и секреты в репозиторий не попадают.

**В области:** PostgreSQL-данные, audit-логи, application-логи, метрики,
CI-артефакты, секреты, резервные копии.

**Вне области:** инфраструктура облака, физическая безопасность, SIEM,
юридически значимый процесс ответа на запросы субъектов данных.

## 2. Принципы

1. **Data minimisation** — собираем только email, full_name и пароль; ничего
   лишнего (телефон, адрес, дата рождения, геолокация) нет.
2. **Purpose limitation** — данные используются для аутентификации, профиля,
   пользовательских items, безопасности и аудита.
3. **Storage limitation** — у каждого типа данных есть срок хранения (раздел 5).
4. **Security by design/default** — Argon2id, короткий access-токен, RBAC,
   анти-энумерация, аудит, redaction логов.
5. **Accountability** — решения и риски фиксируются в
   [журнале решений](decision-log.md) и [реестре рисков](risk-register.md).

## 3. Классификация данных

| Уровень | Что входит | Правила |
|---|---|---|
| **Public** | README, docs, OpenAPI вне production | можно публиковать |
| **Internal** | метрики, SBOM, security-отчёты CI, timestamps | доступ по необходимости |
| **Confidential / PII** | email, full_name, items, IP, user-agent, audit-события | шифрование в transit, ограниченный доступ, retention |
| **Restricted** | пароли/хеши, refresh-токены/хеши, `SECRET_KEY`, пароль БД | только сервис/оператор, не логировать |

### 3.1 Поля БД

| Таблица.Поле | Класс | Назначение | Retention |
|---|---|---|---|
| `users.id` | Internal (псевдоним) | идентификатор | до удаления аккаунта |
| `users.email` | PII | вход, уникальность | до удаления аккаунта |
| `users.full_name` | PII | профиль | до удаления/изменения |
| `users.hashed_password` | Restricted | проверка пароля | до смены пароля/удаления |
| `users.role`, `is_active` | Internal | RBAC | до удаления |
| `users.created_at`, `updated_at` | Internal | аудит/сортировка | до удаления |
| `items.owner_id` | Internal (псевдоним) | владение | до удаления item/аккаунта |
| `items.title`, `description` | Confidential (может содержать PII) | пользовательский контент | до удаления item/аккаунта |
| `items.created_at`, `updated_at` | Internal | аудит | до удаления |
| `refresh_tokens.jti` | Restricted | идентификатор сессии | до expiry + 7 дней |
| `refresh_tokens.token_hash` | Restricted | проверка refresh | до expiry + 7 дней |
| `refresh_tokens.expires_at`, `revoked_at` | Internal | жизненный цикл | до expiry + 7 дней |
| `refresh_tokens.replaced_by_jti` | Internal | аудит ротации | до expiry + 7 дней |
| `audit_log.event`, `outcome` | Internal | безопасность | 180 дней |
| `audit_log.actor_id`, `target_user_id` | Internal (псевдоним) | кто/кого | 180 дней |
| `audit_log.email` | PII | безопасность/расследование | 180 дней |
| `audit_log.ip_address`, `user_agent` | PII | безопасность | 180 дней |
| `audit_log.details` | Internal/Confidential | причина, роль, путь | 180 дней |

### 3.2 Вне БД

| Данные | Класс | Retention | Где |
|---|---|---|---|
| Access-токен | Restricted | 15 минут | память клиента, не хранится на сервере |
| Refresh-токен | Restricted | 7 дней | клиент; в БД только SHA-256-хеш |
| Application-логи (stdout) | Internal/Confidential | 30 дней | внешний сборщик логов |
| Audit-события (stdout) | Confidential | 30 дней в логах, 180 дней в БД | stdout + `audit_log` |
| Метрики `/metrics` | Internal | 30 дней (этап 7) | Prometheus |
| Security-отчёты CI | Internal | 14 дней | GitHub artifacts |
| SBOM (CycloneDX/SPDX) | Internal | 14 дней | GitHub artifacts |
| `SECRET_KEY`, пароль БД | Restricted | до ротации | env/secret manager |
| Резервные копии PostgreSQL | Restricted | 30 дней | volume/платформа |

## 4. Потоки данных

```mermaid
flowchart LR
    C[Клиент] -->|HTTPS: email, password, full_name, items| API[FastAPI]
    API -->|PII, хеши| DB[(PostgreSQL)]
    API -->|audit_event: email, IP, outcome| LOG[stdout / сборщик]
    API -->|HTTP-метрики без PII| METRICS["/metrics"]
    CI[GitHub Actions] -->|SBOM, security-отчёты| ART[Artifacts 14 дней]
    DB -->|backup| BKP[(Резервная копия)]
```

Правила:

- пароль и refresh-токен передаются только в теле запроса, access-токен — в
  заголовке `Authorization`; в URL и query string их нет;
- в БД не хранятся открытые пароли и refresh-токены — только хеши;
- в аудит не попадают пароли, токены и их хеши;
- метрики не содержат email, IP, user-agent и идентификаторы пользователей.

## 5. Retention и удаление

| Данные | Срок | Механизм | Статус |
|---|---|---|---|
| `users` | до удаления аккаунта | удаления аккаунта нет | ⬜ gap D-01 |
| `items` | до удаления item/аккаунта | `DELETE /items/{id}`, `ON DELETE CASCADE` | ✅ |
| `refresh_tokens` | expiry + 7 дней | `purge_expired_tokens`, но нет планировщика | ⬜ gap D-02 |
| `audit_log` | 180 дней | автоматической очистки нет | ⬜ gap D-02 |
| Application-логи | 30 дней | внешний сборщик, не настроен | ⬜ gap D-02 |
| Метрики | 30 дней | Prometheus retention, этап 7 | ⬜ план |
| CI-артефакты | 14 дней | `retention-days: 14` | ✅ |
| Резервные копии | 30 дней | политика не настроена | ⬜ gap D-03 |
| Секреты | 90 дней/при компрометации | ротации нет | ⬜ gap D-03 |

**Удаление аккаунта.** Отдельной ручки нет. При удалении пользователя items и
refresh-токены удаляются каскадно, а `audit_log.actor_id/target_user_id`
становятся `NULL`; email в audit сохраняется для расследования. Для erasure-
запроса нужен процесс редактирования/удаления audit-email — это gap D-01.

## 6. Минимизация и запреты

- не собираем телефон, адрес, дату рождения, геолокацию, платёжные данные;
- не используем аналитику, трекеры и внешние CDN; Swagger-ассеты локальные;
- не логируем тела запросов, пароли, токены, cookie и `Authorization`;
- в тестах и фикстурах — только синтетические email/имена;
- в репозитории нет `.env` и секретов; Gitleaks проверяет историю;
- items создаёт сам пользователь; ответственность за PII в тексте — на нём.

## 7. Доступ

| Роль | Доступ к данным |
|---|---|
| Anonymous | health, metrics (до этапа 5) |
| `user` | свой профиль и свои items |
| `auditor` | чтение всех items, без изменения |
| `admin` | пользователи, роли, все items |
| Оператор | БД, секреты, audit_log (по необходимости) |
| CI | код, тесты, security-отчёты; без прод-БД |

RBAC и объектный доступ описаны в [архитектуре](architecture.md). Доступа к
audit_log через API нет — только у оператора БД.

## 8. GDPR-маппинг

| Статья | Требование | Реализация | Статус |
|---|---|---|---|
| 5(1)(a) | законность, справедливость, прозрачность | политика и документация; публичной privacy notice нет | 🟡 D-04 |
| 5(1)(b) | ограничение цели | данные используются для auth/профиля/items/безопасности | ✅ |
| 5(1)(c) | минимизация | только email, full_name, пароль | ✅ |
| 5(1)(d) | точность | `PATCH /users/me` для имени; email не меняется | 🟡 |
| 5(1)(e) | ограничение хранения | retention-таблица; автоматизация неполная | 🟡 D-02 |
| 5(1)(f) | целостность и конфиденциальность | Argon2id, TLS, RBAC, аудит, redaction | ✅ |
| 5(2) | подотчётность | decision log, risk register, этот документ | ✅ |
| 25 | privacy by design/default | минимизация, псевдонимы, хеши, RBAC, 404 | ✅ |
| 32 | безопасность обработки | Argon2id, JWT, rate limit, аудит, CI-сканеры | ✅ |
| 15 | доступ субъекта | `GET /users/me`, `GET /items`; экспорта нет | 🟡 D-01 |
| 17 | удаление («право быть забытым») | удаления аккаунта нет | ⬜ D-01 |
| 20 | переносимость | экспорта нет | ⬜ D-01 |
| 30 | записи об обработке | этот документ + audit_log | 🟡 |
| 33 | уведомление об утечке | процесса/72h-регламента нет | ⬜ D-04 |

## 9. Меры защиты (GDPR Art. 32)

- TLS на edge, HSTS; пароли — Argon2id; refresh — SHA-256-хеш и ротация;
- короткий access-токен, RBAC, объектный доступ, 404 anti-enumeration;
- rate limiting, security headers, CORS allow-list;
- audit_log с actor/target/IP/user-agent; redaction секретов в логах;
- CI: pip-audit, Bandit, Semgrep, Trivy, Gitleaks, SBOM, release gate;
- резервное копирование и шифрование at rest — ответственность платформы,
  в приложении не реализовано (D-03).

## 10. Третьи стороны

| Сервис | Данные | Примечание |
|---|---|---|
| GitHub | код, CI-логи, artifacts | публичный репозиторий; PII нет |
| PyPI | зависимости | без пользовательских данных |
| Docker Hub / GHCR | базовые образы | без PII |
| Trivy DB, Semgrep registry | сигнатуры правил | без PII |
| Внешние CDN | — | не используются, Swagger локальный |

## 11. Пробелы и план

| ID | Пробел | План | Приоритет |
|---|---|---|---|
| D-01 | Нет удаления аккаунта, экспорта и процесса DSR | `DELETE /users/me`, export, redaction audit | P1 |
| D-02 | Нет планировщика retention для refresh/audit/логов | cron/worker + политика 7/180/30 дней | P1 |
| D-03 | Нет шифрования at rest и политики backup | disk encryption, backup retention 30 дней | P2 |
| D-04 | Нет публичной privacy notice и процесса breach notification | страница/privacy notice, incident runbook | P2 |

## 12. Пересмотр

Политика пересматривается ежеквартально, перед релизом/handover, при изменении
модели данных, retention или законодательных требований.
