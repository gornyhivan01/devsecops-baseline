# Журнал решений (Decision Log)

Документ фиксирует архитектурные и операционные решения. Для исключений из
правил обязательны владелец, причина, срок действия и компенсирующие меры —
иначе исключение превращается в постоянный обход контроля.

Каждое исключение оформляется **отдельной ADR** и не переписывает предыдущие:
история должна показывать, когда и почему правило ослаблялось.

| ID | Дата | Решение | Статус |
|---|---|---|---|
| ADR-001 | 2026-11-28 | Стек: FastAPI + async SQLAlchemy 2.0 + PostgreSQL | принято |
| ADR-002 | 2026-11-28 | Argon2id для хранения паролей | принято |
| ADR-003 | 2026-11-28 | JWT HS256, access 15 минут, refresh 7 дней с ротацией | принято |
| ADR-004 | 2026-11-28 | Чужой объект возвращает 404, а не 403 | принято |
| ADR-005 | 2026-11-28 | Swagger UI и ассеты — локально, без CDN | принято |
| ADR-006 | 2026-11-28 | Временное снижение required approvals для мержа PR #6 | закрыто |
| ADR-007 | 2026-11-28 | Dummy-verify для неизвестного email (timing-энумерация) | принято |
| ADR-008 | 2026-11-28 | Security pipeline: Semgrep, Syft, waivers; reusable — позже | принято; reusable — ADR-017 |
| ADR-009 | 2026-11-28 | Исключение по review на этапе разработки (текущие PR) | закрыто |
| ADR-010 | 2026-11-28 | Required approvals = 0 на период разработки | действует |
| ADR-011 | 2026-11-28 | P1 hardening: blocklist паролей, CSPRNG jti, запрет DEBUG в production | принято |
| ADR-012 | 2026-11-28 | Data policy: классификация, retention, GDPR-маппинг | принято |
| ADR-013 | 2026-11-28 | DSR: self-deletion/export и retention refresh/audit | принято |
| ADR-014 | 2026-11-28 | Password change по текущему; password reset — принятый gap A-07 | принято |
| ADR-015 | 2026-11-28 | Retention: локальный cron, workflow_dispatch для staging | принято |
| ADR-016 | 2026-11-28 | Release: GHCR, Cosign keyless, build provenance и SBOM attestation | принято |
| ADR-017 | 2026-11-28 | Reusable security workflow через `workflow_call` | выполнено |
| ADR-018 | 2026-11-28 | Handover: approvals=1, private visibility, Code Owners | принято; visibility изменена ADR-019 |
| ADR-019 | 2026-11-28 | Public visibility до сдачи, private после | принято |
| ADR-020 | 2026-11-28 | Pinning actions/образов, Dependabot и скан release-digest | принято |
| ADR-021 | 2026-12-05 | Единый commit SHA для reusable workflow и gate-скриптов | принято |

## ADR-001. Стек: FastAPI + async SQLAlchemy 2.0 + PostgreSQL

**Контекст.** Нужен эталонный Python-сервис с OpenAPI, строгой валидацией,
асинхронным I/O и полноценными ограничениями БД.

**Решение.** FastAPI + Pydantic v2, SQLAlchemy 2.0 в async-режиме с `asyncpg`,
PostgreSQL 16, Alembic.

**Последствия.** OpenAPI генерируется автоматически, валидация декларативная,
запросы к БД не блокируют event loop. Цена — асинхронность во всех слоях и
отдельные тесты на диалектные особенности PostgreSQL.

**Ссылки.** [architecture.md](architecture.md), ADR-01…03 в архитектуре.

## ADR-002. Argon2id для паролей

**Контекст.** Пароли нельзя хранить в открытом виде или быстрым хешем без соли.

**Решение.** Argon2id через `argon2-cffi`, параметры вынесены в настройки:
`time_cost=3`, `memory_cost=65536` КиБ, `parallelism=4`.

**Последствия.** Перебор по украденной базе дорогой, соль уникальна для каждого
пароля. Проверка пароля требует памяти и времени — это учтено rate limit-ом.

**Ссылки.** `app/core/security.py`, `tests/test_owasp_crypto.py`.

## ADR-003. JWT HS256 и refresh-сессии

**Контекст.** Нужны короткоживущий доступ и возможность отзыва сессии.

**Решение.** Access-токен HS256 на 15 минут с claims `iss`/`aud`/`jti`/`nbf`/`exp`
и `type=access`. Refresh-токен на 7 дней хранится в БД только как SHA-256-хеш,
ротируется при обновлении, отзывается при logout.

**Последствия.** Сервер не хранит access-сессии, но refresh-сессии отзываемы.
HS256 использует общий секрет; переход на RS256/keyless — этап 6.

**Ссылки.** `app/core/security.py`, `app/services/auth_service.py`,
`tests/test_owasp_auth.py`.

## ADR-004. Чужой объект возвращает 404

**Контекст.** `403` на чужой `item` подтверждает его существование.

**Решение.** Для пользователя без прав на объект возвращать `404`, как будто
объекта нет.

**Последствия.** Меньше информации для энумерации; цена — менее точная
диагностика для клиента. Для администратора и аудитора доступ остаётся явным.

**Ссылки.** `app/api/v1/endpoints/items.py`, `tests/test_owasp_rbac.py`.

## ADR-005. Swagger UI и ассеты локально

**Контекст.** Загрузка Swagger UI с CDN — дополнительный supply-chain и
приватностный риск, а также зависимость от сети.

**Решение.** `fastapi-offline` отдаёт ассеты с собственного пути
`/static-offline-docs`; CSP для docs разрешает только `'self'`.

**Последствия.** Работает offline/air-gapped, нет внешних запросов из docs.
Документация отключается в `production`.

**Ссылки.** `app/main.py`, `app/core/security_headers.py`,
`tests/test_security_headers.py`.

## ADR-006. Временное снижение required approvals для мержа PR #6

**Контекст.** PR #6 (security pipeline) прошёл все проверки: `scan`, `ruff`,
`mypy`, `pytest`, `integration`. Ruleset `protect-main` требовал 1 approving
review от пользователя с write-доступом. Автор PR — `gornyhivan01`; GitHub
запрещает одобрять собственный PR. Второй code owner `@reSSSno` был недоступен
в момент мержа.

**Решение.** Однократно снизить `Required approvals` с 1 до 0, смержить PR #6,
сразу вернуть 1. Bypass-актёры в ruleset не добавлялись.

| Параметр | Значение |
|---|---|
| Pull Request | #6 «Add DevSecOps security pipeline» |
| Merge commit | `1586771` |
| Время мержа | 2026-11-28T13:36:23Z |
| Изменение ruleset | `Required approvals: 1 → 0 → 1` |
| Bypass-актёры | не добавлялись |
| Компенсирующие меры | все статус-чеки зелёные; security gate пройден; diff ограничен security pipeline; требование восстановлено сразу после мержа |
| Остаточный риск | один merge без независимого ревью |
| Статус | закрыто, one-time; для следующих PR требуется approval |

**Последствия.** Merge не блокировал поставку, но процесс был ослаблен на один
PR. В отчёте это фиксируется как исключение с компенсирующими мерами, а не как
новая норма. Следующие изменения (включая timing-фикс) требуют независимого
одобрения.

**Ссылки.** [PR #6](https://github.com/gornyhivan01/devsecops-baseline/pull/6),
`README-SECURITY.md`.

## ADR-007. Dummy-verify для неизвестного email

**Контекст.** При ревью threat model обнаружено: в `AuthService.login`
условие `if user is None or not verify_password(...)` из-за short-circuit не
выполняло Argon2-проверку для неизвестного email. Сообщение об ошибке было
одинаковым, но время ответа различалось — оставалась timing-энумерация
пользователей.

**Решение.** Для `user is None` выполнять `verify_password` против кэшированного
Argon2id-хеша случайного пароля. Хеш прогревается при старте приложения, чтобы
первый запрос не выделялся по времени.

**Последствия.** Время ответа для неизвестного email сопоставимо с неверным
паролем. API и схема БД не меняются. Добавлены тесты: `401` для неизвестного
email, факт вызова `verify_password`, `403` для неактивного пользователя.

**Статус.** Принято: PR #9, merge commit `654ed5d` (2026-11-28T14:07:54Z).

**Ссылки.** `app/services/auth_service.py`, `app/main.py`,
`tests/test_owasp_auth.py`, [threat-model.md](threat-model.md) (I-1, R-01).

## ADR-008. Security pipeline: Semgrep, Syft, waivers

**Контекст.** Нужен fail-closed pipeline для SAST, SCA, IaC, секретов,
контейнера и SBOM. Кейс требует «reusable», но второй сервис-потребитель пока
отсутствует.

**Решение.**

- SAST: Bandit + Semgrep (`p/python`, `p/security-audit`) вместо CodeQL на этом
  этапе;
- SCA: pip-audit по `uv export`;
- контейнер: Trivy (vuln/misconfig/secret);
- SBOM: Syft, CycloneDX и SPDX;
- gate: `security/release_gate.py`, waivers только с `owner` и `expires_at`;
- reusable workflow вынести в отдельный репозиторий позже, когда появится
  второй потребитель (этап 4.1 роадмапа).

**Последствия.** Pipeline работает в одном репозитории и проверяется на каждом
PR. 13 CVE без фикса в Debian 13 приняты как waivers до 2027-02-28. CodeQL и
reusable-вынос остаются задачами следующих этапов; выбор Semgrep зафиксирован,
чтобы не дублировать SAST.

**Обновление (2026-11-28).** Reusable workflow вынесен в
`gornyhivan01/devsecops-workflows@v1.0.0`; см. ADR-017.

**Ссылки.** `.github/workflows/security.yml`, `security/release_gate.py`,
`security-waivers.yaml`, [README-SECURITY.md](../README-SECURITY.md).

## ADR-009. Исключение по review на этапе разработки

**Контекст.** В работе находятся две ветки, автор обеих — `gornyhivan01`:
`fix/auth-timing` (устранение timing-энумерации) и `docs/decision-log`
(журнал решений и статус этапа 4). Ruleset `protect-main` требует одно
одобрение от пользователя с write-доступом; GitHub не позволяет автору
одобрить собственный PR, а второй code owner `@reSSSno` на момент мержа
недоступен.

**Решение.** На период разработки использовать тот же контролируемый механизм,
что и в ADR-006: временно снизить `Required approvals` до 0, смержить каждый PR,
сразу вернуть 1. Bypass-актёры не добавляются. Каждый PR фиксируется отдельной
строкой ниже; после мержа заполняются номер PR и merge commit.

| Ветка | PR | Merge commit | Статус |
|---|---|---|---|
| `fix/auth-timing` | #9 | `654ed5d` | смержен 2026-11-28T14:07:54Z |
| `docs/decision-log` | #8 | `ad578a8` | смержен 2026-11-28T13:58:46Z |

**Компенсирующие меры.**

- все статус-чеки и `scan` зелёные до мержа;
- diff ограничен заявленной темой (timing-фикс или документация);
- записи об исключении остаются в этом журнале и в истории ruleset.

**Остаточный риск.** Два merge без независимого ревью в период разработки.
Это допустимо только как явно ограниченное исключение; для релизных изменений
требуется независимое одобрение. Если `@reSSSno` доступен — сначала используется
обычный review, исключение не применяется.

**Фактический результат (2026-11-28).** Оба PR смержены. Требование
`Required approvals` не было восстановлено: по решению ADR-010 на период
разработки оставлено значение 0. ADR-009 закрыт; возврат к 1 — условие ADR-010.

**Статус.** Закрыто 2026-11-28. Дальнейший режим review описан в ADR-010.

**Ссылки.** Ruleset `protect-main`, [PR #6](https://github.com/gornyhivan01/devsecops-baseline/pull/6)
(первое исключение — ADR-006), [PR #8](https://github.com/gornyhivan01/devsecops-baseline/pull/8),
[PR #9](https://github.com/gornyhivan01/devsecops-baseline/pull/9),
[README.md](../README.md#совместная-работа).

## ADR-010. Required approvals = 0 на период разработки

**Контекст.** PR #6, #8 и #9 смержены. Автор изменений — `gornyhivan01`; второй
code owner `@reSSSno` недоступен. Повторять одноразовое снижение approval для
каждого PR дороже и рискованнее, чем явно зафиксировать режим разработки.

**Решение.** На период разработки оставить в ruleset `protect-main`
`Required approvals = 0`. Остальные правила сохраняются: изменения только через
PR, обязательные статус-чеки, линейная история, запрет force-push и удаления
ветки. Bypass-актёры не добавляются.

**Компенсирующие меры.**

- все статус-чеки (`ruff`, `mypy`, `pytest`, `integration`, `scan`) должны быть
  зелёными до мержа; `scan` добавить в ruleset, если ещё не добавлен;
- diff ограничен темой PR; автор проверяет его перед мержем;
- при доступности `@reSSSno` — обычное ревью, исключение не применяется;
- записи о режиме и каждом исключении — в этом журнале;
- перед handover/релизом `Required approvals` возвращаются в 1, включается
  review Code Owners.

**Остаточный риск.** Merge без независимого ревью. Допустим только на период
разработки; для релизных изменений — недопустим.

**Условия пересмотра.**

- перед handover и финальной демонстрацией;
- перед переводом репозитория в private/public (C.10);
- перед первым release-прогоном (tag `v*`);
- при появлении доступного ревьюера — сразу, не дожидаясь milestone.

**Статус.** Действует до настройки handover. По ADR-018 перед передачей
`Required approvals` возвращаются в 1; после фактической проверки настройки
ADR-010 переводится в «закрыто».

**Ссылки.** [README.md](../README.md#совместная-работа), ADR-006, ADR-009,
ruleset `protect-main`.

## ADR-011. P1 hardening: blocklist паролей, CSPRNG jti, запрет DEBUG в production

**Контекст.** В [реестре рисков](risk-register.md) оставались три P1-риска:
A-01 (нет проверки распространённых паролей, ASVS V6.2.4), A-03 (`jti` — UUID4,
не CSPRNG, V11.5.1) и A-04 (`DEBUG=true` не запрещён в production, V13.4.2).

**Решение.**

1. **Blocklist паролей.** В `app/core/data/common_passwords.txt` включены
   4259 значений: первые 3000 из SecLists `10k-most-common.txt` и все длинные
   (≥12) из `100k-most-used-passwords-NCSC.txt`. Проверка выполняется в
   `RegisterRequest` через `is_common_password`.
2. **CSPRNG для `jti`.** Вместо `uuid4` используется `secrets.token_hex(16)`:
   128 бит, 32 hex-символа, укладывается в существующий `String(36)`.
3. **Production settings.** `model_validator` в `Settings` запрещает
   `DEBUG=true` при `ENVIRONMENT=production`; окружение нормализуется в нижний
   регистр.

**Последствия.** Политика min 12 уже отсекает короткие пароли, поэтому blocklist
дополнен длинными распространёнными значениями. Источник SecLists — MIT,
атрибуция в `app/core/data/README.md`. Схема БД не меняется.

**Ссылки.** `app/core/common_passwords.py`, `app/schemas/auth.py`,
`app/core/security.py`, `app/core/config.py`,
`tests/test_common_passwords.py`, `tests/test_owasp_crypto.py`,
`tests/test_production_mode.py`.

## ADR-012. Data policy: классификация, retention, GDPR-маппинг

**Контекст.** Для задачи 1.5 нужно описать, какие данные сервис собирает,
зачем, где и сколько хранит, а также связать это с GDPR Art. 5, 25 и 32.
Данные должны быть минимизированы, а сроки хранения — явными.

**Решение.**

- Введены четыре уровня: **Public / Internal / Confidential (PII) / Restricted**.
- Классифицированы все поля `users`, `items`, `refresh_tokens`, `audit_log`,
  application-логов, метрик, CI-артефактов, секретов и backup.
- Retention: refresh-токены — expiry + 7 дней; audit_log — 180 дней;
  application-логи — 30 дней; метрики — 30 дней; CI-артефакты — 14 дней;
  backup — 30 дней; секреты — 90 дней/при компрометации.
- Минимизация: только email и full_name; пароли и refresh-токены — в виде
  хешей; нет аналитики, трекеров и внешних CDN; в тестах — синтетические данные.
- Зафиксированы пробелы: D-01 (удаление аккаунта/DSR), D-02 (планировщик
  retention), D-03 (encryption at rest/backup), D-04 (privacy notice/breach).

**Последствия.** Политика описана в `docs/data-policy.md`; ASVS V14.1.1 и
V14.1.2 закрыты, V14.2.7 остаётся частичным до появления планировщика retention.
Автоматизация удаления и DSR вынесена в P1/P2 реестра рисков.

**Ссылки.** [data-policy.md](data-policy.md), [ASVS](asvs-compliance.md),
[risk-register.md](risk-register.md).

## ADR-013. DSR: self-deletion/export и retention refresh/audit

**Контекст.** В data policy и реестре рисков оставались D-01 (нет удаления
аккаунта/экспорта) и D-02 (нет очистки refresh/audit). Это блокировало GDPR
Art. 15/17/20 и retention-требования.

**Решение.**

1. **`DELETE /users/me`** — удаление собственного аккаунта с подтверждением
   текущего пароля. Items и refresh-токены удаляются каскадно; audit-записи
   пользователя анонимизируются (`email`, `actor_id`, `target_user_id` → NULL),
   событие `user.deleted` сохраняется без PII.
2. **`GET /users/me/export`** — JSON с профилем и items; событие
   `user.exported` фиксируется в аудите.
3. **`RetentionService`** — удаляет refresh-токены (expiry + 7 дней) и
   audit-логи (180 дней). CLI: `python -m app.management.retention`.
   Workflow `retention.yml` запускается ежедневно; требуются секреты
   `RETENTION_DATABASE_URL` и `RETENTION_SECRET_KEY`.

**Последствия.** Технические риски D-05/D-06 закрыты. Остаются организационные
D-01 (формальный DSR-процесс) и D-02 (внешний сбор/retention логов), а также
D-03/D-04. Application-логи приложение не хранит — их retention responsibility
внешнего сборщика.

**Ссылки.** `app/api/v1/endpoints/users.py`,
`app/services/retention_service.py`, `app/management/retention.py`,
`tests/test_dsr.py`, `tests/test_retention.py`,
[data-policy.md](data-policy.md).

## ADR-014. Password change по текущему; reset — принятый gap A-07

**Контекст.** WSTG-ATHN-09 требует проверить смену/сброс пароля. Полный reset
требует доставки одноразового токена (SMTP/провайдер), которого в проекте нет.
Возвращать токен в API или писать в логи — небезопасно.

**Решение.** Реализована смена пароля для аутентифицированного пользователя:
`POST /auth/password/change` с текущим и новым паролем. Новый пароль проходит
blocklist, refresh-токены отзываются, событие `auth.password_changed` пишется в
аудит. Полный forgot-password reset не реализован и принят как gap A-07 до
2026-12-31 (или до появления SMTP).

**Последствия.** V6.2.2/V6.2.3 закрыты. Access-токен после смены пароля остаётся
валидным до истечения TTL (15 минут); refresh-сессии отзываются сразу. При
появлении mailer gap A-07 закрывается отдельным PR.

**Ссылки.** `app/api/v1/endpoints/auth.py`, `app/services/auth_service.py`,
`tests/test_password_change.py`, [risk-register.md](risk-register.md) (A-07).

## ADR-015. Retention: локальный cron, workflow_dispatch для staging

**Контекст.** БД локальная, а GitHub-hosted runner не видит `localhost`.
Ежедневный `schedule` без доступной БД/секретов давал бы красный workflow.

**Решение.** Для локальной БД очистка запускается cron/systemd на хосте:
`uv run python -m app.management.retention`. `retention.yml` оставлен для
ручного запуска против staging/remote DB и требует secrets
`RETENTION_DATABASE_URL` и `RETENTION_SECRET_KEY`. Расписание `schedule`
убрано.

**Последствия.** Retention-код и тесты остаются; операционное расписание — на
хосте. Для staging можно вернуть `schedule` или использовать self-hosted runner.
Application-логи по-прежнему обслуживаются внешним сборщиком (D-02).

**Ссылки.** `.github/workflows/retention.yml`,
`app/management/retention.py`, [data-policy.md](data-policy.md).

## ADR-016. Release: GHCR, Cosign keyless, provenance и SBOM

**Контекст.** Этап 6 требует подписанной и проверяемой поставки: образ должен
быть опубликован, подписан и сопровождаться attestation происхождения и SBOM.
Хранить долгоживущий private key в CI нежелательно.

**Решение.** Добавлен `.github/workflows/release.yml`:

1. Триггер — тег `v*` или ручной запуск; публикация в
   `ghcr.io/gornyhivan01/devsecops-baseline` с тегами `vX.Y.Z` и `sha-...`.
2. Cosign **keyless**: подпись привязана к OIDC-identity GitHub Actions,
   private key не хранится. Сразу выполняется `cosign verify` с проверкой
   identity workflow и issuer `token.actions.githubusercontent.com`.
3. `actions/attest-build-provenance` создаёт build provenance и публикует его в
   registry.
4. Syft генерирует CycloneDX SBOM; `actions/attest-sbom` аттестует его, файл
   выгружается артефактом на 14 дней.

Права job: `contents: read`, `packages: write`, `id-token: write`,
`attestations: write`. Используется `GITHUB_TOKEN`, PAT не нужен.

**Последствия.** Образ можно проверить командами `cosign verify` и
`gh attestation verify` (см. [supply-chain.md](supply-chain.md)). Полный прогон
возможен только после первого тега; до этого workflow считается подготовленным,
но не подтверждённым. На момент ADR базовый образ и actions были закреплены
тегами; переход на SHA/digest — ADR-020. RS256/keyless для JWT приложения —
отдельная задача, не путать с keyless-подписью образа.

**Статус.** Принято; первый release-прогон — после создания тега `v0.1.0`.

**Ссылки.** `.github/workflows/release.yml`,
[supply-chain.md](supply-chain.md), [risk-register.md](risk-register.md).

## ADR-017. Reusable security workflow

**Контекст.** Security pipeline нужно переиспользовать в других Python-сервисах,
не копируя сотни строк YAML. При этом waivers и политика рисков принадлежат
вызывающему репозиторию, а не baseline.

**Решение.** Workflow вынесен в отдельный репозиторий
[`gornyhivan01/devsecops-workflows`](https://github.com/gornyhivan01/devsecops-workflows)
с тегом `v1.0.0`. Триггер — `workflow_call`. Входы: `workflow-repository`,
`workflow-ref`, `python-version`, `app-path`, `dockerfile`,
`severity-threshold`, `waivers-file`. Workflow выполняет Bandit, Semgrep,
pip-audit, Checkov, Gitleaks, Docker build, Trivy, Syft SBOM, затем fail-closed
`release_gate.py` из `devsecops-workflows`. Отчёты выгружаются артефактом
`security-reports-<run_id>`.

**Последствия.** Вызывающий репозиторий должен иметь `uv.lock`,
`pyproject.toml`, пакет `app/`, `Dockerfile` и собственный
`security-waivers.yaml`. Для production `uses` и `workflow-ref` закрепляются
по commit SHA. Если `devsecops-workflows` private, вызывающему нужен токен или
GitHub App. Для fork PR нужны отдельные ограничения permissions/secrets.
В baseline добавлен `.github/workflows/reusable-scan.yml` — отдельный workflow,
который вызывает reusable pipeline на каждом PR и создаёт артефакты в
`devsecops-baseline`.

**Обновление (2026-12-05).** Выпущен `v1.0.1`; см. ADR-021.

**Статус.** Выполнено 2026-11-28; P-04 закрыт.

**Ссылки.** [devsecops-workflows](https://github.com/gornyhivan01/devsecops-workflows),
[reusable-workflow.md](reusable-workflow.md), [README-SECURITY.md](../README-SECURITY.md).

## ADR-018. Handover: approvals=1, private visibility, Code Owners

**Контекст.** На период разработки действовал ADR-010 (`Required approvals=0`),
а репозиторий был публичным. Перед передачей нужно вернуть независимое ревью и
определить visibility. C.10 требует private-репозиторий; публичный репозиторий
— отклонение, а не функциональная необходимость.

**Решение.**

1. **`Required approvals = 1`.** Автор PR не может одобрить собственный PR;
   merge требует независимого reviewer. Включается review Code Owners
   (`.github/CODEOWNERS`). Bypass-актёры не добавляются. ADR-010 закрывается
   после фактической проверки настройки.
2. **Visibility: private.** Это соответствует C.10 и снижает риск утечки
   исходников, истории и конфигураций. Текущее публичное состояние должно быть
   переключено в **Settings → General → Danger Zone → Change visibility** до
   handover.
3. **GHCR package: private** по умолчанию. Public package — только осознанное
   решение для внешней демонстрации, без секретов и PII.
4. Если нужен публичный portfolio-пример, создаётся **отдельный санитизированный
   fork/зеркало**; канонический репозиторий остаётся private.

**Почему это важно.**

- `approvals=1` — единственная гарантия четырёхглазого контроля. Без него
  `scan` и тесты проверяют код, но не решение о merge; автор может смержить
  собственную ошибку. Если второй reviewer недоступен, PR должен ждать, а не
  обходить правило.
- `private` — формальное требование C.10. Публичность удобна для демонстрации,
  но не обязательна; она увеличивает поверхность атаки и раскрывает внутреннюю
  структуру. Секретов в репозитории нет (Gitleaks чист), поэтому переключение
  не требует переписывать историю.

**Компенсирующие меры.** Все статус-чеки (`ruff`, `mypy`, `pytest`,
`integration`, `scan`) обязательны; линейная история; запрет force-push и
удаления ветки; Code Owners review; секреты только в GitHub Secrets. Если
reviewer временно недоступен, выпускается отдельная ADR с owner, причиной и
сроком; молчаливого снижения approvals нет.

**Последствия.** После включения `approvals=1` merge без второго участника
невозможен — это ожидаемая цена контроля. Пока настройки не применены,
handover нельзя считать завершённым. Публичное зеркало, если появится, ведётся
отдельно и не содержит секретов.

**Статус.** Принято; пункт про visibility временно заменён ADR-019. Настройка
`approvals=1` и Code Owners остаются в силе; применение — ручной шаг по
чек-листу [handover.md](handover.md).

**Ссылки.** [handover.md](handover.md), [README.md](../README.md#совместная-работа),
ADR-010, ADR-019, C.10.

## ADR-019. Public visibility до сдачи, private после

**Контекст.** ADR-018 выбрал private как целевое состояние по C.10. Однако
проект ещё не сдан: публичная ссылка нужна для проверки, демонстрации и
ревью. Переключение в private до защиты усложняет доступ проверяющего.

**Решение.** До завершения сдачи/защиты репозиторий остаётся **public**.
После сдачи visibility переключается в **private** по чек-листу
[handover.md](handover.md). `Required approvals=1` и Code Owners review
включаются независимо от visibility — это разные настройки.

**Почему это допустимо временно.**

- в репозитории нет реальных секретов и PII; Gitleaks по дереву и истории
  чистый;
- публичность используется только для демонстрации и проверки;
- все изменения идут через PR, `scan` обязателен, история линейная;
- риск P-02 в [реестре](risk-register.md) получает срок «до сдачи», а не
  бессрочное принятие.

**Последствия.** Публичный репозиторий — осознанное временное отклонение от
C.10, а не финальное состояние. После сдачи:

1. переключить **Settings → General → Danger Zone → Change visibility** в
   private;
2. проверить, что GHCR package тоже private (или оставить public только по
   отдельному решению);
3. закрыть P-02 и обновить handover-чек-лист.

Публичный portfolio-пример, если он нужен после сдачи, делается отдельным
санитизированным зеркалом; канонический репозиторий остаётся private.

**Статус.** Принято до сдачи; после переключения ADR-018 вступает в силу
полностью.

**Ссылки.** ADR-018, [handover.md](handover.md),
[risk-register.md](risk-register.md), C.10.

## ADR-020. Pinning actions и Docker-образов, Dependabot, скан release-digest

**Контекст.** R-07: actions и базовые образы были закреплены тегами, которые
можно перевесить. Trivy и SBOM уже были, но `security.yml` и `release.yml`
собирали разные образы, поэтому проверка не гарантировала, что сканируется и
подписывается один и тот же digest.

**Решение.**

1. Все `uses:` закреплены по полному 40-символьному commit SHA с комментарием
   версии.
2. Docker-образы закреплены по `@sha256` digest:
   `python:3.12-slim`, `ghcr.io/astral-sh/uv:0.13.1`,
   `postgres:16-alpine`, `ghcr.io/gitleaks/gitleaks:v8.30.1`.
3. `.github/dependabot.yml` ежемесячно обновляет actions и Docker-образы;
   обновления actions группируются в один PR.
4. `security/check_pinning.py` запускается в `scan` и падает, если вернули тег
   вместо SHA/digest.
5. `release.yml` после публикации сканирует **тот же digest** через Trivy и
   прогоняет `release_gate.py --only-trivy` до Cosign. Отчёт выгружается
   артефактом `release-security-reports-<run_id>`.

**Последствия.** Pinning не откатывается незаметно; обновления приходят PR-ами
Dependabot. Release-подпись появляется только после успешного скана digest.
Pinning фиксирует версию, поэтому обновление digest/SHA обязательно — иначе
Trivy будет находить CVE в закреплённом старом образе.

**Уточнение (2026-12-05).** Пункт 3 уточнён: интервал — ежемесячный, а
обновления actions группируются в один PR. Пять отдельных PR в неделю создавали
шум и не давали выигрыша: совместимость всё равно проверяется в CI. Для
Docker-образов добавлено исключение минорных обновлений `python`: `asyncpg
0.30.0` не публикует колёса под Python 3.14 и 3.15.

**Статус.** Принято; R-07 закрыт.

**Ссылки.** [supply-chain.md](supply-chain.md),
[README-SECURITY.md](../README-SECURITY.md), `security/check_pinning.py`,
`.github/dependabot.yml`, `.github/workflows/release.yml`.

## ADR-021. Единый commit SHA для reusable workflow и gate-скриптов

**Контекст.** Reusable workflow подключается двумя ссылками. `uses:` задаёт
файл `.github/workflows/reusable-security.yml`, а вход `workflow-ref` — commit,
из которого checkout-ятся `release_gate.py`, `.gitleaks.toml` и
`render_reports.py`. Dependabot обновляет `uses:`, но не строку `workflow-ref`.
Если поправить только одну ссылку, workflow и gate-скрипты окажутся из разных
ревизий: новый YAML вызовет старый gate или наоборот.

**Решение.**

1. Для production обе ссылки указывают на один 40-символьный commit SHA.
2. `security/check_reusable_ref.py` в job `scan` падает, если ref не является
   полным SHA или значения различаются.
3. Версия `v1.0.1` закрепляет внутренние actions reusable workflow по SHA,
   Gitleaks — по digest, а `workflow-ref` по умолчанию указывает на `v1.0.1`.

**Последствия.** Обновление reusable pipeline — это два изменения в одном PR:
`uses:` и `workflow-ref`. Ошибка обнаруживается на PR, а не в release.
Dependabot может подготовить PR с новым `uses:`; строку `workflow-ref` нужно
поправить в том же PR. Тег `v1.0.0` остаётся неизменным, но не рекомендуется для
production: его внутренние actions использовали mutable-теги.

**Статус.** Принято 2026-12-05.

**Ссылки.** [reusable-workflow.md](reusable-workflow.md),
[../.github/workflows/reusable-scan.yml](../.github/workflows/reusable-scan.yml),
[../security/check_reusable_ref.py](../security/check_reusable_ref.py).
