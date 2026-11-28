# Реестр рисков

| Параметр | Значение |
|---|---|
| Проект | DevSecOps Baseline — эталонный FastAPI-сервис |
| Версия документа | 1.0 |
| Дата | 2026-11-28 |
| Владелец | `gornyhivan01` |
| Связанные документы | [Модель угроз](threat-model.md), [ASVS](asvs-compliance.md), [Трассировка](traceability-matrix.md), [Журнал решений](decision-log.md) |

## 1. Методика

Риск оценивается по вероятности (P) и влиянию (I): Low / Medium / High.
Уровень: **High** — P Medium/High и I High; **Medium** — сочетание Medium/High;
**Low** — остальные комбинации.

Для принятого риска обязательны владелец, обоснование и срок пересмотра.
Просроченное принятие риска считается открытым. Реестр пересматривается
ежеквартально, перед релизом/handover и при истечении waiver.

## 2. Сводка

| Статус | Кол-во |
|---|---|
| Закрыт | 11 |
| Принят (с ограничением) | 5 |
| Открыт / запланирован | 15 |
| **Всего** | **31** |

## 3. Риски

| ID | Риск | Источник | P | I | Уровень | Меры | Владелец | Статус / триггер |
|---|---|---|---|---|---|---|---|---|
| R-01 | Timing-энумерация email при логине | Threat model I-1 | High | High | **High** | dummy-verify Argon2id, единый `401` | gornyhivan01 | **Закрыт** (PR #9, `test_unknown_email_still_verifies_password`) |
| R-02 | Нет MFA и сброса пароля | Threat model E-3 | High | High | **High** | Argon2id, rate limit, аудит; MFA — этап 7+ | gornyhivan01 | **Принят** до этапа 7 |
| R-03 | Нет аудита действий admin/auth | Threat model R-1 | Medium | Medium | Medium | `audit_log` + structlog, события auth/authz/admin | gornyhivan01 | **Закрыт** (`tests/test_audit.py`) |
| R-04 | Rate limit в памяти и по IP proxy | Threat model D-1 | Medium | Medium | Medium | Redis, trusted-proxy конфигурация | gornyhivan01 | Открыт, этап 5 |
| R-05 | 53 HIGH без исправления в Debian 13 | Threat model I-6 | High | High | **High** | Trivy, SBOM, waivers до 2027-02-28 | gornyhivan01 | **Принят** до 2027-02-28 |
| R-06 | HS256 с общим секретом | Threat model S-2 | Low | High | Medium | RS256/keyless, ротация ключей | gornyhivan01 | Открыт, этап 6 |
| R-07 | Actions и базовый образ не закреплены по SHA/digest | Threat model SC-2 | Medium | High | **High** | SHA-pinning, Dependabot/Renovate | gornyhivan01 | Открыт, этап 4/6 |
| R-08 | Нет лимита размера тела запроса | Threat model D-2 | Medium | Medium | Medium | `client_max_body_size`, ASGI-лимит | gornyhivan01 | Открыт, этап 5 |
| R-09 | `/metrics` публичен | Threat model I-4 | Medium | Low | Low | Внутренняя сеть/отдельный порт/auth | gornyhivan01 | Открыт, этап 5 |
| R-10 | Нет семейного отзыва refresh-токенов | Threat model S-3 | Medium | High | **High** | `family_id`, отзыв семьи, алерт | gornyhivan01 | Открыт, этап 4/5 |
| R-11 | Docs/OpenAPI в production | Threat model I-3 | Low | Medium | Low | Production-сборка без docs | gornyhivan01 | **Закрыт** (`test_production_mode.py`) |
| R-12 | Нет тестов на деактивированного пользователя | Threat model E-2 | Low | Medium | Low | Тесты login/access-token | gornyhivan01 | **Закрыт** (`test_owasp_auth.py`) |
| R-13 | Нет SIEM/алертов по событиям аудита | Threat model R-2 | Medium | Medium | Medium | Отправка логов, alert rules | gornyhivan01 | Открыт, этап 7 |
| A-01 | Нет проверки пароля по top-3000/утечкам (V6.2.4) | ASVS | Medium | Medium | Medium | Blocklist 4259 значений, проверка при регистрации | gornyhivan01 | **Закрыт** (`test_common_passwords.py`, `test_input_validation.py`) |
| A-02 | Нет inactivity timeout (V7.3.1) | ASVS | Low | Medium | Low | Настройка абсолютного и inactivity TTL | gornyhivan01 | Открыт, P2 |
| A-03 | `jti` — UUID4, не CSPRNG (V11.5.1) | ASVS | Low | Medium | Low | `secrets.token_hex(16)` | gornyhivan01 | **Закрыт** (`test_owasp_crypto.py`) |
| A-04 | `DEBUG=true` не запрещён в production (V13.4.2) | ASVS | Low | Medium | Low | `model_validator` в настройках | gornyhivan01 | **Закрыт** (`test_production_mode.py`) |
| A-05 | Секреты в env, без Vault (V13.3.1) | ASVS | Low | High | Medium | Secret manager/Vault | gornyhivan01 | Открыт, P3 |
| A-06 | Нет last-resort error handler (V16.5.1) | ASVS | Low | Medium | Low | Кастомный обработчик 500 | gornyhivan01 | Открыт, P2 |
| A-07 | Нет password reset (V6.4.3 / WSTG-ATHN-09) | ASVS | Medium | Medium | Medium | B: смена пароля по текущему реализована; reset — принятый gap до появления SMTP | gornyhivan01 | **Принят** до 2026-12-31 |
| P-01 | `Required approvals = 0` на период разработки | ADR-010 | Medium | High | **High** | PR-only, checks, линейная история; по ADR-018 вернуть 1 и Code Owners | gornyhivan01 | **Принят** до handover; настройка ещё не применена |
| P-02 | Публичный репозиторий vs требование private (C.10) | Compliance | Medium | Medium | Medium | Public только до сдачи (ADR-019); после — private | gornyhivan01 | **Принят** до сдачи; переключить private после |
| P-03 | `scan` может не быть в required checks | Process | Medium | Medium | Medium | `scan` добавлен в ruleset | gornyhivan01 | **Закрыт** (проверено) |
| P-04 | Reusable workflow не вынесен | Roadmap 4.1 | Low | Medium | Low | `reusable-security.yml`: `workflow_call` + 6 inputs; отдельный repo и monorepo — после сдачи, не блокирует | gornyhivan01 | Частично, P3 |
| P-05 | Нет 4 демо (secret/SCA/SAST/waiver) | Roadmap 3.2 | Low | Low | Low | Сценарии в `docs/demo-*.md` | gornyhivan01 | **Закрыт** (проверены локально) |
| D-01 | Нет формального DSR-процесса (SLA, ответственный) | Data policy | Medium | High | **High** | Регламент ответа на запросы, шаблоны | gornyhivan01 | Открыт, P2 |
| D-02 | Нет внешнего сбора и retention логов | Data policy | Medium | Medium | Medium | Настроить сборщик логов и 30-дневный retention | gornyhivan01 | Открыт, P2 |
| D-03 | Нет encryption at rest и политики backup | Data policy | Low | High | Medium | disk encryption, backup 30 дней | gornyhivan01 | Открыт, P2 |
| D-04 | Нет privacy notice и breach runbook | Data policy | Low | Medium | Low | privacy notice, incident runbook | gornyhivan01 | Открыт, P2 |
| D-05 | Нет удаления аккаунта и экспорта (DSR) | Data policy | Medium | High | **High** | `DELETE /users/me`, `GET /users/me/export`, анонимизация аудита | gornyhivan01 | **Закрыт** (`tests/test_dsr.py`) |
| D-06 | Нет автоматической очистки refresh/audit | Data policy | Medium | Medium | Medium | `RetentionService`, CLI, `retention.yml` | gornyhivan01 | **Закрыт** (`tests/test_retention.py`) |

## 4. Приоритеты закрытия

| Приоритет | Риски | Действие |
|---|---|---|
| P1 | — | A-07 принят до 2026-12-31 (password change реализован, reset — gap) |
| P2 | R-04, R-08, R-09, R-10, R-13, A-02, A-06, D-01, D-02, D-03, D-04 | Redis/proxy, лимит тела, доступ к `/metrics`, family revocation, SIEM, inactivity timeout, error handler, DSR-процесс, сбор логов, encryption at rest, privacy notice |
| P3 | R-06, R-07, A-05, P-04 | RS256/keyless, SHA/digest pinning, Vault, reusable workflow |
| Handover | P-01, P-02 | Вернуть `Required approvals=1` + Code Owners; public оставить до сдачи, затем private |

## 5. Пересмотр

- ежеквартально;
- перед каждым релизом и handover;
- при истечении waiver (R-05 — 2027-02-28);
- при изменении модели угроз, ASVS-профиля или архитектуры.

Изменения реестра фиксируются в [журнале решений](decision-log.md).
