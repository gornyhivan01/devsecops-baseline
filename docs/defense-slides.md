---
marp: true
theme: default
paginate: true
size: 16:9
header: 'DevSecOps Baseline'
footer: 'gornyhivan01 · 2026'
style: |
  section {
    font-size: 27px;
  }
  h1 {
    color: #0f172a;
  }
  h2 {
    color: #1d4ed8;
  }
  table {
    font-size: 22px;
  }
  code {
    font-size: 20px;
  }
  blockquote {
    border-left: 6px solid #1d4ed8;
    padding-left: 18px;
    color: #334155;
  }
---

# DevSecOps Baseline

## Безопасная поставка FastAPI-сервиса: от коммита до подписанного образа

Проект: `devsecops-baseline`
Демонстрация: 15–20 минут

---

## Проблема

- Безопасность часто добавляют после разработки.
- CI проверяет код, но не решение о merge.
- Сканеры находят проблемы, но не мешают их замёржить.
- Пайплайн сложно переиспользовать в другом сервисе.
- Артефакты сборки не доказывают, что именно они попали в production.

> Цель: secure-by-default pipeline, который блокирует небезопасный merge и
> оставляет проверяемые доказательства.

---

## Что сделано

| Этап | Результат |
|---|---|
| 1. Сервис | FastAPI, PostgreSQL, JWT, RBAC, rate limit, audit |
| 2. Контейнер | multi-stage, non-root, HEALTHCHECK |
| 3. CI | ruff, black, mypy, pytest, integration |
| 4. Security | SAST, SCA, secrets, Trivy, SBOM, gate, waivers |
| 5. CD | GHCR publish; staging и rollback — частично |
| 6. Supply chain | pinning, Cosign keyless, provenance, SBOM attestation |

---

## Архитектура

```text
Client
  │
  ├─ CORS
  ├─ SecurityHeaders
  ├─ RateLimit
  ├─ FastAPI API v1
  │    └─ deps: DB, current user, require_roles
  ├─ Services: Auth, Audit, Retention
  ├─ SQLAlchemy 2.0 async
  └─ PostgreSQL 16
```

- API не знает про SQL-детали, services не знают про HTTP.
- Секреты и настройки — через окружение, не в коде.

---

## Безопасность приложения

- Пароли — **Argon2id**, memory-hard KDF.
- Access-токен — 15 минут, refresh — 7 дней с ротацией.
- Refresh хранится только как SHA-256-хеш.
- Чужой объект возвращает **404**, а не 403.
- RBAC: `admin`, `user`, `auditor`.
- Rate limit: 5/minute на auth.
- Смена пароля отзывает refresh-сессии.
- DSR: export и delete своего аккаунта.

---

## Аудит, данные и retention

| Компонент | Что делает |
|---|---|
| `audit_log` | auth, authz, admin, DSR, password events |
| structlog | JSON-логи с redaction секретов |
| DSR | `GET /users/me/export`, `DELETE /users/me` |
| Retention | refresh — expiry + 7 дней; audit — 180 дней |
| Data policy | классификация, GDPR-маппинг, минимизация |

> Аудит не содержит паролей и токенов; PII минимизирована.

---

## CI: качество до security

| Job | Что проверяет |
|---|---|
| `ruff` | линтер |
| `black` | форматирование |
| `mypy` | strict-типы |
| `pytest` | unit/contract + покрытие |
| `integration` | PostgreSQL, миграции, реальные запросы |
| `scan` | security pipeline |

Локально: **108 passed, 7 skipped** (интеграционные без БД).

---

## Security pipeline

| Шаг | Инструмент | Политика |
|---|---|---|
| SAST | Bandit, Semgrep | Medium/High блокируют |
| SCA | pip-audit | уязвимости блокируют |
| IaC | Checkov | failed check блокирует |
| Secrets | Gitleaks | находка блокирует |
| Container | Trivy | High/Critical блокируют |
| SBOM | Syft | CycloneDX + SPDX обязательны |
| Gate | `release_gate.py` | fail-closed + waivers |

---

## Fail-closed gate и waivers

```text
находка → есть waiver? → нет → FAIL
                         → да, срок действия → PASS
                         → просрочен → FAIL
```

Waiver обязан содержать:

- `id`, `scanner`, `packages`;
- `owner`, `reason`, `expires_at`;
- просроченный waiver — ошибка;
- waiver без находки — предупреждение.

> Waiver — не отключение сканера, а управляемое исключение.

---

## Демонстрация

| № | Сценарий | Результат |
|---|---|---|
| 1 | Gitleaks: синтетический секрет | finding → merge blocked |
| 2 | pip-audit: `requests==2.19.1` | 19 CVE → clean после обновления |
| 3 | Bandit: `shell=True` | B602 HIGH → исправление |
| 4 | Waiver | fail → pass → expired fail |

Дополнительно: pinning, release digest, HTML-отчёт.

---

## Supply chain

- Actions закреплены по **commit SHA**.
- Docker-образы — по **`@sha256` digest**.
- Dependabot обновляет SHA/digest.
- `check_pinning.py` не даёт вернуть теги.
- Trivy сканирует **тот же digest**, который публикуется.
- Cosign keyless + build provenance + SBOM attestation.
- SBOM: CycloneDX и SPDX.

---

## Reusable workflow

```yaml
jobs:
  security:
    uses: gornyhivan01/devsecops-workflows/...@<sha>
    with:
      app-path: app
      dockerfile: Dockerfile
      waivers-file: security-waivers.yaml
```

- `workflow_call`, а не копирование YAML.
- Параметры: Python, пути, severity, waivers.
- Baseline вызывает его на каждом PR.
- Артефакты остаются в вызывающем репозитории.

---

## Доказательства

| Артефакт | Где |
|---|---|
| Тесты | `108 passed, 7 skipped` |
| ASVS | 44 требования: 33 ✅, 7 🟡, 2 ⬜, 2 ➖ |
| WSTG | 19 PASS, 1 GAP, 1 N/A, 1 NOTE |
| Security reports | `security-reports-<run_id>` |
| HTML-отчёт | `security-report.html` |
| Audit | `audit_log` в PostgreSQL |
| Supply chain | GHCR, Cosign, provenance, SBOM |

---

## Ограничения и принятые риски

- Password reset не реализован — принятый gap **A-07** до 2026-12-31.
- Нет MFA и inactivity timeout.
- 53 HIGH в Debian 13 — waivers до 2027-02-28.
- `/metrics` остаётся публичным; ограничение запланировано.
- Staging, smoke-тесты и rollback — частично.
- `approvals=0` до сдачи; production — `approvals=1`.
- Репозиторий public до сдачи, private после.

> Ограничения зафиксированы в risk register, а не скрыты.

---

## Handover и развитие

- `docs/handover.md` — runbook и чек-лист.
- `CONTRIBUTORS.md`, `SECURITY.md`.
- `docs/decision-log.md` — ADR-001…ADR-020.
- `docs/risk-register.md` — 31 риск.
- Дальше: staging, smoke-тесты, rollback, SIEM, RS256/keyless JWT.

---

# Вопросы

Спасибо за внимание.

Ссылки:

- `docs/architecture.md`
- `docs/owasp-top10.md`
- `docs/asvs-compliance.md`
- `docs/defense-scenarios.md`
