# Презентация проекта (15–20 минут)

## Слайды

| № | Блок | Время | Содержание |
|---|---|---|---|
| 1 | Титул | 1 мин | DevSecOps Baseline: от коммита до продакшена |
| 2 | Задача и scope | 2 мин | сервис, этапы 1–4, что вне scope |
| 3 | Архитектура | 2 мин | FastAPI, async SQLAlchemy, PostgreSQL, RBAC, JWT |
| 4 | Безопасность приложения | 3 мин | Argon2id, refresh rotation, 404, rate limit, audit, DSR |
| 5 | CI и security pipeline | 2 мин | 4 CI jobs + scan, gate, waivers |
| 6 | Демо | 5 мин | secret, SCA, SAST, waiver |
| 7 | Supply chain | 2 мин | GHCR, Cosign keyless, provenance, SBOM |
| 8 | Риски и ограничения | 2 мин | ASVS/риски, gap A-07, 53 CVE waivers |
| 9 | Handover | 1 мин | CONTRIBUTORS, SECURITY, runbook |
| 10 | Вопросы | 2 мин | — |

## Ключевые сообщения

1. Безопасность заложена в дизайн: RBAC, ownership, 404, Argon2id, короткий
   access-токен, refresh rotation.
2. Merge защищён: `scan` + CI checks; gate fail-closed; waiver только с owner и
   expiry.
3. Доказательства: 107 тестов, ASVS 44 требования (33 ✅), WSTG-отчёт, SBOM,
   audit_log.
4. Supply chain: образ в GHCR, Cosign keyless, provenance и SBOM attestation.
5. Ограничения честно зафиксированы: нет MFA/reset, 53 CVE под waiver,
   `/metrics` публичен до этапа 5.

## Демо

Использовать [demo-script.md](demo-script.md) и подробные
[defense-scenarios.md](defense-scenarios.md). Порядок: secret → SCA → SAST →
waiver → pinning/release digest → HTML-отчёт. Каждое демо: падение → фикс →
зелёный.

## Что показать вживую

- `/docs` (локально), `/health/ready`, `/metrics`.
- PR с зелёными checks и `scan`.
- Artifacts `security-reports-*` (SBOM/Trivy/Bandit).
- `audit_log` после логина/отказа RBAC.
- `cosign verify` и `gh attestation verify` для `v0.1.0` (если tag уже создан).

## Вопросы, к которым быть готовым

- Почему SHA-256 для refresh, а Argon2id для паролей?
- Почему HS256 сейчас и RS256 позже?
- Почему 404 вместо 403?
- Почему waiver — не отключение сканера?
- Почему репозиторий public до сдачи, если C.10 требует private?
- Что останется после handover и кто owner рисков?
