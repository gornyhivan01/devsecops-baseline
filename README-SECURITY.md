# Security Baseline

Пайплайн безопасности сервиса: SAST, SCA, IaC, secret scanning, сканирование
контейнера, SBOM и fail-closed release gate.

## Статус

Смержено в `main` (PR #6). CI job `scan` — success, release gate вернул
`SECURITY GATE: PASSED` ([run 46144212044](https://github.com/gornyhivan01/devsecops-baseline/actions/runs/46144212044)).
Временное исключение по обязательному review при мерже PR #6 зафиксировано в
[`docs/decision-log.md`](docs/decision-log.md) (ADR-006).

## Что делает `.github/workflows/security.yml`

| Шаг | Инструмент | Отчёт | Политика |
|---|---|---|---|
| SAST | Bandit `-r app` | `bandit.json` | Medium/High блокируют |
| SAST | Semgrep `p/python`, `p/security-audit` | `semgrep.json` | Error/High/Critical блокируют; ошибки сканера — тоже |
| SCA | pip-audit по `uv export` | `pip-audit.json` | любая уязвимость блокирует |
| IaC | Checkov (Dockerfile) | `checkov.json` | любой failed check блокирует |
| Secrets | Gitleaks | — | шаг падает при находке |
| Container | Trivy (vuln, misconfig, secret) | `trivy.json` | High/Critical блокируют; секреты — всегда |
| SBOM | Syft | `sbom.cdx.json`, `sbom.spdx.json` | оба формата обязательны |
| Gate | `security/release_gate.py` | — | fail-closed, обходит только waiver |

Отчёты выгружаются артефактом `security-reports-<run_id>` с retention 14 дней,
даже если gate упал (`if: always()`).

## Waivers

Единственный способ подавить находку — запись в `security-waivers.yaml`:

```yaml
waivers:
  - id: CVE-2026-76642
    scanner: trivy
    packages:
      - util-linux
      - bsdutils
    owner: gornyhivan01
    reason: >-
      Нет исправленной версии в Debian 13; риск принят до появления патча.
    expires_at: 2027-02-28
```

Правила gate:

- обязательны `id`, `scanner`, `owner`, `reason`, `expires_at`;
- `scanner` — один из `bandit`, `semgrep`, `sca`, `iac`, `trivy`;
- просроченный waiver — **ошибка**, а не тихое исключение;
- дубликат waiver — ошибка;
- waiver, не совпавший ни с одной находкой, выводится как `note`;
- отсутствующий или невалидный отчёт — ошибка, waiver-ом не подавляется.

Сейчас в реестре 13 CVE (53 находки по пакетам), у которых в Debian 13 нет
исправления. Срок — `2027-02-28`, пересмотр ежеквартально и при обновлении
базового образа. Исправимые находки в реестр не вносились.

## Что исправлено в PR #6

- `dnspython 2.9.0 → 2.9.2` — CVE-2026-128089 (GHSA-vvf4-9x63-8xvv),
  зафиксировано constraint в `pyproject.toml`.
- `libzstd1 1.5.7+dfsg-1 → +deb13u1` — CVE-2026-124851, точечное обновление
  в runtime-стадии Dockerfile.
- Actions обновлены до версий из основного CI, `runs-on: ubuntu-24.04`,
  `uv` закреплён на `0.13.1`.
- Release gate поддерживает waivers и проверяет их срок.
- Gitleaks: `.gitleaks.toml` разрешает публичный blocklist и синтетические
  тестовые пароли; сканирование запускается CLI в Docker (v8.30.1), SARIF
  сохраняется в `reports/gitleaks.sarif`. Action не используется, чтобы явно
  передавать `--config`.

## Локальный запуск

```bash
uv export --frozen --no-dev --no-emit-project \
  --format requirements-txt -o /tmp/requirements-audit.txt

mkdir -p reports
uvx bandit==1.8.6 -r app -f json -o reports/bandit.json || true
uvx --from semgrep==1.136.0 --with "setuptools<81" \
  semgrep scan --config p/python --config p/security-audit \
  --json --output reports/semgrep.json app
uvx pip-audit==2.9.0 -r /tmp/requirements-audit.txt \
  --format json --output reports/pip-audit.json || true
uvx checkov==3.2.471 -f Dockerfile --framework dockerfile -o json \
  > reports/checkov.json || true

docker build --pull -t baseline:local .
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/reports:/reports" aquasec/trivy:latest image \
  --format json --output /reports/trivy.json \
  --scanners vuln,misconfig,secret baseline:local
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/reports:/reports" anchore/syft:latest baseline:local \
  -o cyclonedx-json=/reports/sbom.cdx.json \
  -o spdx-json=/reports/sbom.spdx.json

uv run --no-project --with pyyaml python security/release_gate.py reports \
  --waivers security-waivers.yaml
```

Ожидаемый результат: `SECURITY GATE: PASSED` и список применённых waivers.

## Release и reusable

- `.github/workflows/release.yml` — GHCR publish, Cosign keyless, build
  provenance и SBOM attestation. Первый прогон — после тега `v*`.
- `.github/workflows/reusable-security.yml` — `workflow_call` для других
  Python-сервисов; политика и waivers остаются в вызывающем репозитории.
- Подробности: [docs/supply-chain.md](docs/supply-chain.md),
  [docs/reusable-workflow.md](docs/reusable-workflow.md).

## Чек-лист handover

1. `scan` добавлен в required status checks ruleset `protect-main` — ✅.
2. Четыре демо (secret, SCA, SAST, waiver) проверены локально; сценарии —
   `docs/demo-*.md` — ✅.
3. Traceability matrix и manual security report (задачи 1.4 и 1.8) — ✅.
4. Visibility: до сдачи оставить **public** для проверки (ADR-019); после сдачи
   переключить в **private** (C.10) — ручной шаг.
5. Runtime-hardening compose: `read_only`, `cap_drop`, `no-new-privileges`.
6. Закрепить сторонние actions по commit SHA и базовый образ по digest (R-07).
7. Вынести reusable workflow в отдельный репозиторий (этап 4.1) — после появления
   второго сервиса-потребителя.
8. Перед handover вернуть `Required approvals = 1` и включить Code Owners
   review (сейчас 0 на период разработки — ADR-010/ADR-018).
9. Retention: для локальной БД — cron/systemd на хосте; для staging —
   secrets `RETENTION_DATABASE_URL`, `RETENTION_SECRET_KEY` и ручной запуск
   `retention.yml`.
10. Release: создать тег `v0.1.0`, проверить GHCR pull (private — с
    авторизацией), `cosign verify` и `gh attestation verify`
    (см. `docs/supply-chain.md`).

## Оговорки

- Gitleaks Action: проверить лицензионные условия для private-репозитория.
- `|| true` у сканеров нужен только для сохранения JSON-отчёта; gate проверяет
  структуру отчёта, поэтому падение сканера не превращается в «зелёный» прогон.
- `release.yml` публикует образ в GHCR; staging-деплой и smoke-тесты — этап 5.
- Публичный GHCR package допустим только по отдельному решению (ADR-018).
