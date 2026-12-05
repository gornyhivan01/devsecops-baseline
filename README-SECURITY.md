# Security Baseline

Пайплайн безопасности сервиса: SAST, SCA, IaC, secret scanning, сканирование
контейнера, SBOM и fail-closed release gate.

## Статус

По состоянию на 2026-12-05 `main` зелёный:

- `CI` — success
  ([run 47543782829](https://github.com/gornyhivan01/devsecops-baseline/actions/runs/47543782829));
- `Security Baseline`: job `scan` — success, release gate вернул
  `SECURITY GATE: PASSED`
  ([run 47543782822](https://github.com/gornyhivan01/devsecops-baseline/actions/runs/47543782822));
- `Reusable Security Scan` с `devsecops-workflows@v1.0.1` — success, артефакт
  `security-reports-47543783076`
  ([run 47543783076](https://github.com/gornyhivan01/devsecops-baseline/actions/runs/47543783076)).

Историческое исключение по обязательному review при мерже PR #6 зафиксировано
в [`docs/decision-log.md`](docs/decision-log.md) (ADR-006).

## Pinning и обновления

- все actions в workflow закреплены по полному commit SHA;
- Docker-образы закреплены по `@sha256` digest:
  `python:3.12-slim`, `ghcr.io/astral-sh/uv:0.13.1`,
  `postgres:16-alpine`, `ghcr.io/gitleaks/gitleaks:v8.30.1`;
- `.github/dependabot.yml` раз в месяц обновляет actions и Docker-образы;
  обновления actions приходят одним сгруппированным PR, а минорные переходы
  Python-образа игнорируются до появления колёс `asyncpg` под 3.14/3.15;
- `security/check_pinning.py` падает, если кто-то вернул тег вместо SHA/digest;
- `security/check_reusable_ref.py` падает, если `uses:` и `workflow-ref` в
  `reusable-scan.yml` указывают на разные коммиты: workflow и gate-скрипты
  должны быть одной версии;
- `release.yml` сканирует **тот же digest**, который публикуется в GHCR, и
  запускает `release_gate.py --only-trivy` до подписи Cosign.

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
| Report | `security/render_reports.py` | `security-report.html`, `security-summary.md` | человекочитаемая сводка |

Отчёты выгружаются артефактом `security-reports-<run_id>` с retention 14 дней,
даже если gate упал (`if: always()`).

## Где посмотреть отчёты SAST

В GitHub:

1. Открыть **Actions**.
2. Выбрать один из workflow:
   - **Security Baseline** (`security.yml`) — собственный pipeline baseline;
   - **Reusable Security Scan** (`reusable-scan.yml`) — вызов
     `devsecops-workflows@v1.0.1`.
3. Открыть нужный run — PR или push в `main`.
4. Внизу страницы run скачать артефакт **`security-reports-<run_id>`**.
5. В архиве:
   - `bandit.json` — SAST Bandit;
   - `semgrep.json` — SAST Semgrep;
   - `gitleaks.sarif` — secret scan;
   - `pip-audit.json`, `trivy.json`, `checkov.json` — SCA/IaC/container;
   - `sbom.cdx.json`, `sbom.spdx.json` — SBOM.

Логи job **`scan`** (или **`reusable-scan`** для внешнего workflow) тоже
показывают вывод Bandit/Semgrep, но JSON-отчёт удобнее для разбора. Быстрый
просмотр:

```bash
jq '.results[] | {test_id, issue_text, filename, line_number, severity: .issue_severity}' \
  reports/bandit.json

jq '.results[] | {check_id, path, line: .start.line, severity: .extra.severity}' \
  reports/semgrep.json
```

Если артефакта нет, значит run упал до шага загрузки или истёк срок хранения
14 дней. Оба workflow создают артефакты **в `devsecops-baseline`**: reusable
workflow выполняется в контексте вызывающего run, поэтому в
`devsecops-workflows` артефактов нет.

Release-run дополнительно выгружает `release-security-reports-<run_id>` —
Trivy-отчёт по тому же digest, который публикуется в GHCR.

## Красивый отчёт из артефакта

Скачанный `security-reports-<run_id>.zip` можно превратить в HTML и Markdown:

```bash
python security/render_reports.py security-reports-46175651063.zip
```

Или сначала распаковать:

```bash
unzip security-reports-46175651063.zip -d reports
python security/render_reports.py reports
```

Результат:

```text
security-report.html
security-summary.md
```

В отчёте: сводка по severity, находки Bandit/Semgrep/pip-audit/Checkov/Trivy/
Gitleaks, расположение и количество компонентов SBOM. HTML не использует
внешние CDN и открывается локально.

В baseline workflow этот отчёт уже собирается автоматически и лежит в том же
артефакте `security-reports-<run_id>`.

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
- [`devsecops-workflows`](https://github.com/gornyhivan01/devsecops-workflows) —
  reusable `workflow_call` для Python-сервисов, версия `v1.0.1`; политика и
  waivers остаются в вызывающем репозитории.
- `.github/workflows/reusable-scan.yml` — демонстрация реального вызова:
  запускается на каждом PR и push в `main`, выполняет
  `devsecops-workflows@v1.0.1` и выгружает **свои** артефакты в
  `devsecops-baseline`.
- Подробности: [docs/supply-chain.md](docs/supply-chain.md),
  [docs/reusable-workflow.md](docs/reusable-workflow.md).

## Чек-лист handover

1. `scan` добавлен в required status checks ruleset `protect-main` — ✅.
2. Четыре демо (secret, SCA, SAST, waiver) проверены локально; сценарии —
   `docs/demo-*.md` — ✅.
3. Traceability matrix и manual security report (задачи 1.4 и 1.8) — ✅.
4. Visibility: до сдачи оставить **public** для проверки (ADR-019); после сдачи
   переключить в **private** (C.10) — ручной шаг.
5. Reusable workflow вынесен в
   [`devsecops-workflows`](https://github.com/gornyhivan01/devsecops-workflows),
   тег `v1.0.1` — ✅.
6. Pinning actions по SHA, Docker-образов по digest и Dependabot —
   ✅ (R-07 закрыт).
7. Перед handover вернуть `Required approvals = 1` и включить Code Owners
   review (сейчас 0 на период разработки — ADR-010/ADR-018).
8. Retention: для локальной БД — cron/systemd на хосте; для staging —
   secrets `RETENTION_DATABASE_URL`, `RETENTION_SECRET_KEY` и ручной запуск
   `retention.yml`.
9. Release: создать тег `v0.1.0`, проверить GHCR pull (private — с
   авторизацией), `cosign verify` и `gh attestation verify`
   (см. `docs/supply-chain.md`).

## Оговорки

- Gitleaks Action: проверить лицензионные условия для private-репозитория.
- `|| true` у сканеров нужен только для сохранения JSON-отчёта; gate проверяет
  структуру отчёта, поэтому падение сканера не превращается в «зелёный» прогон.
- `release.yml` публикует образ в GHCR; staging-деплой и smoke-тесты — этап 5.
- Публичный GHCR package допустим только по отдельному решению (ADR-018).
