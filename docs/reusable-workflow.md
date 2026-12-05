# Reusable security workflow

| Параметр | Значение |
|---|---|
| Репозиторий | <https://github.com/gornyhivan01/devsecops-workflows> |
| Файл | `.github/workflows/reusable-security.yml` |
| Версия | `v1.0.1` |
| Триггер | `workflow_call` |
| Назначение | SAST/SCA/secret/container/SBOM + release gate для Python-сервиса |

## Соответствие рекомендации

| Требование | Статус |
|---|---|
| `workflow_call` вместо копирования YAML | ✅ |
| Отдельный репозиторий | ✅ `gornyhivan01/devsecops-workflows` |
| Параметризация версии Python и путей | ✅ `python-version`, `app-path`, `dockerfile` |
| Политика waivers у вызывающего сервиса | ✅ `waivers-file` |
| Настраиваемый severity и ref workflow | ✅ `severity-threshold`, `workflow-ref` |
| Поддержка не только Python/Docker | ❌ scope — Python + Dockerfile |
| `working-directory` для monorepo | ❌ layout вызывающего сервиса — в корне |

## Входы

| Input | По умолчанию | Назначение |
|---|---|---|
| `workflow-repository` | `gornyhivan01/devsecops-workflows` | репозиторий с gate и конфигом |
| `workflow-ref` | `v1.0.1` | ref этого репозитория |
| `python-version` | `3.12` | версия Python |
| `app-path` | `app` | путь к пакету |
| `dockerfile` | `Dockerfile` | Dockerfile |
| `severity-threshold` | `CRITICAL,HIGH` | severity для Trivy |
| `waivers-file` | `security-waivers.yaml` | waivers вызывающего репозитория |

## Как вызвать

```yaml
name: Security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  security:
    uses: gornyhivan01/devsecops-workflows/.github/workflows/reusable-security.yml@v1.0.1
    with:
      python-version: "3.12"
      app-path: app
      dockerfile: Dockerfile
      waivers-file: security-waivers.yaml
```

**Важно:** для production закрепите `uses:` и `workflow-ref` по одному и тому
же commit SHA, а не по тегу. Иначе YAML workflow и `release_gate.py` будут из
разных ревизий.

## Вызов из baseline

В `devsecops-baseline` добавлен `.github/workflows/reusable-scan.yml`:

- запускается на `pull_request`, `push` в `main` и вручную;
- вызывает `reusable-security.yml@1139bbfedc430c73fe37116e2921baa65ba2fd09`
  (`v1.0.1`) и передаёт **тот же SHA** в `workflow-ref`;
- передаёт `app-path`, `dockerfile`, `waivers-file`;
- создаёт **свой** run и артефакт `security-reports-<run_id>` в
  `devsecops-baseline`.

Это отдельный workflow, а не job внутри `security.yml`: так артефакты двух
прогонов не конфликтуют по имени.

## Синхронизация версий

Reusable workflow подключается двумя ссылками:

| Ссылка | Что задаёт |
|---|---|
| `uses: ...@<SHA>` | файл `.github/workflows/reusable-security.yml` |
| `workflow-ref: <SHA>` | commit для checkout `release_gate.py`, `.gitleaks.toml`, `render_reports.py` |

Dependabot обновляет `uses:`, но не строку `workflow-ref`. Поэтому при каждом
обновлении reusable pipeline нужно менять обе ссылки в одном PR. В baseline это
проверяет `security/check_reusable_ref.py`.

Порядок обновления:

1. Выпустить новый тег в `devsecops-workflows`.
2. В baseline заменить SHA в `uses:` и `workflow-ref` на один и тот же.
3. Прогнать `python3 security/check_reusable_ref.py`.

## Что должно быть в вызывающем репозитории

- `uv.lock`, `pyproject.toml`;
- пакет `app/` (или `app-path`);
- `Dockerfile`;
- `security-waivers.yaml` — политика и риск-исключения принадлежат сервису.

## Что делает workflow

- checkout вызывающего репозитория;
- checkout `devsecops-workflows` для `release_gate.py` и `.gitleaks.toml`;
- Bandit, Semgrep, pip-audit, Checkov, Gitleaks;
- Docker build, Trivy, Syft SBOM;
- fail-closed gate с waivers;
- artifacts `security-reports-<run_id>` (14 дней).

## Ограничения

- release/GHCR/Cosign в reusable workflow не входят — это отдельный
  `release.yml` в baseline;
- поддержан Python + Dockerfile; другие стеки и monorepo — вне scope;
- если `devsecops-workflows` private, вызывающему нужен токен или GitHub App;
- caller должен поддерживать те же report-пути и gate.

## Проверка

1. В тестовом репозитории добавить `security-waivers.yaml`.
2. Вызвать workflow с `uses: ...@v1.0.1`.
3. `python3 security/check_reusable_ref.py` → `REUSABLE REF CHECK: PASSED`.
4. PR с synthetic secret → `scan` падает.
5. PR с `requests==2.19.1` → SCA падает.
6. Убрать → зелёный, artifacts и SBOM на месте.
