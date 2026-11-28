# Reusable security workflow

| Параметр | Значение |
|---|---|
| Файл | `.github/workflows/reusable-security.yml` |
| Триггер | `workflow_call` |
| Назначение | SAST/SCA/secret/container/SBOM + release gate для Python-сервиса |

## Соответствие рекомендации

| Требование | Статус |
|---|---|
| `workflow_call` вместо копирования YAML | ✅ `reusable-security.yml` |
| Параметризация версии Python и путей | ✅ `python-version`, `app-path`, `dockerfile` |
| Политика waivers у вызывающего сервиса | ✅ `waivers-file` |
| Настраиваемый severity и ref gate | ✅ `severity-threshold`, `gate-ref` |
| Отдельный репозиторий `devsecops-workflows` | ❌ P-04, следующий шаг |
| Поддержка не только Python/Docker | ❌ текущий scope — Python + Dockerfile |
| `working-directory` для monorepo | ❌ пока вызывающий сервис должен иметь layout в корне |

То есть рекомендация закрыта **частично**: pipeline уже не копируется в каждый
сервис, а вызывается как reusable workflow с параметрами. Полная генерализация
(отдельный репозиторий, monorepo и другие стеки) остаётся в P-04 и не блокирует
сдачу текущего проекта.

## Входы

| Input | По умолчанию | Назначение |
|---|---|---|
| `python-version` | `3.12` | версия Python |
| `app-path` | `app` | путь к пакету |
| `dockerfile` | `Dockerfile` | Dockerfile |
| `severity-threshold` | `CRITICAL,HIGH` | severity для Trivy |
| `waivers-file` | `security-waivers.yaml` | waivers вызывающего репозитория |
| `gate-ref` | `main` | ref baseline с `release_gate.py` |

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
    uses: gornyhivan01/devsecops-baseline/.github/workflows/reusable-security.yml@v1.0.0
    with:
      python-version: "3.12"
      app-path: app
      dockerfile: Dockerfile
      waivers-file: security-waivers.yaml
      gate-ref: v1.0.0
```

**Важно:** для production закрепите `uses` и `gate-ref` по commit SHA, а не по
`main`/`v1`.

## Что должно быть в вызывающем репозитории

- `uv.lock`, `pyproject.toml`;
- пакет `app/` (или `app-path`);
- `Dockerfile`;
- `security-waivers.yaml` — политика и риск-исключения принадлежат сервису.

## Что делает workflow

- checkout вызывающего репозитория и baseline (для `release_gate.py`);
- Bandit, Semgrep, pip-audit, Checkov, Gitleaks;
- Docker build, Trivy, Syft SBOM;
- fail-closed gate с waivers;
- artifacts `security-reports-<run_id>` (14 дней).

## Ограничения

- release/GHCR/Cosign в reusable workflow не входят — это отдельный
  `release.yml`;
- workflow пока живёт в baseline-репозитории, а не в отдельном
  `devsecops-workflows`; вынос — следующий шаг;
- для fork PR нужны отдельные ограничения по `permissions` и secrets;
- caller должен поддерживать те же report-пути и gate.

## Насколько критично отдельное хранилище

Для сдачи текущего проекта — **не критично**. Требование «reusable workflow с
`workflow_call`» уже выполнено; хранение файла в baseline — организационная
деталь. Для production — **средняя важность**: отдельный репозиторий даёт
независимые версии, владельца и тесты, а также убирает необходимость давать
вызывающим сервисам доступ ко всему baseline.

Есть и обратная сторона: если baseline станет private, cross-repository
checkout потребует токен или GitHub App. Поэтому вынос лучше делать вместе с
переносом `release_gate.py` и `.gitleaks.toml` в новый репозиторий, чтобы он
был самодостаточным.

## План выноса (после сдачи)

```bash
mkdir -p ../devsecops-workflows/.github/workflows
mkdir -p ../devsecops-workflows/security
cd ../devsecops-workflows
git init

cp ../proekt1/.github/workflows/reusable-security.yml .github/workflows/
cp ../proekt1/security/release_gate.py security/
cp ../proekt1/.gitleaks.toml .

git add .
git commit -m "feat: reusable security workflow v1"
git tag v1.0.0
git remote add origin git@github.com:gornyhivan01/devsecops-workflows.git
git push -u origin main --tags
```

После этого в workflow нужно заменить checkout baseline на checkout
`devsecops-workflows` и обновить путь к `release_gate.py`. В вызывающих
репозиториях меняется только `uses:`:

```yaml
uses: gornyhivan01/devsecops-workflows/.github/workflows/reusable-security.yml@v1.0.0
```

До сдачи оставляем текущий вариант: он проще и не требует отдельного доступа к
новому репозиторию.

## План проверки

1. Создать в тестовом репозитории `security-waivers.yaml` и вызвать workflow.
2. PR с synthetic secret → `scan` падает.
3. PR с `requests==2.19.1` → SCA падает.
4. Убрать → зелёный, artifacts и SBOM на месте.
