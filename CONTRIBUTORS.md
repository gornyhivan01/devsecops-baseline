# Contributors

## Maintainers

| Участник | Роль | Зона ответственности |
|---|---|---|
| [@gornyhivan01](https://github.com/gornyhivan01) | Owner, maintainer | архитектура, безопасность, CI/CD, документация |
| [@reSSSno](https://github.com/reSSSno) | Code owner, reviewer | ревью кода и security-изменений, разработка |

`@reSSSno` указан в [`.github/CODEOWNERS`](.github/CODEOWNERS) для всего
репозитория и критичных модулей (`core/security.py`, `api/`, `db/`, `models/`,
`alembic/`, `docs/`).

## Вклад

- **gornyhivan01** — этапы 1–4, security pipeline, аудит, DSR, retention,
  OWASP/ASVS/WSTG-документация, supply chain, handover.
- **reSSSno** — code review, замечания по безопасности, проверка PR и
  документации.

## Как внести вклад

1. Создать ветку от `main`.
2. Открыть PR по шаблону, заполнить «Что сделано / Как проверено».
3. Дождаться зелёных `ruff`, `mypy`, `pytest`, `integration`, `scan`.
4. Получить review от code owner.
5. Merge (squash) в `main`.

Правила процесса — в [README.md](README.md#совместная-работа) и
[docs/decision-log.md](docs/decision-log.md).
