# Демо: утечка секрета (Gitleaks)

**Цель.** Показать, что синтетический секрет в коде блокирует PR, а после
удаления — пропускает.

**Время:** ~3 минуты.

## Подготовка

Нужен Docker и образ `ghcr.io/gitleaks/gitleaks:v8.30.1`. Секрет генерируется
локально и не хранится в репозитории.

```bash
mkdir -p /tmp/demo-secret
python3 - <<'PY' > /tmp/demo-secret/config.py
import secrets

print(f'AWS_ACCESS_KEY_ID = "AKIA{secrets.token_hex(8).upper()}"')
print(f'AWS_SECRET_ACCESS_KEY = "{secrets.token_urlsafe(30)}"')
PY
```

Значения синтетические: они создаются только для демо и удаляются после него.

## Запуск до исправления

```bash
docker run --rm \
  -v /tmp/demo-secret:/repo \
  -v "$PWD/.gitleaks.toml:/config/gitleaks.toml:ro" \
  ghcr.io/gitleaks/gitleaks:v8.30.1 detect \
  --source /repo --no-git --config /config/gitleaks.toml --redact -v
```

**Ожидаемый результат:** finding `generic-api-key`, файл `config.py`,
замаскированное значение и ненулевой exit code.

**Фактический результат (2026-11-28):**

```text
Finding: AWS_SECRET_ACCESS_KEY = "REDACTED"
RuleID:  generic-api-key
File:    /repo/config.py
exit:    1
```

## Исправление

```bash
rm /tmp/demo-secret/config.py
# повторить команду gitleaks
```

**Фактический результат после:**

```text
no leaks found
exit: 0
```

## В PR

1. Создать ветку `demo/secret-leak`, добавить файл с секретом, открыть PR.
2. Job `scan` (Gitleaks) падает; merge заблокирован.
3. Удалить секрет, запушить — `scan` зелёный.

## Очистка

```bash
rm -rf /tmp/demo-secret
```

**Вывод.** Gitleaks ловит секрет в diff и блокирует merge; allowlist
`.gitleaks.toml` не маскирует синтетический секрет из демо.
