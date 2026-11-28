# Сценарии защиты

Подробные сценарии для демонстрации проекта. Все примеры используют
синтетические данные; реальные секреты и PII не используются. Слайды и текст
доклада — в [defense-slides.md](defense-slides.md) и
[defense-speech.md](defense-speech.md).

| № | Сценарий | Время | Что доказывает |
|---|---|---|---|
| 1 | Утечка секрета → Gitleaks | 3 мин | секрет блокирует merge |
| 2 | Уязвимая зависимость → pip-audit | 3 мин | SCA проверяет lock-файл |
| 3 | Небезопасный код → Bandit | 3 мин | SAST блокирует Medium/High |
| 4 | Waiver: owner + expiry | 4 мин | исключение управляемое, не отключение сканера |
| 5 | Pinning и release digest | 4 мин | защита цепочки поставки |
| 6 | HTML-отчёт из артефакта | 2 мин | отчёт читается без JSON |
| 7 | API: RBAC, rate limit, audit | 5 мин | безопасность приложения |

Для 20-минутной защиты достаточно сценариев **1–5**; 6–7 — как бонус или ответы
на вопросы.

## 0. Подготовка стенда

```bash
cd /home/gornyh/proekt1

docker compose up -d postgres
uv sync
uv run alembic upgrade head
```

Для API-сценария — второй терминал:

```bash
uv run uvicorn app.main:app --reload
```

Проверка:

```bash
curl -s http://localhost:8000/health/ready
```

Ожидаемо: `{"status":"ready","database":"ok"}`.

---

## 1. Утечка секрета: Gitleaks

**Цель.** Показать, что синтетический секрет в коде не проходит secret scan.

### Шаги

```bash
rm -rf /tmp/demo-secret
mkdir -p /tmp/demo-secret

python3 - <<'PY' > /tmp/demo-secret/config.py
import secrets

print(f'AWS_ACCESS_KEY_ID = "AKIA{secrets.token_hex(8).upper()}"')
print(f'AWS_SECRET_ACCESS_KEY = "{secrets.token_urlsafe(30)}"')
PY

docker run --rm \
  -v /tmp/demo-secret:/repo \
  -v "$PWD/.gitleaks.toml:/config/gitleaks.toml:ro" \
  ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  detect --source /repo --no-git --config /config/gitleaks.toml --redact -v
```

### Ожидаемый результат

```text
Finding: AWS_SECRET_ACCESS_KEY = "REDACTED"
RuleID:  generic-api-key
File:    /repo/config.py
exit:    1
```

Удалить файл и повторить:

```bash
rm /tmp/demo-secret/config.py
# повторить команду gitleaks
```

Ожидаемо:

```text
no leaks found
exit: 0
```

### Что сказать

- Gitleaks проверяет diff и историю;
- allowlist не скрывает синтетический секрет из демо;
- в CI это job `scan`, без зелёного `scan` merge заблокирован;
- реальные секреты хранятся только в GitHub Secrets.

### Если не сработало

- проверить, что Docker видит `/tmp/demo-secret`;
- проверить `.gitleaks.toml`;
- использовать готовый лог из `docs/demo-secret-leak.md`.

### Очистка

```bash
rm -rf /tmp/demo-secret
```

---

## 2. Уязвимая зависимость: pip-audit

**Цель.** Показать, что SCA блокирует PR с уязвимой версией зависимости.

### Шаги

```bash
printf 'requests==2.19.1\n' > /tmp/demo-requirements.txt
uvx pip-audit==2.9.0 -r /tmp/demo-requirements.txt
```

### Ожидаемый результат

```text
Found 19 known vulnerabilities in 3 packages
requests 2.19.1  PYSEC-2018-28   2.20.0
requests 2.19.1  PYSEC-2023-74   2.31.0
requests 2.19.1  PYSEC-2026-1873 2.32.0
requests 2.19.1  PYSEC-2026-1872 2.32.4
exit: 1
```

Исправление:

```bash
printf 'requests>=2.32,<3\n' > /tmp/demo-requirements.txt
uvx pip-audit==2.9.0 -r /tmp/demo-requirements.txt
```

Ожидаемо:

```text
No known vulnerabilities found
exit: 0
```

### Что сказать

- проверяется не только прямой `pyproject.toml`, но и lock-файл через
  `uv export`;
- обновление зависимости — обычный PR, после которого `scan` снова зелёный;
- для CVE без фикса используется waiver с owner и сроком.

### Очистка

```bash
rm /tmp/demo-requirements.txt
```

---

## 3. Небезопасный код: Bandit

**Цель.** Показать, что SAST ловит `subprocess(..., shell=True)`.

### Шаги

```bash
mkdir -p /tmp/demo-sast
cat > /tmp/demo-sast/vuln.py <<'PY'
import subprocess


def ping(host: str) -> None:
    subprocess.run(f"ping -c 1 {host}", shell=True, check=False)
PY

uvx bandit==1.8.6 -r /tmp/demo-sast -f json -o /tmp/demo-sast/bandit.json || true
jq '.results[] | {test_id, issue_severity, issue_text}' /tmp/demo-sast/bandit.json
```

### Ожидаемый результат

```json
{
  "test_id": "B602",
  "issue_severity": "HIGH",
  "issue_text": "subprocess call with shell=True identified, security issue."
}
```

`B602` — HIGH, поэтому release gate блокирует merge.

Исправление:

```bash
cat > /tmp/demo-sast/vuln.py <<'PY'
import subprocess


def ping(host: str) -> None:
    subprocess.run(["ping", "-c", "1", host], shell=False, check=False)
PY

uvx bandit==1.8.6 -r /tmp/demo-sast -f json -o /tmp/demo-sast/bandit.json || true
jq '.results[] | {test_id, issue_severity}' /tmp/demo-sast/bandit.json
```

Ожидаемо: остаётся только `B404` Low; gate проверяет Medium/High, поэтому
проходит. Low остаётся в отчёте, но не блокирует merge.

### Что сказать

- severity-политика: Medium/High блокируют, Low — только отчёт;
- Bandit не заменяет Semgrep: один ищет опасные API, второй — паттерны;
- исправление не «отключить сканер», а убрать небезопасный вызов.

### Очистка

```bash
rm -rf /tmp/demo-sast
```

---

## 4. Waiver: owner, reason, expiry

**Цель.** Показать, что waiver — управляемое исключение, а не отключение gate.

### Подготовка отчётов

```bash
rm -rf /tmp/demo-reports
mkdir -p /tmp/demo-reports

printf '{"results":[]}' > /tmp/demo-reports/bandit.json
printf '{"results":[],"errors":[]}' > /tmp/demo-reports/semgrep.json
printf '{"dependencies":[]}' > /tmp/demo-reports/pip-audit.json
printf '{"results":{"failed_checks":[]}}' > /tmp/demo-reports/checkov.json
printf '{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"demo","Severity":"HIGH","Title":"demo finding"}]}]}' > /tmp/demo-reports/trivy.json
printf '{}' > /tmp/demo-reports/sbom.cdx.json
printf '{}' > /tmp/demo-reports/sbom.spdx.json
```

### Без waiver

```bash
printf 'waivers: []\n' > /tmp/demo-waivers.yaml
uv run --no-project --with pyyaml \
  python security/release_gate.py /tmp/demo-reports \
  --waivers /tmp/demo-waivers.yaml
```

Ожидаемо:

```text
SECURITY GATE: FAILED
 - [trivy] CVE-2099-0001 demo: demo finding
exit: 1
```

### С действующим waiver

```bash
cat > /tmp/demo-waivers.yaml <<'YAML'
waivers:
  - id: CVE-2099-0001
    scanner: trivy
    packages: [demo]
    owner: gornyhivan01
    reason: demo only
    expires_at: 2027-02-28
YAML

uv run --no-project --with pyyaml \
  python security/release_gate.py /tmp/demo-reports \
  --waivers /tmp/demo-waivers.yaml
```

Ожидаемо:

```text
SECURITY GATE: PASSED
 - waived: [trivy] CVE-2099-0001 (1 finding(s)), owner=gornyhivan01, expires=2027-02-28
exit: 0
```

### Просроченный waiver

```bash
sed -i 's/2027-02-28/2020-01-01/' /tmp/demo-waivers.yaml
uv run --no-project --with pyyaml \
  python security/release_gate.py /tmp/demo-reports \
  --waivers /tmp/demo-waivers.yaml
```

Ожидаемо:

```text
SECURITY GATE: FAILED
 - Waiver #1: EXPIRED trivy CVE-2099-0001 (expired 2020-01-01)
exit: 1
```

### Что сказать

- waiver обязателен с `owner`, `reason`, `expires_at`;
- просроченный waiver — ошибка, а не тихое исключение;
- дубликат waiver и waiver без находки тоже проверяются;
- так работает принятие 53 HIGH из Debian 13 до 2027-02-28.

### Очистка

```bash
rm -rf /tmp/demo-reports /tmp/demo-waivers.yaml
```

---

## 5. Pinning и release digest

**Цель.** Показать, что CI не использует mutable-теги, а release сканирует тот
же digest, который подписывает.

### Положительная проверка

```bash
python3 security/check_pinning.py
```

Ожидаемо:

```text
PINNING CHECK: PASSED (5 workflow(s))
```

### Отрицательная проверка

Создать временный workflow с тегом вместо SHA:

```bash
rm -rf /tmp/pinning-demo
mkdir -p /tmp/pinning-demo/.github/workflows
cp security/check_pinning.py /tmp/pinning-demo/

cat > /tmp/pinning-demo/.github/workflows/demo.yml <<'YAML'
name: Demo
on: workflow_dispatch
jobs:
  demo:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7.0.1
YAML

cd /tmp/pinning-demo
python3 check_pinning.py
```

Ожидаемо: `PINNING CHECK: FAILED` и сообщение, что action не pinned.

Исправить на SHA и повторить:

```bash
sed -i 's|actions/checkout@v7.0.1|actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1|' \
  .github/workflows/demo.yml
python3 check_pinning.py
```

Ожидаемо: `PINNING CHECK: PASSED`.

### Release digest

Показать в `.github/workflows/release.yml`:

```bash
grep -n "Scan pushed image digest\|image-ref\|only-trivy" \
  .github/workflows/release.yml
```

Ключевые строки:

```yaml
image-ref: ghcr.io/${{ github.repository }}@${{ steps.build.outputs.digest }}
...
python security/release_gate.py release-reports \
  --waivers security-waivers.yaml --only-trivy
```

### Что сказать

- тег можно перевесить, SHA — нет;
- Docker-тег mutable, digest — нет;
- `dependabot.yml` обновляет SHA/digest, иначе pinned-версия стареет;
- Trivy, SBOM и Cosign относятся к одному digest;
- при находке gate падает до подписи; неподписанный образ не должен деплоиться.

### Очистка

```bash
cd /home/gornyh/proekt1
rm -rf /tmp/pinning-demo
```

---

## 6. HTML-отчёт из артефакта

**Цель.** Показать, что `security-reports-<run_id>.zip` превращается в
человекочитаемый отчёт.

### Шаги

```bash
python3 security/render_reports.py \
  ~/Downloads/security-reports-46175651063.zip \
  --html /tmp/security-report.html \
  --markdown /tmp/security-summary.md

xdg-open /tmp/security-report.html
```

### Ожидаемый результат

```text
HTML: /tmp/security-report.html
Markdown: /tmp/security-summary.md
Findings: N
```

В HTML:

- карточки по severity;
- таблица находок Bandit/Semgrep/pip-audit/Checkov/Trivy/Gitleaks;
- путь и строка;
- количество компонентов CycloneDX/SPDX;
- тёмная тема, без внешних CDN и JavaScript.

Для новых прогонов HTML и Markdown уже лежат внутри
`security-reports-<run_id>.zip`; для старого zip `46175651063` скрипт запускается
вручную.

### Что сказать

- артефакт остаётся машиночитаемым (JSON/SARIF);
- HTML — только представление, не замена gate;
- отчёт можно приложить к записке или показать на защите.

### Очистка

```bash
rm -f /tmp/security-report.html /tmp/security-summary.md
```

---

## 7. API: RBAC, rate limit, audit

**Цель.** Показать безопасность приложения, а не только CI.

### Переменные

```bash
export BASE=http://localhost:8000/api/v1
export EMAIL="demo-$(date +%s)@example.com"
export PASSWORD='CorrectHorseBatteryStaple1!'
```

### Регистрация и логин

```bash
curl -s -X POST "$BASE/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"full_name\":\"Demo User\",\"password\":\"$PASSWORD\"}" \
  | jq

TOKENS=$(curl -s -X POST "$BASE/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}")

ACCESS=$(printf '%s' "$TOKENS" | jq -r .access_token)
REFRESH=$(printf '%s' "$TOKENS" | jq -r .refresh_token)

curl -s "$BASE/users/me" -H "Authorization: Bearer $ACCESS" | jq
```

Ожидаемо: `200` и профиль пользователя.

### RBAC

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  "$BASE/users" -H "Authorization: Bearer $ACCESS"
```

Ожидаемо: `403` — обычный пользователь не admin.

### Rate limit

```bash
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w '%{http_code}\n' \
    -X POST "$BASE/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"email\":\"$EMAIL\",\"password\":\"WrongPassword123!\"}"
done
```

Ожидаемо: первые четыре `401`, затем `429` (один успешный login уже израсходовал
одну попытку из лимита `5/minute`).

### Смена пароля

```bash
curl -s -X POST "$BASE/auth/password/change" \
  -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d "{\"current_password\":\"$PASSWORD\",\"new_password\":\"NewCorrectHorseBatteryStaple2!\"}" \
  | jq

# старый refresh отозван
curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST "$BASE/auth/refresh" \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"
```

Ожидаемо: смена `200`; старый refresh — `401`. Access-токен остаётся валидным
до 15 минут — это документированное ограничение.

### Audit

```bash
docker compose exec postgres psql -U app -d app -c \
  "select event, outcome from audit_log order by id desc limit 8;"
```

Ожидаемо: `auth.register`, `auth.login`, `auth.password_changed`,
`auth.refresh` с `success/denied`.

### Что сказать

- пароли — Argon2id, refresh хранится как SHA-256-хеш;
- чужой объект возвращает `404`, а не `403`;
- rate limit `5/minute` на auth;
- смена пароля отзывает refresh, access живёт до TTL;
- audit log пишется в БД и stdout.

---

## 8. Быстрый маршрут на 20 минут

| Минуты | Что показать |
|---|---|
| 0–2 | архитектура и pipeline |
| 2–5 | сценарий 1 (Gitleaks) |
| 5–8 | сценарий 2 (SCA) |
| 8–11 | сценарий 3 (SAST) |
| 11–15 | сценарий 4 (waiver) |
| 15–18 | сценарий 5 (pinning + release digest) |
| 18–20 | сценарий 6 (HTML-отчёт) и вопросы |

Сценарий 7 — если спросят про безопасность самого приложения.
