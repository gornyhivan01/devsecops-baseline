# Демо: SAST-находка (Bandit)

**Цель.** Показать, что небезопасный вызов `subprocess` с `shell=True`
блокирует merge, а исправление проходит gate.

**Время:** ~3 минуты.

## До исправления

```bash
mkdir -p /tmp/demo-sast
cat > /tmp/demo-sast/demo_vuln.py <<'PY'
import subprocess


def ping(host: str) -> None:
    subprocess.run(f"ping -c 1 {host}", shell=True, check=False)
PY

uvx bandit==1.8.6 -r /tmp/demo-sast
```

**Фактический результат (2026-11-28):**

```text
>> Issue: [B404:blacklist] Consider possible security implications associated with the subprocess module.
>> Issue: [B602:subprocess_popen_with_shell_equals_true] subprocess call with shell=True identified, security issue.
   Severity: Medium   Confidence: High
exit: 1
```

`B602` — Medium, поэтому release gate блокирует PR.

## Исправление

```bash
cat > /tmp/demo-sast/demo_vuln.py <<'PY'
import subprocess


def ping(host: str) -> None:
    subprocess.run(["ping", "-c", "1", host], shell=False, check=False)
PY

uvx bandit==1.8.6 -r /tmp/demo-sast
```

**Фактический результат после:**

```text
>> Issue: [B404:blacklist] ...
   Severity: Low   Confidence: High
exit: 1
```

Bandit всё ещё выходит с кодом 1 из-за Low `B404`, но **release gate проверяет
только Medium/High**, поэтому gate проходит. Это осознанная политика: Low
попадает в отчёт, но не блокирует merge.

## В PR

1. Ветка `demo/sast`, добавить файл с `shell=True`, открыть PR.
2. `scan` падает на `Security release gate` (B602 Medium).
3. Исправить на список аргументов и `shell=False`; `scan` зелёный.

## Очистка

```bash
rm -rf /tmp/demo-sast
```

**Вывод.** SAST блокирует реальный небезопасный вызов; severity-политика gate
отличает Medium/High от информационных Low.
