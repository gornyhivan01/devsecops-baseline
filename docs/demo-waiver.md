# Демо: waiver (исключение с owner и expiry)

**Цель.** Показать, что находку можно подавить только явным waiver с owner,
причиной и сроком; просроченный waiver ломает gate.

**Время:** ~4 минуты.

## Подготовка отчётов

```bash
mkdir -p /tmp/demo-reports
printf '{"results":[]}' > /tmp/demo-reports/bandit.json
printf '{"results":[],"errors":[]}' > /tmp/demo-reports/semgrep.json
printf '{"dependencies":[]}' > /tmp/demo-reports/pip-audit.json
printf '{"results":{"failed_checks":[]}}' > /tmp/demo-reports/checkov.json
printf '{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"demo","Severity":"HIGH","Title":"demo","FixedVersion":"1.0.1"}]}]}' > /tmp/demo-reports/trivy.json
printf '{}' > /tmp/demo-reports/sbom.cdx.json
printf '{}' > /tmp/demo-reports/sbom.spdx.json
```

## Без waiver

```bash
printf 'waivers: []\n' > /tmp/demo-waivers.yaml
uv run --no-project --with pyyaml \
  python security/release_gate.py /tmp/demo-reports \
  --waivers /tmp/demo-waivers.yaml
```

**Фактический результат:**

```text
SECURITY GATE: FAILED
 - [trivy] CVE-2099-0001 demo: demo
exit: 1
```

## С действующим waiver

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

**Фактический результат:**

```text
SECURITY GATE: PASSED
 - waived: [trivy] CVE-2099-0001 (1 finding(s)), owner=gornyhivan01, expires=2027-02-28
exit: 0
```

## Просроченный waiver

```bash
sed -i 's/2027-02-28/2020-01-01/' /tmp/demo-waivers.yaml
uv run --no-project --with pyyaml \
  python security/release_gate.py /tmp/demo-reports \
  --waivers /tmp/demo-waivers.yaml
```

**Фактический результат:**

```text
SECURITY GATE: FAILED
 - Waiver #1: EXPIRED trivy CVE-2099-0001 (expired 2020-01-01)
exit: 1
```

## В PR

1. Ветка `demo/waiver`, добавить запись в `security-waivers.yaml` с owner,
   reason и `expires_at`.
2. `scan` проходит с `waived: ...`; без waiver — падает.
3. Просроченный waiver — падает всегда.

## Очистка

```bash
rm -rf /tmp/demo-reports /tmp/demo-waivers.yaml
```

**Вывод.** Waiver — не «выключить сканер», а управляемое исключение с
владельцем и сроком; gate остаётся fail-closed.
