# Supply chain: GHCR, Cosign, build provenance

| Параметр | Значение |
|---|---|
| Workflow | `.github/workflows/release.yml` |
| Registry | GHCR: `ghcr.io/gornyhivan01/devsecops-baseline` |
| Триггер | tag `v*`, manual dispatch |
| Подпись | Cosign keyless (OIDC GitHub Actions) |
| Provenance | GitHub build provenance (SLSA-style attestation) |
| SBOM | CycloneDX, Syft; attestation + artifact |

## Что делает release.yml

1. Собирает образ из `Dockerfile` и публикует в GHCR с тегами `vX.Y.Z` и `sha-...`.
2. Подписывает digest ключом без хранения: `cosign sign --yes`.
3. Проверяет подпись через `cosign verify` (identity workflow + OIDC issuer).
4. Создаёт GitHub attestation build provenance (`actions/attest-build-provenance`).
5. Сканирует **тот же digest** через Trivy и прогоняет
   `release_gate.py --only-trivy` до подписи Cosign. Отчёт —
   `release-security-reports-<run_id>`.
6. Генерирует CycloneDX SBOM (Syft), аттестует его и выгружает артефактом.

Права job:

```yaml
permissions:
  contents: read
  packages: write
  id-token: write
  attestations: write
```

PAT не нужен: используется `GITHUB_TOKEN`.

## Первый запуск

1. Смержить PR с `release.yml`.
2. Создать тег:
   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```
3. Дождаться job `Release → publish`.
4. По умолчанию package остаётся **private** (ADR-018). Для анонимного pull
   нужен отдельный осознанный шаг: **Package settings → Change visibility →
   Public**; для private используйте `docker login ghcr.io`.

## Проверка подписи

```bash
cosign verify \
  ghcr.io/gornyhivan01/devsecops-baseline:v0.1.0 \
  --certificate-identity-regexp \
    '^https://github.com/gornyhivan01/devsecops-baseline/.github/workflows/release.yml@refs/tags/.*$' \
  --certificate-oidc-issuer \
    https://token.actions.githubusercontent.com
```

## Проверка provenance

```bash
gh attestation verify \
  oci://ghcr.io/gornyhivan01/devsecops-baseline:v0.1.0 \
  --owner gornyhivan01
```

## Проверка SBOM

Для private package сначала выполните `docker login ghcr.io`. Затем:

```bash
docker run --rm \
  -v "$PWD:/out" \
  ghcr.io/anchore/syft:latest \
  ghcr.io/gornyhivan01/devsecops-baseline:v0.1.0 \
  -o cyclonedx-json=/out/sbom.cdx.json
```

## Ограничения

- workflow **подготовлен**, но полный прогон возможен только после tag и публикации
  в GHCR;
- staging-деплой и rollback в этот workflow не входят (этап 5);
- RS256/keyless JWT — отдельная задача этапа 6;
- actions закреплены по commit SHA, Docker-образы — по digest; обновления
  приходят через Dependabot;
- GitHub attestation — это build provenance, а не «полный» SLSA L3-сертификат.
