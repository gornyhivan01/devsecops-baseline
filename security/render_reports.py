#!/usr/bin/env python3
"""Render a human-readable security report from scanner JSON files or a zip.

Usage:
    python security/render_reports.py reports
    python security/render_reports.py security-reports-123.zip --html report.html
"""

from __future__ import annotations

import argparse
import html
import json
import tempfile
import zipfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "ERROR": 1,
    "MEDIUM": 2,
    "WARNING": 2,
    "WARN": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}
SEVERITY_CLASS = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "ERROR": "high",
    "MEDIUM": "medium",
    "WARNING": "medium",
    "WARN": "medium",
    "LOW": "low",
    "INFO": "info",
    "UNKNOWN": "unknown",
}


@dataclass(frozen=True)
class Finding:
    scanner: str
    severity: str
    title: str
    location: str
    detail: str = ""


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _severity(value: object) -> str:
    severity = str(value or "UNKNOWN").upper()
    if severity == "ERROR":
        return "HIGH"
    if severity in {"WARNING", "WARN"}:
        return "MEDIUM"
    return severity if severity in SEVERITY_ORDER else "UNKNOWN"


def _bandit(root: Path) -> list[Finding]:
    data = _read_json(root / "bandit.json")
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return []
    findings: list[Finding] = []
    for issue in data["results"]:
        if not isinstance(issue, dict):
            continue
        findings.append(
            Finding(
                scanner="Bandit",
                severity=_severity(issue.get("issue_severity")),
                title=str(issue.get("test_id", "unknown")),
                location=f"{issue.get('filename', '?')}:{issue.get('line_number', '?')}",
                detail=str(issue.get("issue_text", "")).strip(),
            )
        )
    return findings


def _semgrep(root: Path) -> list[Finding]:
    data = _read_json(root / "semgrep.json")
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return []
    findings: list[Finding] = []
    for issue in data["results"]:
        if not isinstance(issue, dict):
            continue
        start = issue.get("start") if isinstance(issue.get("start"), dict) else {}
        extra = issue.get("extra") if isinstance(issue.get("extra"), dict) else {}
        findings.append(
            Finding(
                scanner="Semgrep",
                severity=_severity(extra.get("severity")),
                title=str(issue.get("check_id", "unknown")),
                location=f"{issue.get('path', '?')}:{start.get('line', '?')}",
                detail=str(extra.get("message", "")).strip(),
            )
        )
    return findings


def _pip_audit(root: Path) -> list[Finding]:
    data = _read_json(root / "pip-audit.json")
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        return []
    findings: list[Finding] = []
    for dependency in data["dependencies"]:
        if not isinstance(dependency, dict):
            continue
        name = str(dependency.get("name", "unknown"))
        version = str(dependency.get("version", "?"))
        for vulnerability in dependency.get("vulns") or []:
            if not isinstance(vulnerability, dict):
                continue
            findings.append(
                Finding(
                    scanner="pip-audit",
                    severity="UNKNOWN",
                    title=str(vulnerability.get("id", "unknown")),
                    location=f"{name}=={version}",
                    detail=str(vulnerability.get("description", "")).strip(),
                )
            )
    return findings


def _checkov(root: Path) -> list[Finding]:
    data = _read_json(root / "checkov.json")
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict) or not isinstance(data.get("results"), dict):
        return []
    findings: list[Finding] = []
    for issue in data["results"].get("failed_checks") or []:
        if not isinstance(issue, dict):
            continue
        findings.append(
            Finding(
                scanner="Checkov",
                severity=_severity(issue.get("severity")),
                title=str(issue.get("check_id", "unknown")),
                location=str(issue.get("file_path", "?")),
                detail=str(issue.get("check_name", "")).strip(),
            )
        )
    return findings


def _trivy(root: Path) -> list[Finding]:
    data = _read_json(root / "trivy.json")
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        return []
    findings: list[Finding] = []
    for result in data["Results"]:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target", "?"))
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            findings.append(
                Finding(
                    scanner="Trivy",
                    severity=_severity(vulnerability.get("Severity")),
                    title=str(vulnerability.get("VulnerabilityID", "unknown")),
                    location=f"{target} / {vulnerability.get('PkgName', '?')}",
                    detail=str(vulnerability.get("Title", "")).strip(),
                )
            )
        for issue in result.get("Misconfigurations") or []:
            if not isinstance(issue, dict):
                continue
            findings.append(
                Finding(
                    scanner="Trivy",
                    severity=_severity(issue.get("Severity")),
                    title=str(issue.get("ID", "unknown")),
                    location=target,
                    detail=str(issue.get("Title", "")).strip(),
                )
            )
        for issue in result.get("Secrets") or []:
            if not isinstance(issue, dict):
                continue
            findings.append(
                Finding(
                    scanner="Trivy",
                    severity="HIGH",
                    title=str(issue.get("RuleID", "secret")),
                    location=target,
                    detail=str(issue.get("Title", "")).strip(),
                )
            )
    return findings


def _gitleaks(root: Path) -> list[Finding]:
    data = _read_json(root / "gitleaks.sarif")
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        return []
    findings: list[Finding] = []
    for run in data["runs"]:
        if not isinstance(run, dict):
            continue
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            locations = result.get("locations") or []
            location = "?"
            if locations and isinstance(locations[0], dict):
                physical = locations[0].get("physicalLocation") or {}
                artifact = physical.get("artifactLocation") or {}
                region = physical.get("region") or {}
                location = f"{artifact.get('uri', '?')}:{region.get('startLine', '?')}"
            findings.append(
                Finding(
                    scanner="Gitleaks",
                    severity="HIGH",
                    title=str(result.get("ruleId", "secret")),
                    location=location,
                    detail=str(result.get("message", "")).strip(),
                )
            )
    return findings


def _sbom_counts(root: Path) -> tuple[int | None, int | None]:
    cdx = _read_json(root / "sbom.cdx.json")
    spdx = _read_json(root / "sbom.spdx.json")
    cdx_count = len(cdx.get("components", [])) if isinstance(cdx, dict) else None
    spdx_count = len(spdx.get("packages", [])) if isinstance(spdx, dict) else None
    return cdx_count, spdx_count


def _find_root(source: Path) -> Path:
    if not source.exists():
        return source
    if source.is_dir():
        return source
    if source.suffix.lower() != ".zip":
        raise SystemExit(f"Ожидается каталог или zip: {source}")
    temp_dir = tempfile.mkdtemp(prefix="security-reports-")
    with zipfile.ZipFile(source) as archive:
        archive.extractall(temp_dir)
    # Возвращаем каталог, где лежит хотя бы один известный отчёт.
    for candidate in [Path(temp_dir), *Path(temp_dir).rglob("*")]:
        if candidate.is_dir() and any(
            (candidate / name).exists()
            for name in (
                "bandit.json",
                "semgrep.json",
                "pip-audit.json",
                "checkov.json",
                "trivy.json",
                "gitleaks.sarif",
            )
        ):
            return candidate
    return Path(temp_dir)


def _collect(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for collector in (_bandit, _semgrep, _pip_audit, _checkov, _trivy, _gitleaks):
        findings.extend(collector(root))
    return sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), item.scanner, item.title),
    )


def _render_markdown(
    findings: list[Finding], cdx: int | None, spdx: int | None, source: Path
) -> str:
    counts = Counter(item.severity for item in findings)
    lines = [
        "# Security report",
        "",
        f"- Источник: `{source}`",
        f"- Сформирован: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"- Находок: **{len(findings)}**",
    ]
    if cdx is not None:
        lines.append(f"- CycloneDX components: **{cdx}**")
    if spdx is not None:
        lines.append(f"- SPDX packages: **{spdx}**")
    lines += ["", "## Сводка", "", "| Severity | Кол-во |", "|---|---:|"]
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"):
        if counts.get(severity):
            lines.append(f"| {severity} | {counts[severity]} |")
    if not findings:
        lines += ["", "_Находок нет._"]
        return "\n".join(lines) + "\n"
    lines += [
        "",
        "## Находки",
        "",
        "| Scanner | Severity | Finding | Location |",
        "|---|---|---|---|",
    ]
    for item in findings:
        title = item.title.replace("|", "\\|")
        location = item.location.replace("|", "\\|")
        lines.append(f"| {item.scanner} | {item.severity} | `{title}` | `{location}` |")
    return "\n".join(lines) + "\n"


def _render_html(findings: list[Finding], cdx: int | None, spdx: int | None, source: Path) -> str:
    counts = Counter(item.severity for item in findings)
    cards = "".join(
        f'<div class="card {SEVERITY_CLASS.get(severity, "unknown")}">'
        f"<span>{severity}</span><strong>{counts[severity]}</strong></div>"
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
        if counts.get(severity)
    )
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(item.scanner)}</td>"
        f'<td><span class="badge {SEVERITY_CLASS.get(item.severity, "unknown")}">'
        f"{html.escape(item.severity)}</span></td>"
        f"<td><code>{html.escape(item.title)}</code>"
        f'<div class="detail">{html.escape(item.detail)}</div></td>'
        f"<td><code>{html.escape(item.location)}</code></td>"
        "</tr>"
        for item in findings
    )
    sbom = []
    if cdx is not None:
        sbom.append(f"CycloneDX: {cdx}")
    if spdx is not None:
        sbom.append(f"SPDX: {spdx}")
    table = (
        "<table><thead><tr><th>Scanner</th><th>Severity</th>"
        "<th>Finding</th><th>Location</th></tr></thead><tbody>" + rows + "</tbody></table>"
        if findings
        else '<div class="empty">Находок нет.</div>'
    )
    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report</title>
<style>
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
body {{ margin: 0; background: #f5f7fb; color: #172033; }}
main {{ max-width: 1180px; margin: 0 auto; padding: 32px 20px 64px; }}
h1 {{ margin: 0 0 8px; font-size: 30px; }}
.meta {{ color: #5b667a; margin-bottom: 24px; }}
.cards {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 20px 0 28px; }}
.card {{ min-width: 120px; padding: 12px 16px; border-radius: 12px; background: #fff;
         box-shadow: 0 2px 10px #17203312; display: flex; justify-content: space-between; }}
.card span {{ color: #5b667a; font-size: 12px; letter-spacing: .04em; }}
.card strong {{ font-size: 20px; }}
.card.critical {{ border-left: 5px solid #8b1e3f; }}
.card.high {{ border-left: 5px solid #c2410c; }}
.card.medium {{ border-left: 5px solid #b45309; }}
.card.low {{ border-left: 5px solid #2563eb; }}
.card.info {{ border-left: 5px solid #64748b; }}
.card.unknown {{ border-left: 5px solid #94a3b8; }}
.panel {{ background: #fff; border-radius: 14px; box-shadow: 0 2px 14px #17203312;
          overflow: hidden; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ text-align: left; padding: 12px 14px; border-bottom: 1px solid #e7ebf3;
          vertical-align: top; }}
th {{ background: #eef2f9; color: #3f4a5f; font-size: 12px; text-transform: uppercase;
      letter-spacing: .04em; }}
tr:last-child td {{ border-bottom: 0; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
.detail {{ color: #5b667a; font-size: 12px; margin-top: 4px; }}
.badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px;
          font-size: 11px; font-weight: 700; }}
.badge.critical {{ background: #fce7f3; color: #8b1e3f; }}
.badge.high {{ background: #ffedd5; color: #9a3412; }}
.badge.medium {{ background: #fef3c7; color: #92400e; }}
.badge.low {{ background: #dbeafe; color: #1e40af; }}
.badge.info {{ background: #e2e8f0; color: #334155; }}
.badge.unknown {{ background: #f1f5f9; color: #475569; }}
.empty {{ padding: 28px; color: #5b667a; }}
@media (prefers-color-scheme: dark) {{
  body {{ background: #0f172a; color: #e5e7eb; }}
  .panel, .card {{ background: #1e293b; }}
  th {{ background: #273449; color: #cbd5e1; }}
  th, td {{ border-color: #334155; }}
  .meta, .detail, .empty {{ color: #94a3b8; }}
}}
</style>
</head>
<body>
<main>
<h1>Security report</h1>
<div class="meta">Источник: <code>{html.escape(str(source))}</code> ·
{datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")} · находок: {len(findings)}
{"· " + " · ".join(sbom) if sbom else ""}</div>
<div class="cards">{cards}</div>
<div class="panel">
{table}
</div>
</main>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Render security JSON reports")
    parser.add_argument("source", type=Path, help="каталог reports/ или zip-архив")
    parser.add_argument("--html", type=Path, default=Path("security-report.html"))
    parser.add_argument("--markdown", type=Path, default=Path("security-summary.md"))
    args = parser.parse_args()

    root = _find_root(args.source)
    findings = _collect(root)
    cdx, spdx = _sbom_counts(root)
    args.markdown.write_text(_render_markdown(findings, cdx, spdx, args.source), encoding="utf-8")
    args.html.write_text(_render_html(findings, cdx, spdx, args.source), encoding="utf-8")
    print(f"HTML: {args.html}")
    print(f"Markdown: {args.markdown}")
    print(f"Findings: {len(findings)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
