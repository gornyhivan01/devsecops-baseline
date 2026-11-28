"""Fail-closed security gate for JSON reports with time-limited waivers.

Usage:
    python security/release_gate.py reports --waivers security-waivers.yaml

The gate fails if:
- a required report is missing or malformed;
- a scanner reports an infrastructure error;
- a High/Critical finding (Medium for Bandit) is not covered by a valid
  waiver.

A waiver is valid only with an owner, a reason and a future ``expires_at``.
An expired waiver is itself a failure: risk acceptance must be reviewed.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import yaml

REQUIRED_REPORTS = (
    "bandit.json",
    "semgrep.json",
    "pip-audit.json",
    "checkov.json",
    "trivy.json",
    "sbom.cdx.json",
    "sbom.spdx.json",
)

WAIVER_SCANNERS = {"bandit", "semgrep", "sca", "iac", "trivy"}


@dataclass(frozen=True)
class Finding:
    """Одна находка сканера, которую можно подавить waiver-ом."""

    scanner: str
    identifier: str
    package: str | None
    detail: str

    def as_text(self) -> str:
        package = f" {self.package}" if self.package else ""
        return f"[{self.scanner}] {self.identifier}{package}: {self.detail}"


@dataclass(frozen=True)
class Waiver:
    """Одобренное, ограниченное по времени исключение."""

    identifier: str
    scanner: str
    owner: str
    reason: str
    expires_at: date
    packages: frozenset[str] | None

    def matches(self, finding: Finding) -> bool:
        if self.scanner != finding.scanner or self.identifier != finding.identifier:
            return False
        if self.packages is not None and finding.package not in self.packages:
            return False
        return True


def _read_json(path: Path, errors: list[str]) -> Any:
    if not path.is_file():
        errors.append(f"Missing required report: {path.name}")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append(f"Invalid report {path.name}: {exc}")
        return None


def _invalid(path: Path, errors: list[str], reason: str) -> None:
    errors.append(f"Invalid report {path.name}: {reason}")


def _collect_bandit(root: Path, errors: list[str]) -> list[Finding]:
    data = _read_json(root / "bandit.json", errors)
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        _invalid(root / "bandit.json", errors, "expected {'results': [...]}")
        return []
    findings = []
    for issue in data["results"]:
        if str(issue.get("issue_severity", "")).upper() in {"MEDIUM", "HIGH"}:
            location = f"{issue.get('filename')}:{issue.get('line_number')}"
            findings.append(
                Finding(
                    scanner="bandit",
                    identifier=str(issue.get("test_id", "unknown")),
                    package=None,
                    detail=f"{location} {issue.get('issue_text', '')}".strip(),
                )
            )
    return findings


def _collect_semgrep(root: Path, errors: list[str]) -> list[Finding]:
    data = _read_json(root / "semgrep.json", errors)
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        _invalid(root / "semgrep.json", errors, "expected {'results': [...]}")
        return []
    if data.get("errors"):
        errors.append("Semgrep scanner errors: the report is incomplete")
    findings = []
    for issue in data["results"]:
        severity = str(issue.get("extra", {}).get("severity", "")).upper()
        if severity in {"ERROR", "HIGH", "CRITICAL"}:
            start = issue.get("start", {})
            findings.append(
                Finding(
                    scanner="semgrep",
                    identifier=str(issue.get("check_id", "unknown")),
                    package=None,
                    detail=f"{issue.get('path')}:{start.get('line')}",
                )
            )
    return findings


def _collect_sca(root: Path, errors: list[str]) -> list[Finding]:
    data = _read_json(root / "pip-audit.json", errors)
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        _invalid(root / "pip-audit.json", errors, "expected {'dependencies': [...]}")
        return []
    findings = []
    for dependency in data["dependencies"]:
        name = str(dependency.get("name", "unknown"))
        version = str(dependency.get("version", "?"))
        for vulnerability in dependency.get("vulns") or []:
            findings.append(
                Finding(
                    scanner="sca",
                    identifier=str(vulnerability.get("id", "unknown")),
                    package=name,
                    detail=f"{name} {version}",
                )
            )
    return findings


def _collect_iac(root: Path, errors: list[str]) -> list[Finding]:
    data = _read_json(root / "checkov.json", errors)
    if data is None:
        return []
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict) or not isinstance(data.get("results"), dict):
        _invalid(root / "checkov.json", errors, "expected {'results': {...}}")
        return []
    findings = []
    for issue in data["results"].get("failed_checks") or []:
        location = f"{issue.get('file_path')}:{issue.get('file_line_range')}"
        findings.append(
            Finding(
                scanner="iac",
                identifier=str(issue.get("check_id", "unknown")),
                package=None,
                detail=f"{location} {issue.get('check_name', '')}".strip(),
            )
        )
    return findings


def _collect_container(root: Path, errors: list[str]) -> list[Finding]:
    data = _read_json(root / "trivy.json", errors)
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        _invalid(root / "trivy.json", errors, "expected {'Results': [...]}")
        return []
    findings = []
    for result in data["Results"]:
        for vulnerability in result.get("Vulnerabilities") or []:
            if str(vulnerability.get("Severity", "")).upper() in {"CRITICAL", "HIGH"}:
                findings.append(
                    Finding(
                        scanner="trivy",
                        identifier=str(vulnerability.get("VulnerabilityID", "unknown")),
                        package=str(vulnerability.get("PkgName", "unknown")),
                        detail=str(vulnerability.get("Title", "")),
                    )
                )
        for issue in result.get("Misconfigurations") or []:
            if str(issue.get("Severity", "")).upper() in {"CRITICAL", "HIGH"}:
                findings.append(
                    Finding(
                        scanner="trivy",
                        identifier=str(issue.get("ID", "unknown")),
                        package=None,
                        detail=str(issue.get("Title", "")),
                    )
                )
        for issue in result.get("Secrets") or []:
            findings.append(
                Finding(
                    scanner="trivy",
                    identifier=str(issue.get("RuleID", "unknown")),
                    package=None,
                    detail=str(issue.get("Title", "")),
                )
            )
    return findings


def load_waivers(path: Path) -> tuple[list[Waiver], list[str]]:
    """Читает и валидирует реестр; возвращает действующие waivers и ошибки."""
    errors: list[str] = []
    if not path.is_file():
        return [], [f"Waivers file not found: {path}"]
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [], [f"Invalid waivers file {path}: {exc}"]
    if not isinstance(data, dict) or not isinstance(data.get("waivers"), list):
        return [], [f"Invalid waivers file {path}: expected {{'waivers': [...]}}"]

    today = datetime.now(timezone.utc).date()
    waivers: list[Waiver] = []
    seen: set[tuple[str, str, frozenset[str] | None]] = set()
    for index, item in enumerate(data["waivers"], start=1):
        prefix = f"Waiver #{index}"
        if not isinstance(item, dict):
            errors.append(f"{prefix}: expected a mapping")
            continue
        missing = [
            field
            for field in ("id", "scanner", "owner", "reason", "expires_at")
            if not str(item.get(field, "")).strip()
        ]
        if missing:
            errors.append(f"{prefix}: missing fields: {', '.join(missing)}")
            continue
        scanner = str(item["scanner"]).strip().lower()
        if scanner not in WAIVER_SCANNERS:
            errors.append(f"{prefix}: unknown scanner '{scanner}'")
            continue
        try:
            expires_at = date.fromisoformat(str(item["expires_at"]))
        except ValueError:
            errors.append(f"{prefix}: expires_at must be YYYY-MM-DD")
            continue
        packages_value = item.get("packages")
        packages = None
        if packages_value is not None:
            if not isinstance(packages_value, list) or not all(
                isinstance(package, str) for package in packages_value
            ):
                errors.append(f"{prefix}: packages must be a list of strings")
                continue
            packages = frozenset(packages_value)

        identifier = str(item["id"]).strip()
        key = (scanner, identifier, packages)
        if key in seen:
            errors.append(f"{prefix}: duplicate waiver for {scanner} {identifier}")
            continue
        seen.add(key)

        if expires_at < today:
            errors.append(
                f"{prefix}: EXPIRED {scanner} {identifier} (expired {expires_at.isoformat()})"
            )
            continue

        waivers.append(
            Waiver(
                identifier=identifier,
                scanner=scanner,
                owner=str(item["owner"]).strip(),
                reason=str(item["reason"]).strip(),
                expires_at=expires_at,
                packages=packages,
            )
        )
    return waivers, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail-closed security release gate")
    parser.add_argument("reports", nargs="?", default="reports", help="directory with JSON reports")
    parser.add_argument(
        "--waivers",
        default="security-waivers.yaml",
        help="YAML file with reviewed, time-limited exceptions",
    )
    parser.add_argument(
        "--only-trivy",
        action="store_true",
        help="check only trivy.json (used for release image digest scan)",
    )
    args = parser.parse_args()

    root = Path(args.reports)
    errors: list[str] = []
    findings: list[Finding] = []
    if args.only_trivy:
        findings += _collect_container(root, errors)
    else:
        findings += _collect_bandit(root, errors)
        findings += _collect_semgrep(root, errors)
        findings += _collect_sca(root, errors)
        findings += _collect_iac(root, errors)
        findings += _collect_container(root, errors)

        for name in ("sbom.cdx.json", "sbom.spdx.json"):
            if not (root / name).is_file():
                errors.append(f"Missing required report: {name}")

    waivers, waiver_errors = load_waivers(Path(args.waivers))
    errors += waiver_errors

    blocked: list[Finding] = []
    used: dict[int, int] = {}
    for finding in findings:
        index = next(
            (position for position, waiver in enumerate(waivers) if waiver.matches(finding)),
            None,
        )
        if index is None:
            blocked.append(finding)
        else:
            used[index] = used.get(index, 0) + 1

    if errors or blocked:
        print("SECURITY GATE: FAILED")
        for error in errors:
            print(" -", error)
        for finding in blocked:
            print(" -", finding.as_text())
        return 1

    print("SECURITY GATE: PASSED")
    for index, count in sorted(used.items()):
        waiver = waivers[index]
        print(
            f" - waived: [{waiver.scanner}] {waiver.identifier} "
            f"({count} finding(s)), owner={waiver.owner}, "
            f"expires={waiver.expires_at.isoformat()}"
        )
    for index, waiver in enumerate(waivers):
        if index not in used:
            print(f" - note: [{waiver.scanner}] {waiver.identifier} did not match any finding")
    return 0


if __name__ == "__main__":
    sys.exit(main())
