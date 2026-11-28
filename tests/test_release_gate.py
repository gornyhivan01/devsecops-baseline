"""Тесты fail-closed release gate и механизма waivers."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from types import ModuleType

import pytest

GATE_PATH = Path(__file__).resolve().parents[1] / "security" / "release_gate.py"


def _load_gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_gate", GATE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses внутри gate ищут модуль в sys.modules по __module__.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gate = _load_gate()

CLEAN_REPORTS: dict[str, object] = {
    "bandit.json": {"results": []},
    "semgrep.json": {"results": [], "errors": []},
    "pip-audit.json": {"dependencies": []},
    "checkov.json": {"results": {"failed_checks": []}},
    "trivy.json": {"Results": []},
    "sbom.cdx.json": {},
    "sbom.spdx.json": {},
}


def _write_reports(root: Path, reports: dict[str, object]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name, payload in reports.items():
        (root / name).write_text(json.dumps(payload), encoding="utf-8")


def _write_waivers(path: Path, waivers: list[dict[str, object]]) -> None:
    if not waivers:
        path.write_text("waivers: []\n", encoding="utf-8")
        return
    lines = ["waivers:"]
    for waiver in waivers:
        lines.append(f"  - id: {waiver['id']}")
        lines.append(f"    scanner: {waiver['scanner']}")
        lines.append(f"    owner: {waiver['owner']}")
        lines.append(f"    reason: {waiver['reason']}")
        lines.append(f"    expires_at: {waiver['expires_at']}")
        packages = waiver.get("packages")
        if isinstance(packages, list):
            lines.append("    packages:")
            lines.extend(f"      - {package}" for package in packages)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _trivy_report(cve: str = "CVE-2026-0001", package: str = "openssl") -> dict[str, object]:
    return {
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": cve,
                        "PkgName": package,
                        "Severity": "HIGH",
                        "Title": "test finding",
                    }
                ]
            }
        ]
    }


def _waiver(expires_at: str, packages: list[str] | None = None) -> dict[str, object]:
    waiver: dict[str, object] = {
        "id": "CVE-2026-0001",
        "scanner": "trivy",
        "owner": "owner",
        "reason": "test waiver",
        "expires_at": expires_at,
    }
    if packages is not None:
        waiver["packages"] = packages
    return waiver


def _run(monkeypatch: pytest.MonkeyPatch, reports: Path, waivers: Path, *extra: str) -> int:
    monkeypatch.setattr(
        sys,
        "argv",
        ["release_gate.py", str(reports), "--waivers", str(waivers), *extra],
    )
    return gate.main()


def test_clean_reports_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Без находок gate проходит."""
    _write_reports(tmp_path / "reports", CLEAN_REPORTS)
    _write_waivers(tmp_path / "waivers.yaml", [])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    assert code == 0
    assert "SECURITY GATE: PASSED" in capsys.readouterr().out


def test_unwaived_finding_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """HIGH-находка без waiver блокирует gate."""
    _write_reports(
        tmp_path / "reports",
        {**CLEAN_REPORTS, "trivy.json": _trivy_report()},
    )
    _write_waivers(tmp_path / "waivers.yaml", [])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    out = capsys.readouterr().out
    assert code == 1
    assert "SECURITY GATE: FAILED" in out
    assert "CVE-2026-0001" in out


def test_valid_waiver_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Действующий waiver с owner и сроком подавляет находку."""
    future = (date.today() + timedelta(days=30)).isoformat()
    _write_reports(
        tmp_path / "reports",
        {**CLEAN_REPORTS, "trivy.json": _trivy_report()},
    )
    _write_waivers(tmp_path / "waivers.yaml", [_waiver(future)])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    out = capsys.readouterr().out
    assert code == 0
    assert "waived: [trivy] CVE-2026-0001" in out


def test_expired_waiver_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Просроченный waiver — ошибка, а не исключение."""
    past = (date.today() - timedelta(days=1)).isoformat()
    _write_reports(
        tmp_path / "reports",
        {**CLEAN_REPORTS, "trivy.json": _trivy_report()},
    )
    _write_waivers(tmp_path / "waivers.yaml", [_waiver(past)])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    out = capsys.readouterr().out
    assert code == 1
    assert "EXPIRED" in out


def test_waiver_package_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Waiver для другого пакета не подавляет находку."""
    future = (date.today() + timedelta(days=30)).isoformat()
    _write_reports(
        tmp_path / "reports",
        {**CLEAN_REPORTS, "trivy.json": _trivy_report(package="openssl")},
    )
    _write_waivers(
        tmp_path / "waivers.yaml",
        [_waiver(future, packages=["util-linux"])],
    )

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    assert code == 1


def test_missing_report_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Отсутствующий отчёт нельзя подавить waiver-ом."""
    reports = dict(CLEAN_REPORTS)
    del reports["trivy.json"]
    _write_reports(tmp_path / "reports", reports)
    _write_waivers(tmp_path / "waivers.yaml", [])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    out = capsys.readouterr().out
    assert code == 1
    assert "Missing required report: trivy.json" in out


def test_only_trivy_skips_other_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Release-скан проверяет только trivy.json и не требует SBOM/SAST."""
    _write_reports(tmp_path / "reports", {"trivy.json": {"Results": []}})
    _write_waivers(tmp_path / "waivers.yaml", [])

    code = _run(
        monkeypatch,
        tmp_path / "reports",
        tmp_path / "waivers.yaml",
        "--only-trivy",
    )

    assert code == 0
    assert "SECURITY GATE: PASSED" in capsys.readouterr().out


def test_malformed_report_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Пустой JSON вместо отчёта не считается «всё чисто»."""
    _write_reports(
        tmp_path / "reports",
        {**CLEAN_REPORTS, "bandit.json": {}},
    )
    _write_waivers(tmp_path / "waivers.yaml", [])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    out = capsys.readouterr().out
    assert code == 1
    assert "Invalid report bandit.json" in out


def test_unknown_waiver_scanner_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Опечатка в scanner делает waiver невалидным."""
    future = (date.today() + timedelta(days=30)).isoformat()
    waiver = _waiver(future)
    waiver["scanner"] = "snyk"
    _write_reports(tmp_path / "reports", CLEAN_REPORTS)
    _write_waivers(tmp_path / "waivers.yaml", [waiver])

    code = _run(monkeypatch, tmp_path / "reports", tmp_path / "waivers.yaml")

    out = capsys.readouterr().out
    assert code == 1
    assert "unknown scanner 'snyk'" in out
