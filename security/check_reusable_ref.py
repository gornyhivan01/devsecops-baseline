#!/usr/bin/env python3
"""Fail if a reusable workflow and its gate scripts are pinned inconsistently.

The reusable security workflow is referenced twice in
``.github/workflows/reusable-scan.yml``: in ``uses:`` and in the
``workflow-ref`` input. Both values must resolve to the same immutable
40-character commit SHA. Otherwise the YAML workflow and ``release_gate.py``
may come from different revisions.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

WORKFLOW = Path(".github/workflows/reusable-scan.yml")
SHA40 = re.compile(r"^[0-9a-f]{40}$")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^'\"\s#]+)")
WORKFLOW_REF = re.compile(r"^\s*workflow-ref:\s*['\"]?([^'\"\s#]+)")
REUSABLE = "devsecops-workflows/.github/workflows/"


def _parse(path: Path) -> tuple[str | None, str | None, list[str]]:
    uses_ref: str | None = None
    workflow_ref: str | None = None
    errors: list[str] = []

    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = USES.match(line)
        if match and REUSABLE in match.group(1):
            target = match.group(1)
            if uses_ref is not None:
                errors.append(f"{path}:{number}: duplicate reusable workflow reference")
            if "@" not in target:
                errors.append(f"{path}:{number}: reusable workflow without ref: {target}")
            else:
                uses_ref = target.rsplit("@", 1)[1]

        match = WORKFLOW_REF.match(line)
        if match:
            if workflow_ref is not None:
                errors.append(f"{path}:{number}: duplicate workflow-ref input")
            workflow_ref = match.group(1)

    return uses_ref, workflow_ref, errors


def _check_sha(name: str, value: str, errors: list[str]) -> None:
    if not SHA40.fullmatch(value):
        errors.append(f"{name} is not a full 40-character commit SHA: {value}")


def main() -> int:
    if not WORKFLOW.exists():
        print(f"REUSABLE REF CHECK: FAILED\n - {WORKFLOW}: file not found")
        return 1

    uses_ref, workflow_ref, errors = _parse(WORKFLOW)

    if uses_ref is None:
        errors.append(f"{WORKFLOW}: reusable workflow reference not found")
    else:
        _check_sha("uses ref", uses_ref, errors)

    if workflow_ref is None:
        errors.append(f"{WORKFLOW}: workflow-ref input not found")
    else:
        _check_sha("workflow-ref", workflow_ref, errors)

    if uses_ref is not None and workflow_ref is not None and uses_ref != workflow_ref:
        errors.append(
            "uses ref and workflow-ref differ: "
            f"{uses_ref} != {workflow_ref}; pin both to the same commit"
        )

    if errors:
        print("REUSABLE REF CHECK: FAILED")
        for error in errors:
            print(" -", error)
        return 1

    print(f"REUSABLE REF CHECK: PASSED ({uses_ref})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
