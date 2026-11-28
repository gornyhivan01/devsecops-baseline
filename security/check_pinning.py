#!/usr/bin/env python3
"""Fail if workflows or container images are not pinned to immutable refs.

GitHub Actions must use a full 40-character commit SHA. External container
images must use an ``@sha256:<64 hex>`` digest. Local paths and stage names are
ignored.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SHA40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^'\"\s#]+)")
IMAGE = re.compile(r"^\s*image:\s*['\"]?([^'\"\s#]+)")
FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)")
COPY_FROM = re.compile(r"^\s*COPY\s+--from=(\S+)")
REGISTRY_TOKEN = re.compile(r"(?<![\w./-])((?:ghcr\.io|docker\.io|quay\.io)/[^\s'\"]+)")


def _check_actions(path: Path, errors: list[str]) -> None:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = USES.match(line)
        if not match:
            continue
        ref = match.group(1)
        if ref.startswith(("./", "../")):
            continue
        if ref.startswith("docker://"):
            if not DIGEST.search(ref):
                errors.append(f"{path}:{number}: docker action without digest: {ref}")
            continue
        if "@" not in ref:
            errors.append(f"{path}:{number}: action without immutable ref: {ref}")
            continue
        revision = ref.rsplit("@", 1)[1]
        if not SHA40.fullmatch(revision):
            errors.append(f"{path}:{number}: action is not pinned to SHA: {ref}")


def _check_image(name: str, line: str, errors: list[str], where: str) -> None:
    if "$" in name or name == "scratch" or name.startswith("--"):
        return
    if not DIGEST.search(name):
        errors.append(f"{where}: image is not pinned to digest: {line.strip()}")


def _check_dockerfile(path: Path, errors: list[str]) -> None:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        match = FROM.match(line)
        if match:
            _check_image(match.group(1), line, errors, f"{path}:{number}")
            continue
        match = COPY_FROM.match(line)
        if match:
            source = match.group(1)
            if "/" in source or ":" in source:
                _check_image(source, line, errors, f"{path}:{number}")


def _check_compose(path: Path, errors: list[str]) -> None:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = IMAGE.match(line)
        if match:
            _check_image(match.group(1), line, errors, f"{path}:{number}")


def _check_workflow_images(path: Path, errors: list[str]) -> None:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        match = IMAGE.match(line)
        if match:
            _check_image(match.group(1), line, errors, f"{path}:{number}")
            continue
        if "ghcr.io/" in line and "uses:" not in line and "image:" not in line:
            for image in REGISTRY_TOKEN.findall(line):
                if "$" in image:
                    continue
                if not DIGEST.search(image):
                    errors.append(f"{path}:{number}: image is not pinned to digest: {image}")


def main() -> int:
    errors: list[str] = []
    workflows = sorted(Path(".github/workflows").glob("*.y*ml"))
    for path in workflows:
        _check_actions(path, errors)
        _check_workflow_images(path, errors)

    for path in (Path("Dockerfile"),):
        if path.exists():
            _check_dockerfile(path, errors)

    for path in (Path("docker-compose.yml"), Path("docker-compose.yaml")):
        if path.exists():
            _check_compose(path, errors)

    if errors:
        print("PINNING CHECK: FAILED")
        for error in errors:
            print(" -", error)
        return 1

    print(f"PINNING CHECK: PASSED ({len(workflows)} workflow(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
