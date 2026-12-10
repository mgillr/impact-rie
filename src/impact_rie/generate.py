# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Generate CycloneDX SBOMs from pinned requirements or the local environment.

Only identities that are actually known are emitted. An unpinned dependency is
reported, never assigned a guessed version.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from .sbom import SbomError

_PINNED = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*(?P<version>[^\s]+)$"
)


def _component(name: str, version: str) -> dict[str, str]:
    return {
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:pypi/{quote(name, safe='.-_')}@{quote(version, safe='.-_+')}",
    }


def _document(components: list[dict[str, str]], product: str, version: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {"type": "application", "name": product, "version": version}
        },
        "components": sorted(components, key=lambda item: (item["name"].lower(), item["version"])),
    }


def sbom_from_requirements(path: str | Path) -> tuple[dict, tuple[str, ...]]:
    """Return ``(cyclonedx_document, skipped_names)`` for a requirements file."""

    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise SbomError(f"cannot read requirements {path}: {error}") from error
    components = []
    skipped = []
    for raw in lines:
        line = raw.split("#", 1)[0]
        line = line.split(";", 1)[0].strip()
        if not line:
            continue
        match = _PINNED.match(line)
        if match is None:
            name = re.split(r"[<>=!~ ]", line, 1)[0].strip() or line
            skipped.append(name)
            continue
        components.append(_component(match.group("name"), match.group("version")))
    if not components:
        raise SbomError(f"no pinned requirements in {path}")
    return _document(components, "requirements-project", "0.0.0"), tuple(sorted(skipped))


def sbom_from_installed() -> dict:
    """Inventory the current Python environment from installed metadata."""

    from importlib.metadata import distributions

    components = []
    for distribution in distributions():
        name = distribution.metadata["Name"]
        version = distribution.version
        if not name or not version:
            continue
        components.append(_component(name, version))
    if not components:
        raise SbomError("no installed distributions were found")
    return _document(components, "installed-environment", "0.0.0")
