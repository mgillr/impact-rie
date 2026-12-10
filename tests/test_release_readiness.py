# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_release_docs_are_current_and_pyPI_is_explicitly_gated():
    github = (ROOT / "docs" / "GITHUB.md").read_text(encoding="utf-8")
    release = (ROOT / "docs" / "RELEASE.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    clients = (ROOT / "docs" / "CLIENTS.md").read_text(encoding="utf-8")

    assert "your-org/impact-rie" not in github
    assert "currently private" not in github.lower()
    assert "mgillr/impact-rie@d1b1bd1819f821eea7cdaac4d4dc7724d5afb366" in github
    assert "PyPI publication is not yet authorized" in release
    assert "independent end users" in release
    assert "not unique-CVE counts" in changelog
    assert "not relicensed by the repository's" in clients
    assert "data-source licensing notes" in clients


def test_gitleaks_exception_is_one_exact_documented_fingerprint():
    ignore = (ROOT / ".gitleaksignore").read_text(encoding="utf-8")
    fingerprints = [
        line.strip()
        for line in ignore.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert fingerprints == [
        "da7074788bbc090dc493c5c622aabd2975319571:src/impact_rie/signing.py:generic-api-key:64"
    ]


def test_python_build_metadata_uses_an_spdx_license_expression():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'license\s*=\s*"MIT"', pyproject)
    assert "setuptools>=77" in pyproject
    assert 'license = {text = "MIT"}' not in pyproject


def test_current_security_guidance_is_industry_neutral_and_honest():
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8").lower()
    signing = (ROOT / "docs" / "SIGNING.md").read_text(encoding="utf-8").lower()
    panel = (ROOT / "docs" / "PANEL.md").read_text(encoding="utf-8").lower()

    assert "medical-device" not in security
    assert "hospital" not in signing
    assert "not interviews with real end users" in panel
