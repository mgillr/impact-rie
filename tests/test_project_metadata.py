# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_license_is_osi_approved_and_declared():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "Permission is hereby granted, free of charge" in license_text

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'license\s*=\s*"MIT"', pyproject)
    assert "setuptools>=77" in pyproject
    assert "License :: OSI Approved :: MIT License" not in pyproject
    dev_section = pyproject.split("[project.optional-dependencies]", 1)[1]
    assert "cryptography>=41" in dev_section


def test_security_policy_changelog_and_ci_workflow_exist():
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "Security" in security
    assert "Reporting" in security

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.1.0]" in changelog

    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "pytest" in workflow
    for version in ('"3.10"', '"3.11"', '"3.12"'):
        assert version in workflow
