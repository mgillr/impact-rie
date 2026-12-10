# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from pathlib import Path

import impact_rie
from impact_rie import model

ROOT = Path(__file__).resolve().parents[1]


def test_one_version_across_package_engine_and_manifest():
    assert impact_rie.__version__ == model.ENGINE_VERSION == "0.1.0"
    assert 'version = "0.1.0"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_support_policy_and_private_security_channel_exist():
    support = (ROOT / "SUPPORT.md").read_text(encoding="utf-8")
    lowered = support.lower()
    assert "supported" in lowered
    assert "rgillespie83@icloud.com" in support
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8").lower()
    assert "advisories" in security
    assert "support" in security


def test_tool_sbom_script_is_reproducible_and_names_this_project():
    command = [sys.executable, "scripts/tool_sbom.py"]
    first = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
    second = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert first.returncode == 0, first.stderr
    document = json.loads(first.stdout)
    names = {component["name"].lower() for component in document["components"]}
    assert "impact-rie" in names
    assert first.stdout == second.stdout


def test_release_document_binds_the_version_and_evidence():
    release = (ROOT / "docs" / "RELEASE.md").read_text(encoding="utf-8")
    assert "v0.1.0" in release
    assert "CHANGELOG" in release
    assert "proofline" in release.lower()
    assert "not yet" in release.lower()
