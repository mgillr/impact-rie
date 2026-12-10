# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys

import pytest

from impact_rie.generate import sbom_from_installed, sbom_from_requirements
from impact_rie.model import Purl
from impact_rie.sbom import SbomError, parse_sbom

REQUIREMENTS = """
django==4.2.1
requests==2.31.0  # pinned
# a comment
flask
numpy>=1.26 ; python_version >= "3.10"
"""


def test_requirements_keep_only_pinned_entries(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(REQUIREMENTS)
    document, skipped = sbom_from_requirements(path)
    report = parse_sbom(document)
    assert report.release.components == frozenset(
        {Purl.parse("pkg:pypi/django@4.2.1"), Purl.parse("pkg:pypi/requests@2.31.0")}
    )
    assert skipped == ("flask", "numpy")


def test_requirements_output_is_deterministic(tmp_path):
    first = tmp_path / "a.txt"
    second = tmp_path / "b.txt"
    first.write_text("zope.interface==6.0\nattrs==23.1.0\n")
    second.write_text("attrs==23.1.0\nzope.interface==6.0\n")
    assert sbom_from_requirements(first) == sbom_from_requirements(second)


def test_empty_or_unpinned_requirements_are_refused(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("flask\nnumpy>=1.0\n")
    with pytest.raises(SbomError, match="pinned"):
        sbom_from_requirements(path)
    with pytest.raises(SbomError):
        sbom_from_requirements(tmp_path / "missing.txt")


def test_installed_environment_includes_this_project():
    document = sbom_from_installed()
    report = parse_sbom(document)
    names = {purl.name.lower() for purl in report.release.components}
    assert "impact-rie" in names
    versions = {purl.name.lower(): purl.version for purl in report.release.components}
    assert versions["impact-rie"] == "0.1.0"


def test_cli_generates_a_parseable_sbom(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("django==4.2.1\nflask\n")
    out = tmp_path / "sbom.json"
    result = subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", "sbom", "--requirements", str(requirements), "--out", str(out)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "components=1" in result.stdout
    assert "skipped=1" in result.stdout
    assert parse_sbom(json.loads(out.read_text())).release.components
