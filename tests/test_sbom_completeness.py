# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from fractions import Fraction

import pytest

from impact_rie.model import Purl
from impact_rie.sbom import SbomError, parse_sbom

A = Purl.parse("pkg:pypi/lib-a@1.0.0")
B = Purl.parse("pkg:pypi/lib-b@2.0.0")
C = Purl.parse("pkg:pypi/lib-c@3.0.0")

NESTED = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"name": "app", "version": "1.0.0"}},
    "components": [
        {
            "type": "library",
            "name": "lib-a",
            "version": "1.0.0",
            "purl": "pkg:pypi/lib-a@1.0.0",
            "components": [
                {"type": "library", "name": "lib-b", "version": "2.0.0", "purl": "pkg:pypi/lib-b@2.0.0"},
                {
                    "type": "library",
                    "name": "opaque-nested",
                    "version": "0",
                    "components": [
                        {"type": "library", "name": "lib-c", "version": "3.0.0", "purl": "pkg:pypi/lib-c@3.0.0"}
                    ],
                },
            ],
        },
        {"type": "library", "name": "opaque", "version": "0"},
    ],
}


def test_nested_cyclonedx_components_are_included_and_skips_reported():
    report = parse_sbom(NESTED)
    assert report.release.components == frozenset({A, B, C})
    assert report.skipped_components == ("opaque", "opaque-nested")
    total = len(report.release.components) + len(report.skipped_components)
    assert report.skipped_ratio == Fraction(2, total)


def test_skipped_ratio_can_fail_closed():
    assert parse_sbom(NESTED, max_skipped_ratio=Fraction(1, 2)).release.components
    with pytest.raises(SbomError, match="skipped"):
        parse_sbom(NESTED, max_skipped_ratio=Fraction(1, 3))
    assert parse_sbom(NESTED, max_skipped_ratio=Fraction(2, 5)).release.components
    with pytest.raises(SbomError, match="skipped"):
        parse_sbom(NESTED, max_skipped_ratio=Fraction(2, 5) - Fraction(1, 1000))


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_prints_skipped_components_and_honours_the_ratio(tmp_path):
    sbom = tmp_path / "sbom.json"
    osv = tmp_path / "osv.json"
    sbom.write_text(json.dumps(NESTED))
    osv.write_text(
        json.dumps(
            {
                "id": "GHSA-1",
                "aliases": ["CVE-2026-1"],
                "affected": [
                    {
                        "package": {"name": "lib-a", "ecosystem": "PyPI"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
                    }
                ],
            }
        )
    )
    accepted = run(
        "scan", "--sbom", sbom, "--advisories", osv,
        "--max-skipped-ratio", "1/2", "--out", tmp_path / "ok.json",
    )
    assert accepted.returncode == 0, accepted.stderr
    assert "skipped=2" in accepted.stdout
    assert "opaque-nested" in accepted.stdout

    refused = run(
        "scan", "--sbom", sbom, "--advisories", osv,
        "--max-skipped-ratio", "0", "--out", tmp_path / "bad.json",
    )
    assert refused.returncode == 1
    assert "skipped" in refused.stderr
