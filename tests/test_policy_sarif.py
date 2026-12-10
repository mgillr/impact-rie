# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from pathlib import Path

from impact_rie.advisory import parse_osv
from impact_rie.engine import impact
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    severity_level,
)
from impact_rie.sarif import sarif_report

DJANGO = Purl.parse("pkg:pypi/django@4.2.1")
RELEASES = [ProductRelease("product-a", "1.0.0", frozenset({DJANGO}))]
OSV_HIGH = {
    "id": "GHSA-1",
    "aliases": ["CVE-2026-1"],
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"name": "django", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}],
        }
    ],
}
OSV_VECTOR_ONLY = {**OSV_HIGH, "database_specific": {}, "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"name": "product-a", "version": "1.0.0"}},
    "components": [
        {"type": "library", "name": "django", "version": "4.2.1", "purl": "pkg:pypi/django@4.2.1"}
    ],
}


def bundle(advisory):
    return impact(RELEASES, [advisory], [])


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def writes(tmp_path, advisory):
    sbom = tmp_path / "sbom.json"
    osv = tmp_path / "osv.json"
    sbom.write_text(json.dumps(CYCLONEDX))
    osv.write_text(json.dumps(advisory))
    return sbom, osv


def test_severity_is_parsed_from_database_specific_and_vectors():
    high = parse_osv(OSV_HIGH)
    assert high.severity == ("HIGH",)
    assert severity_level(high.severity) == "high"
    vector_only = parse_osv(OSV_VECTOR_ONLY)
    assert vector_only.severity == ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",)
    # A CVSS vector alone is not converted to a level by guessing.
    assert severity_level(vector_only.severity) == "unknown"
    assert severity_level(("moderate",)) == "medium"
    assert severity_level(("low", "CRITICAL")) == "critical"
    assert severity_level(()) == "unknown"


def test_sarif_report_is_deterministic_and_complete():
    advisory = parse_osv(OSV_HIGH)
    report = bundle(advisory)
    document = sarif_report(report)
    assert document["version"] == "2.1.0"
    run_doc = document["runs"][0]
    assert run_doc["tool"]["driver"]["name"] == "impact-rie"
    assert [rule["id"] for rule in run_doc["tool"]["driver"]["rules"]] == ["GHSA-1"]
    result = run_doc["results"][0]
    assert result["ruleId"] == "GHSA-1"
    assert result["level"] == "error"
    assert result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "product-a@1.0.0"
    assert result["partialFingerprints"]
    assert run_doc["properties"]["receipt"]
    assert sarif_report(report) == document


def test_cli_policy_thresholds_and_exit_codes(tmp_path):
    sbom, osv = writes(tmp_path, OSV_HIGH)
    out = tmp_path / "bundle.json"
    assert run("scan", "--sbom", sbom, "--advisories", osv, "--out", out).returncode == 0
    breached = run("scan", "--sbom", sbom, "--advisories", osv, "--out", out, "--fail-on", "high")
    assert breached.returncode == 1
    assert "policy" in breached.stderr.lower()
    below = run("scan", "--sbom", sbom, "--advisories", osv, "--out", out, "--fail-on", "critical")
    assert below.returncode == 0
    unknown = run("scan", "--sbom", sbom, "--advisories", osv, "--out", out, "--fail-on", "unknown")
    assert unknown.returncode == 0


def test_cli_sarif_output(tmp_path):
    sbom, osv = writes(tmp_path, OSV_HIGH)
    out = tmp_path / "report.sarif"
    result = run("scan", "--sbom", sbom, "--advisories", osv, "--format", "sarif", "--out", out)
    assert result.returncode == 0, result.stderr
    document = json.loads(out.read_text())
    assert document["runs"][0]["results"][0]["ruleId"] == "GHSA-1"
    assert not (tmp_path / "bundle.json").exists()
