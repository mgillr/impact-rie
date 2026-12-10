# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from copy import deepcopy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from impact_rie.advisory import parse_osv
from impact_rie.engine import impact
from impact_rie.receipt import make_bundle, verify_bundle
from impact_rie.sbom import parse_sbom

ROOT = Path(__file__).resolve().parents[1]
DEMO_ROOT = ROOT / "examples" / "client-projects"
sys.path.insert(0, str(ROOT / "scripts"))
from check_cve_demo import affected_advisories


def test_demo_packages_are_real_pinned_manifests():
    npm = json.loads((DEMO_ROOT / "npm-lodash" / "package.json.in").read_text())
    lock = json.loads(
        (DEMO_ROOT / "npm-lodash" / "package-lock.json.in").read_text()
    )
    python_requirements = (
        DEMO_ROOT / "python-django" / "requirements.txt.in"
    ).read_text()
    pom = (DEMO_ROOT / "java-log4j" / "pom.xml.in").read_text()
    go_mod = (DEMO_ROOT / "go-xnet" / "go.mod.in").read_text()

    assert npm["dependencies"]["lodash"] == "4.17.20"
    assert lock["packages"]["node_modules/lodash"]["version"] == "4.17.20"
    assert "Django==4.2.1" in python_requirements
    assert "<artifactId>log4j-core</artifactId>" in pom
    assert "<version>2.14.1</version>" in pom
    assert "golang.org/x/net v0.7.0" in go_mod
    workflow = (
        ROOT / ".github" / "workflows" / "client-cve-smoke.yml"
    ).read_text(encoding="utf-8")
    assert "SYFT_SOURCE_NAME: ${{ github.event.inputs.client }}" in workflow
    assert 'SYFT_SOURCE_VERSION: "1.0.0"' in workflow


@pytest.mark.parametrize(
    "client",
    ["npm-lodash", "python-django", "java-log4j", "go-xnet"],
)
def test_sbom_snapshots_use_stable_source_metadata(client):
    sbom = json.loads(
        (DEMO_ROOT / client / "sbom.json.in").read_text(encoding="utf-8")
    )
    component = sbom.get("metadata", {}).get("component", {})
    assert component.get("name")
    assert component["name"] == client
    assert component["version"] == "1.0.0"


@pytest.mark.parametrize(
    "client",
    ["npm-lodash", "python-django", "java-log4j", "go-xnet"],
)
def test_captured_syft_and_osv_snapshots_reproduce_real_cve_findings(client):
    directory = DEMO_ROOT / client
    sbom = json.loads((directory / "sbom.json.in").read_text(encoding="utf-8"))
    raw_advisories = json.loads(
        (directory / "advisories.json.in").read_text(encoding="utf-8")
    )
    expected = json.loads(
        (directory / "expected.json").read_text(encoding="utf-8")
    )
    records = (
        raw_advisories.get("vulns", [])
        if isinstance(raw_advisories, dict)
        else raw_advisories
    )
    release = parse_sbom(sbom).release
    advisories = tuple(parse_osv(record) for record in records)

    report = impact([release], advisories)
    findings = {
        advisory_id: report.status(release.key, advisory_id)
        for advisory_id in expected["affected_advisory_ids"]
    }
    assert findings == {
        advisory_id: "affected"
        for advisory_id in expected["affected_advisory_ids"]
    }

    bundle = make_bundle([release], advisories)
    assert verify_bundle(bundle)
    assert affected_advisories(bundle.to_dict(), expected["cve"]) == tuple(
        expected["affected_advisory_ids"]
    )


@pytest.mark.parametrize(
    ("client", "fixed_version", "purl_prefix"),
    [
        ("npm-lodash", "4.17.21", "pkg:npm/lodash@"),
        ("python-django", "4.2.6", "pkg:pypi/django@"),
        (
            "java-log4j",
            "2.15.0",
            "pkg:maven/org.apache.logging.log4j/log4j-core@",
        ),
        ("go-xnet", "v0.13.0", "pkg:golang/golang.org/x/net@"),
    ],
)
def test_fixed_versions_at_osv_boundaries_do_not_remain_unknown(
    client, fixed_version, purl_prefix
):
    directory = DEMO_ROOT / client
    sbom = deepcopy(json.loads((directory / "sbom.json.in").read_text()))
    raw_advisories = json.loads(
        (directory / "advisories.json.in").read_text(encoding="utf-8")
    )
    expected = json.loads(
        (directory / "expected.json").read_text(encoding="utf-8")
    )
    for component in sbom.get("components", []):
        if component.get("purl", "").startswith(purl_prefix):
            component["version"] = fixed_version
            component["purl"] = f"{purl_prefix}{fixed_version}"
    else:
        assert any(
            component.get("purl", "").startswith(purl_prefix)
            for component in sbom.get("components", [])
        ), client

    records = (
        raw_advisories.get("vulns", [])
        if isinstance(raw_advisories, dict)
        else raw_advisories
    )
    records = [
        record
        for record in records
        if expected["cve"] in record.get("aliases", [])
    ]
    release = parse_sbom(sbom).release
    report = impact([release], tuple(parse_osv(record) for record in records))

    # No finding is not an evidenced "unaffected" status; it is silent above
    # the fixed boundary, with coverage recording the evaluated pairs.
    assert all(
        report.status(release.key, advisory_id) is None
        for advisory_id in expected["affected_advisory_ids"]
    )
    assert report.coverage()["release_advisory_pairs"] == len(records)


def test_live_cve_checker_accepts_affected_alias_and_rejects_missing_or_unknown():
    bundle = {
        "advisories": [
            {"advisory_id": "GHSA-example", "aliases": ["CVE-2021-23337"]}
        ],
        "report": {
            "findings": [
                {"advisory_id": "GHSA-example", "status": "affected"}
            ]
        },
    }
    assert affected_advisories(bundle, "cve-2021-23337") == ("GHSA-example",)

    with pytest.raises(ValueError, match="no advisory alias"):
        affected_advisories(bundle, "CVE-2020-0000")
    bundle["report"]["findings"][0]["status"] = "unknown"
    with pytest.raises(ValueError, match="no affected finding"):
        affected_advisories(bundle, "CVE-2021-23337")


def test_checker_cli_reports_the_real_cve_alias(tmp_path):
    bundle = tmp_path / "bundle.json"
    bundle.write_text(
        json.dumps(
            {
                "advisories": [
                    {"advisory_id": "GHSA-example", "aliases": ["CVE-2021-23337"]}
                ],
                "report": {
                    "findings": [
                        {"advisory_id": "GHSA-example", "status": "affected"}
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_cve_demo.py"),
            str(bundle),
            "CVE-2021-23337",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "verified CVE-2021-23337 as affected" in result.stdout
