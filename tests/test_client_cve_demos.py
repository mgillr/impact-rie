# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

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
def test_sbom_snapshots_do_not_expose_a_user_workstation_path(client):
    sbom = json.loads(
        (DEMO_ROOT / client / "sbom.json.in").read_text(encoding="utf-8")
    )
    component = sbom.get("metadata", {}).get("component", {})
    assert component.get("name")
    assert not component["name"].startswith("/Users/")
    assert not component["name"].startswith("/private/var/folders/")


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
