# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from pathlib import Path

from impact_rie.model import ProductRelease, Purl
from impact_rie.receipt import load_bundle, make_bundle, save_bundle, verify_bundle


ROOT = Path(__file__).resolve().parents[1]


def test_empty_advisory_set_produces_a_verifiable_zero_finding_bundle(tmp_path):
    release = ProductRelease(
        "demo-service",
        "1.0.0",
        frozenset({Purl.parse("pkg:pypi/demo-library@1.2.3")}),
    )
    bundle = make_bundle([release], [])

    assert bundle.advisories == ()
    assert bundle.report.findings == ()
    assert bundle.report.counts() == {
        "affected": 0,
        "unaffected": 0,
        "unknown": 0,
    }
    assert bundle.report.coverage() == {
        "release_advisory_pairs": 0,
        "with_findings": 0,
        "without_findings": 0,
    }
    assert verify_bundle(bundle)

    path = tmp_path / "empty-feed-bundle.json"
    save_bundle(path, bundle)
    loaded = load_bundle(path)
    assert loaded == bundle
    assert verify_bundle(loaded)


def test_cli_scans_an_empty_osv_response_and_verifies_the_receipt(tmp_path):
    sbom = tmp_path / "sbom.json"
    advisories = tmp_path / "advisories.json"
    bundle = tmp_path / "bundle.json"
    sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {
                    "component": {"type": "application", "name": "demo", "version": "1.0"}
                },
                "components": [
                    {
                        "type": "library",
                        "name": "demo-library",
                        "version": "1.2.3",
                        "purl": "pkg:pypi/demo-library@1.2.3",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    advisories.write_text('{"vulns": []}', encoding="utf-8")

    scanned = subprocess.run(
        [
            sys.executable,
            "-m",
            "impact_rie.cli",
            "--exit-codes",
            "strict",
            "scan",
            "--sbom",
            str(sbom),
            "--advisories",
            str(advisories),
            "--out",
            str(bundle),
            "--fail-on",
            "affected",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert scanned.returncode == 0, scanned.stderr
    assert "affected=0 unaffected=0 unknown=0" in scanned.stdout
    assert bundle.exists()

    verified = subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", "verify", str(bundle)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert verified.returncode == 0, verified.stderr
    assert "VERIFIED" in verified.stdout
