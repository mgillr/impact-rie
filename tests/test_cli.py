# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from pathlib import Path

# Real public OSV record GHSA-35jh-r3h4-6jhm (lodash), fetched from api.osv.dev on
# 2026-12-09 and trimmed to the affected lodash entry. Aliases and the SEMVER
# range events are preserved verbatim.
OSV_LODASH = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "aliases": ["CVE-2021-23337"],
    "summary": "Command Injection in lodash",
    "affected": [
        {
            "package": {"name": "lodash", "ecosystem": "npm", "purl": "pkg:npm/lodash"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                }
            ],
            "database_specific": {
                "source": "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2021/05/GHSA-35jh-r3h4-6jhm/GHSA-35jh-r3h4-6jhm.json"
            },
        }
    ],
}

CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "demo-service", "version": "3.4.0"}},
    "components": [
        {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
    ],
}

OPENVEX = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.test/vex/1",
    "timestamp": "2026-12-09T00:00:00Z",
    "statements": [
        {
            "vulnerability": {"name": "GHSA-35jh-r3h4-6jhm"},
            "products": [{"@id": "demo-service"}],
            "status": "under_investigation",
        }
    ],
}


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def write_inputs(tmp_path, advisory):
    sbom = tmp_path / "sbom.json"
    osv = tmp_path / "osv.json"
    sbom.write_text(json.dumps(CYCLONEDX))
    osv.write_text(json.dumps(advisory))
    return sbom, osv


def test_scan_verify_and_diff_on_a_real_osv_corpus(tmp_path):
    sbom, osv = write_inputs(tmp_path, OSV_LODASH)
    first = tmp_path / "first.json"
    scanned = run("scan", "--sbom", sbom, "--advisories", osv, "--out", first)
    assert scanned.returncode == 0, scanned.stderr
    assert "affected=1" in scanned.stdout
    assert "receipt=" in scanned.stdout
    assert "elapsed_ms=" in scanned.stdout
    assert first.exists()

    verified = run("verify", first)
    assert verified.returncode == 0, verified.stderr
    assert "VERIFIED" in verified.stdout

    sbom, withdrawn_osv = write_inputs(
        tmp_path, {**OSV_LODASH, "withdrawn": "2026-12-09T12:00:00Z"}
    )
    second = tmp_path / "second.json"
    assert run("scan", "--sbom", sbom, "--advisories", withdrawn_osv, "--out", second).returncode == 0

    diffed = run("diff", first, second)
    assert diffed.returncode == 0, diffed.stderr
    assert "GHSA-35jh-r3h4-6jhm" in diffed.stdout
    assert "revalidated=1" in diffed.stdout
    assert "reused=0" in diffed.stdout


def test_vex_input_is_reconciled(tmp_path):
    sbom, osv = write_inputs(tmp_path, OSV_LODASH)
    vex = tmp_path / "vex.json"
    vex.write_text(json.dumps(OPENVEX))
    bundle = tmp_path / "bundle.json"
    scanned = run(
        "scan", "--sbom", sbom, "--advisories", osv, "--vex", vex, "--out", bundle
    )
    assert scanned.returncode == 0, scanned.stderr
    assert "unknown=1" in scanned.stdout


def test_tampered_bundle_fails_verification(tmp_path):
    sbom, osv = write_inputs(tmp_path, OSV_LODASH)
    bundle = tmp_path / "bundle.json"
    assert run("scan", "--sbom", sbom, "--advisories", osv, "--out", bundle).returncode == 0
    document = json.loads(bundle.read_text())
    document["report"]["findings"] = []
    bundle.write_text(json.dumps(document))
    verified = run("verify", bundle)
    assert verified.returncode == 1
    assert "error" in verified.stderr


def test_malformed_input_fails_cleanly(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    result = run("scan", "--sbom", bad, "--advisories", bad, "--out", tmp_path / "out.json")
    assert result.returncode == 1
    assert "error" in result.stderr
    assert "Traceback" not in result.stderr


def test_help_is_available():
    assert run("--help").returncode == 0
    assert run("scan", "--help").returncode == 0
