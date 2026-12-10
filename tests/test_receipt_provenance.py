# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys

import pytest

from impact_rie.model import Advisory, AffectedPackage, ProductRelease, Purl, VersionRange
from impact_rie.receipt import EvidenceBundle, ReceiptError, make_bundle, verify_bundle

DJANGO = Purl.parse("pkg:pypi/django@4.2.1")
RELEASES = [ProductRelease("product-a", "1.0.0", frozenset({DJANGO}))]
ADVISORIES = [
    Advisory("GHSA-1", (), (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),))
]
PROVENANCE = (
    ("osv:digest", "sha256:1111"),
    ("sbom:product-a", "sha256:2222"),
    ("vex:digest", "sha256:3333"),
)

CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"name": "product-a", "version": "1.0.0"}},
    "components": [
        {"type": "library", "name": "django", "version": "4.2.1", "purl": "pkg:pypi/django@4.2.1"}
    ],
}
OSV = {
    "id": "GHSA-1",
    "aliases": ["CVE-2026-1"],
    "affected": [
        {
            "package": {"name": "django", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}],
        }
    ],
}


def test_provenance_changes_the_input_commitment_and_round_trips():
    plain = make_bundle(RELEASES, ADVISORIES)
    traced = make_bundle(RELEASES, ADVISORIES, provenance=PROVENANCE)
    assert plain.receipt.inputs_digest != traced.receipt.inputs_digest
    assert traced.provenance == PROVENANCE
    assert EvidenceBundle.from_dict(traced.to_dict()) == traced
    assert verify_bundle(traced) is True


def test_shuffled_provenance_is_canonicalised():
    first = make_bundle(RELEASES, ADVISORIES, provenance=PROVENANCE)
    second = make_bundle(RELEASES, ADVISORIES, provenance=tuple(reversed(PROVENANCE)))
    assert first == second


def test_tampered_provenance_fails_verification():
    traced = make_bundle(RELEASES, ADVISORIES, provenance=PROVENANCE)
    from dataclasses import replace

    bad = replace(traced, provenance=(("sbom:product-a", "sha256:evil"),))
    with pytest.raises(ReceiptError, match="does not match"):
        verify_bundle(bad)


def test_duplicate_provenance_keys_are_refused():
    with pytest.raises(ReceiptError, match="provenance"):
        make_bundle(RELEASES, ADVISORIES, provenance=(("x", "1"), ("x", "2")))
    with pytest.raises(ReceiptError, match="provenance"):
        make_bundle(RELEASES, ADVISORIES, provenance=(("", "1"),))


def test_non_canonical_bundle_ordering_is_rejected_on_load():
    second_release = ProductRelease("product-b", "2.0.0", frozenset({Purl.parse("pkg:pypi/flask@3.0.0")}))
    second_advisory = Advisory(
        "OSV-2", (), (AffectedPackage("PyPI", "flask", versions=frozenset({"3.0.0"})),)
    )
    bundle = make_bundle(
        RELEASES + [second_release],
        ADVISORIES + [second_advisory],
        provenance=PROVENANCE,
    )
    document = bundle.to_dict()
    document["releases"] = list(reversed(document["releases"]))
    with pytest.raises(ReceiptError, match="canonical"):
        EvidenceBundle.from_dict(document)
    document = bundle.to_dict()
    document["provenance"] = list(reversed(document["provenance"]))
    with pytest.raises(ReceiptError, match="canonical"):
        EvidenceBundle.from_dict(document)


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_pins_expected_inputs_and_diff_verifies_bundles(tmp_path):
    sbom = tmp_path / "sbom.json"
    osv = tmp_path / "osv.json"
    bundle = tmp_path / "bundle.json"
    sbom.write_text(json.dumps(CYCLONEDX))
    osv.write_text(json.dumps(OSV))
    assert run("scan", "--sbom", sbom, "--advisories", osv, "--out", bundle).returncode == 0
    inputs_digest = json.loads(bundle.read_text())["receipt"]["inputs_digest"]

    accepted = run("verify", bundle, "--expect-inputs", inputs_digest)
    assert accepted.returncode == 0, accepted.stderr
    refused = run("verify", bundle, "--expect-inputs", "0" * 64)
    assert refused.returncode == 1
    assert "expected" in refused.stderr.lower()

    tampered = tmp_path / "tampered.json"
    document = json.loads(bundle.read_text())
    document["report"]["findings"] = []
    tampered.write_text(json.dumps(document))
    diffed = run("diff", bundle, tampered)
    assert diffed.returncode == 1
    assert "error" in diffed.stderr
