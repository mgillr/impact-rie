# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json

import pytest

from impact_rie.model import Purl
from impact_rie.sbom import SbomError, parse_sbom

CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {
        "component": {"type": "application", "name": "demo-app", "version": "1.0.0"}
    },
    "components": [
        {
            "type": "library",
            "name": "django",
            "version": "4.2.1",
            "purl": "pkg:pypi/django@4.2.1",
        },
        {
            "type": "library",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        },
        {"type": "library", "name": "mystery", "version": "0.1"},
        {"type": "library", "name": "broken", "version": "1", "purl": "not-a-purl"},
    ],
}

SPDX = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "demo-document",
    "documentNamespace": "https://example.test/demo-1",
    "documentDescribes": ["SPDXRef-App"],
    "packages": [
        {
            "SPDXID": "SPDXRef-App",
            "name": "demo-app",
            "versionInfo": "2.0.0",
        },
        {
            "SPDXID": "SPDXRef-Lib",
            "name": "urllib3",
            "versionInfo": "2.2.1",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:pypi/urllib3@2.2.1",
                }
            ],
        },
        {"SPDXID": "SPDXRef-Opaque", "name": "opaque", "versionInfo": "1.0"},
    ],
}


def test_cyclonedx_ingestion_reports_skipped_components():
    report = parse_sbom(CYCLONEDX)
    assert report.format == "cyclonedx"
    assert report.release.product_id == "demo-app"
    assert report.release.release_id == "1.0.0"
    assert report.release.components == frozenset(
        {Purl.parse("pkg:pypi/django@4.2.1"), Purl.parse("pkg:pypi/requests@2.31.0")}
    )
    assert report.skipped_components == ("broken", "mystery")


def test_spdx_ingestion_uses_described_product_and_purl_external_refs():
    report = parse_sbom(SPDX)
    assert report.format == "spdx"
    assert report.release.product_id == "demo-app"
    assert report.release.release_id == "2.0.0"
    assert report.release.components == frozenset({Purl.parse("pkg:pypi/urllib3@2.2.1")})
    assert report.skipped_components == ("opaque",)


def test_missing_product_metadata_uses_deterministic_fallback():
    first = parse_sbom({"bomFormat": "CycloneDX", "components": CYCLONEDX["components"]})
    second = parse_sbom({"bomFormat": "CycloneDX", "components": list(reversed(CYCLONEDX["components"]))})
    assert first.release.product_id == "cyclonedx:unnamed"
    assert first.release.release_id.startswith("auto-")
    assert first.release == second.release


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
        {"bomFormat": "CycloneDX", "components": "not-a-list"},
        {"spdxVersion": "SPDX-2.3", "packages": []},
        {"spdxVersion": "SPDX-2.3"},
        {"unknown": True},
    ],
)
def test_malformed_or_empty_documents_are_rejected(document):
    with pytest.raises(SbomError):
        parse_sbom(document)


def test_json_loading_rejects_bad_syntax(tmp_path):
    from impact_rie.sbom import load_sbom

    path = tmp_path / "broken.json"
    path.write_text("{not json")
    with pytest.raises(SbomError):
        load_sbom(path)

    good = tmp_path / "good.json"
    good.write_text(json.dumps(CYCLONEDX))
    assert load_sbom(good).release.product_id == "demo-app"
