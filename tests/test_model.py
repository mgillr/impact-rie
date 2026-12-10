# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from dataclasses import FrozenInstanceError

import pytest

from impact_rie.model import (
    Advisory,
    AffectedPackage,
    Component,
    ProductRelease,
    Purl,
    ValidationError,
    VersionRange,
    VexStatement,
    canonical_json,
    commitment,
)


def test_purl_parses_and_canonicalises():
    purl = Purl.parse("pkg:PyPI/Django@4.2.1")
    assert purl.type == "pypi"
    assert purl.name == "Django"
    assert purl.version == "4.2.1"
    assert purl.canonical() == "pkg:pypi/Django@4.2.1"
    assert Purl.parse(purl.canonical()) == purl
    assert purl.ecosystem == "PyPI"

    scoped = Purl.parse("pkg:npm/@scope/pkg@1.0.0?distro=debian")
    assert scoped.namespace == "@scope"
    assert scoped.qualifiers == (("distro", "debian"),)
    assert scoped.ecosystem == "npm"


@pytest.mark.parametrize(
    "text",
    [
        "Django@4.2.1",
        "pkg:pypi/Django",
        "pkg:pypi/@4.2.1",
        "pkg:/Django@4.2.1",
        "pkg:pypi/Django@4.2.1?z=1&a=2",
        "pkg:pypi/Django@4.2.1?=x",
    ],
)
def test_purl_rejects_malformed_identity(text):
    with pytest.raises(ValidationError):
        Purl.parse(text)


def test_unknown_ecosystem_is_explicit():
    assert Purl.parse("pkg:conan/zlib@1.2").ecosystem is None


def test_canonical_json_and_commitment_are_stable():
    first = {"b": [1, 2], "a": "x"}
    second = {"a": "x", "b": [1, 2]}
    assert canonical_json(first) == canonical_json(second)
    assert commitment(first) == commitment(second)
    assert commitment(first) != commitment({"a": "y", "b": [1, 2]})
    with pytest.raises(ValueError):
        canonical_json({"value": float("nan")})


def test_records_are_immutable_hashable_and_validate():
    purl = Purl.parse("pkg:pypi/requests@2.31.0")
    component = Component(purl)
    release = ProductRelease("product-a", "1.0.0", frozenset({purl}))
    assert release == ProductRelease("product-a", "1.0.0", frozenset({purl, purl}))
    assert len({release, release}) == 1
    with pytest.raises(FrozenInstanceError):
        release.release_id = "2.0.0"
    with pytest.raises(ValidationError):
        ProductRelease("", "1.0.0", frozenset({purl}))
    with pytest.raises(ValidationError):
        ProductRelease("product-a", "1.0.0", frozenset())
    assert component.purl == purl


def test_advisory_normalises_aliases_and_requires_affected_evidence():
    affected = AffectedPackage("PyPI", "django", ranges=(VersionRange(introduced="0", fixed="4.2.2"),))
    advisory = Advisory(
        "GHSA-aaaa-bbbb-cccc",
        ("cve-2023-9999", "GHSA-aaaa-bbbb-cccc"),
        (affected,),
    )
    assert advisory.aliases == ("CVE-2023-9999",)
    assert "CVE-2023-9999" in advisory.identifiers
    with pytest.raises(ValidationError):
        AffectedPackage("PyPI", "django")
    with pytest.raises(ValidationError):
        VersionRange()
    with pytest.raises(ValidationError):
        Advisory("", (), (affected,))


def test_vex_status_is_closed_and_not_affected_needs_justification():
    statement = VexStatement("s1", "product-a", "CVE-2023-9999", "not_affected", "vulnerable_code_not_in_execute_path")
    assert statement.status == "not_affected"
    with pytest.raises(ValidationError):
        VexStatement("s2", "product-a", "CVE-2023-9999", "not_affected")
    with pytest.raises(ValidationError):
        VexStatement("s3", "product-a", "CVE-2023-9999", "maybe")
    assert VexStatement("s4", "product-a", "CVE-2023-9999", "under_investigation").justification == ""


def test_domain_records_round_trip_through_their_mappings():
    purl = Purl.parse("pkg:pypi/django@4.2.1")
    release = ProductRelease("product-a", "1.0.0", frozenset({purl}))
    advisory = Advisory(
        "OSV-2026-1",
        ("CVE-2026-1",),
        (AffectedPackage("PyPI", "django", versions=frozenset({"4.2.1"})),),
    )
    statement = VexStatement("s1", "product-a", "CVE-2026-1", "affected", timestamp="2026-01-01T00:00:00Z")
    assert ProductRelease.from_dict(release.to_dict()) == release
    assert Advisory.from_dict(advisory.to_dict()) == advisory
    assert VexStatement.from_dict(statement.to_dict()) == statement
