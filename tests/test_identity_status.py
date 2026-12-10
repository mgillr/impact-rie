# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from impact_rie.engine import AFFECTED, UNAFFECTED, impact
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VexStatement,
)

ANGULAR = Purl.parse("pkg:npm/%40angular/core@1.0.0")
LOG4J = Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")


def release(*components, product="app"):
    return ProductRelease(product, "1.0.0", frozenset(components))


def test_percent_encoded_npm_scope_matches_osv_name():
    assert ANGULAR.canonical() == "pkg:npm/@angular/core@1.0.0"
    advisory = Advisory("GHSA-x", (), (AffectedPackage("npm", "@angular/core", versions=frozenset({"1.0.0"})),))
    report = impact([release(ANGULAR)], [advisory], [])
    assert report.findings[0].status == AFFECTED


def test_maven_group_artifact_identity_matches_osv_name():
    advisory = Advisory(
        "GHSA-y",
        (),
        (AffectedPackage("Maven", "org.apache.logging.log4j:log4j-core", versions=frozenset({"2.14.1"})),),
    )
    report = impact([release(LOG4J)], [advisory], [])
    assert report.findings[0].status == AFFECTED


def test_purl_keyed_vex_product_is_applied_not_unmatched():
    advisory = Advisory("GHSA-x", (), (AffectedPackage("npm", "@angular/core", versions=frozenset({"1.0.0"})),))
    statement = VexStatement(
        "vex-purl",
        "pkg:npm/%40angular/core@1.0.0",
        "GHSA-x",
        "not_affected",
        "component_not_present",
    )
    report = impact([release(ANGULAR)], [advisory], [statement])
    assert report.findings[0].status == UNAFFECTED
    assert "vex-purl" not in report.unmatched_vex


def test_unversioned_purl_vex_product_remains_explicitly_unmatched():
    advisory = Advisory("GHSA-x", (), (AffectedPackage("npm", "@angular/core", versions=frozenset({"1.0.0"})),))
    statement = VexStatement("vex-bare", "pkg:npm/@angular/core", "GHSA-x", "not_affected", "component_not_present")
    report = impact([release(ANGULAR)], [advisory], [statement])
    assert report.findings[0].status == AFFECTED
    assert "vex-bare" in report.unmatched_vex


def test_coverage_counts_considered_and_absent_pairs():
    advisory = Advisory("GHSA-x", (), (AffectedPackage("PyPI", "django", versions=frozenset({"4.2.1"})),))
    other = Advisory("GHSA-z", (), (AffectedPackage("PyPI", "flask", versions=frozenset({"1.0"})),))
    releases = [
        release(Purl.parse("pkg:pypi/django@4.2.1"), product="a"),
        release(Purl.parse("pkg:pypi/requests@2.31.0"), product="b"),
    ]
    report = impact(releases, [advisory, other], [])
    assert report.coverage() == {
        "release_advisory_pairs": 4,
        "with_findings": 1,
        "without_findings": 3,
    }


def test_vex_precedence_uses_real_instants_not_strings():
    advisory = Advisory("GHSA-x", (), (AffectedPackage("PyPI", "django", versions=frozenset({"4.2.1"})),))
    django = release(Purl.parse("pkg:pypi/django@4.2.1"))
    older_not_affected = VexStatement(
        "s-old", "app", "GHSA-x", "not_affected", "component_not_present", "2026-12-09T01:00:00+05:00"
    )
    newer_affected = VexStatement(
        "s-new", "app", "GHSA-x", "affected", "", "2026-12-09T00:30:00Z"
    )
    report = impact([django], [advisory], [older_not_affected, newer_affected])
    assert report.findings[0].status == AFFECTED
    assert report.findings[0].vex_ids == ("s-new",)


def test_empty_timestamp_ranks_below_a_dated_statement():
    advisory = Advisory("GHSA-x", (), (AffectedPackage("PyPI", "django", versions=frozenset({"4.2.1"})),))
    django = release(Purl.parse("pkg:pypi/django@4.2.1"))
    undated = VexStatement("s-none", "app", "GHSA-x", "not_affected", "component_not_present")
    dated = VexStatement("s-date", "app", "GHSA-x", "affected", "", "2020-01-01T00:00:00Z")
    report = impact([django], [advisory], [undated, dated])
    assert report.findings[0].vex_ids == ("s-date",)
