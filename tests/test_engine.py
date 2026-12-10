# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import itertools

import pytest

from impact_rie.engine import (
    AFFECTED,
    UNAFFECTED,
    UNKNOWN,
    EngineError,
    compare_versions,
    impact,
    matches_affected,
    revalidate,
)
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    VexStatement,
)


def purl(name="django", version="4.2.1", purl_type="pypi", namespace=""):
    prefix = f"{namespace}/" if namespace else ""
    return Purl.parse(f"pkg:{purl_type}/{prefix}{name}@{version}")


def release(product, version, *purls):
    return ProductRelease(product, version, frozenset(purls))


def advisory(aid="GHSA-1", name="django", ecosystem="PyPI", versions=(), ranges=(), withdrawn=False):
    return Advisory(
        aid,
        ("CVE-2026-1",) if aid == "GHSA-1" else (),
        (AffectedPackage(ecosystem, name, frozenset(versions), tuple(ranges)),),
        withdrawn,
    )


def vex(product, vulnerability, status, justification="", timestamp="2026-01-01T00:00:00Z", sid=None):
    return VexStatement(
        sid or f"{product}:{vulnerability}:{status}",
        product,
        vulnerability,
        status,
        justification,
        timestamp,
    )


def test_conservative_version_comparison():
    assert compare_versions("1.2.3", "1.2.10") == -1
    assert compare_versions("1.2.10", "1.2.3") == 1
    assert compare_versions("1.02", "1.2") == 0
    assert compare_versions("4.2", "4.2.0") == 0
    assert compare_versions("1.0rc1", "1.0") is None
    assert compare_versions("2024.1", "2024.01") == 0


def test_go_semver_prefix_matches_osv_fixed_ranges():
    assert compare_versions("v0.7.0", "0.13.0") is None
    assert compare_versions("v0.7.0", "0.13.0", ecosystem="Go") == -1
    assert compare_versions("v0.17.0", "0.17.0", ecosystem="Go") == 0
    assert compare_versions("v0.17.0-rc1", "0.17.0", ecosystem="Go") is None

    affected = AffectedPackage(
        "Go",
        "golang.org/x/net",
        ranges=(VersionRange("0", fixed="0.13.0"),),
    )
    assert matches_affected(
        purl(
            name="x/net",
            version="v0.7.0",
            purl_type="golang",
            namespace="golang.org",
        ),
        affected,
    ) is True
    assert matches_affected(
        purl(
            name="x/net",
            version="v0.13.0",
            purl_type="golang",
            namespace="golang.org",
        ),
        affected,
    ) is False


def test_fixed_upper_bound_resolves_an_incomparable_pre_release_start():
    affected = AffectedPackage(
        "PyPI",
        "django",
        ranges=(VersionRange("4.2a1", fixed="4.2.6"),),
    )
    assert matches_affected(purl(version="4.2.6"), affected) is False
    assert matches_affected(purl(version="4.2.5.1"), affected) is None


def test_affected_matching_is_conservative():
    affected = AffectedPackage("PyPI", "Django", ranges=(VersionRange("0", fixed="4.2.2"),))
    assert matches_affected(purl(version="4.2.1"), affected) is True
    assert matches_affected(purl(version="4.2.2"), affected) is False
    assert matches_affected(purl(version="4.2.2rc1"), affected) is None
    assert matches_affected(purl(name="flask"), affected) is False
    assert matches_affected(purl(purl_type="npm"), affected) is False

    unknown_ecosystem = AffectedPackage("MysteryEcosystem", "django", versions=frozenset({"4.2.1"}))
    assert matches_affected(purl(), unknown_ecosystem) is None
    assert matches_affected(purl(name="flask"), unknown_ecosystem) is False

    exact = AffectedPackage("PyPI", "django", versions=frozenset({"4.2.1"}))
    assert matches_affected(purl(), exact) is True


def test_impact_classifies_affected_and_omits_absent_components():
    vulnerable = release("product-a", "1.0.0", purl(version="4.2.1"))
    fixed = release("product-b", "1.0.0", purl(version="4.2.3"))
    report = impact([vulnerable, fixed], [advisory(ranges=(VersionRange("0", fixed="4.2.2"),))], [])
    assert report.status("product-a@1.0.0", "GHSA-1") == AFFECTED
    assert report.status("product-b@1.0.0", "GHSA-1") is None
    assert report.counts() == {AFFECTED: 1, UNAFFECTED: 0, UNKNOWN: 0}


def test_vex_reconciles_affected_unknown_and_not_affected():
    vulnerable = release("product-a", "1.0.0", purl(version="4.2.1"))
    adv = advisory(ranges=(VersionRange("0", fixed="4.2.2"),))
    not_affected = vex("product-a", "CVE-2026-1", "not_affected", "vulnerable_code_not_in_execute_path")
    report = impact([vulnerable], [adv], [not_affected])
    finding = report.findings[0]
    assert finding.status == UNAFFECTED
    assert "not_affected" in finding.reason
    assert finding.vex_ids == (not_affected.statement_id,)

    investigating = vex("product-a", "GHSA-1", "under_investigation")
    assert impact([vulnerable], [adv], [investigating]).findings[0].status == UNKNOWN

    affected = vex("product-a", "GHSA-1", "affected")
    assert impact([vulnerable], [adv], [affected]).findings[0].status == AFFECTED

    newer = vex("product-a", "GHSA-1", "not_affected", "component_not_present", timestamp="2026-06-01T00:00:00Z")
    older = vex("product-a", "GHSA-1", "affected", timestamp="2026-01-01T00:00:00Z")
    assert impact([vulnerable], [adv], [older, newer]).findings[0].status == UNAFFECTED


def test_withdrawn_and_incomparable_advisories_are_explicit():
    vulnerable = release("product-a", "1.0.0", purl(version="4.2.1"))
    withdrawn = advisory(ranges=(VersionRange("0", fixed="4.2.2"),), withdrawn=True)
    finding = impact([vulnerable], [withdrawn], []).findings[0]
    assert finding.status == UNAFFECTED
    assert finding.reason == "advisory_withdrawn"

    pre = release("product-a", "1.0.0", purl(version="4.2.1rc1"))
    finding = impact([pre], [advisory(ranges=(VersionRange("0", fixed="4.2.2"),))], []).findings[0]
    assert finding.status == UNKNOWN
    assert finding.reason == "version_comparison_unknown"


def test_unmatched_vex_is_surfaced_not_silently_applied():
    vulnerable = release("product-a", "1.0.0", purl(version="4.2.1"))
    orphan = vex("product-a", "CVE-0000-0", "affected")
    report = impact([vulnerable], [advisory(ranges=(VersionRange("0", fixed="4.2.2"),))], [orphan])
    assert orphan.statement_id in report.unmatched_vex


def test_report_is_deterministic_under_input_permutation():
    releases = [
        release("product-a", "1.0.0", purl(version="4.2.1")),
        release("product-b", "1.0.0", purl(version="4.2.3")),
    ]
    advisories = [
        advisory("GHSA-1", ranges=(VersionRange("0", fixed="4.2.2"),)),
        advisory("GHSA-2", name="requests", versions=frozenset({"2.31.0"})),
    ]
    statements = [vex("product-a", "GHSA-1", "under_investigation")]
    expected = impact(releases, advisories, statements)
    for r, a, v in itertools.islice(
        itertools.product(
            itertools.permutations(releases),
            itertools.permutations(advisories),
            itertools.permutations(statements),
        ),
        12,
    ):
        assert impact(list(r), list(a), list(v)) == expected


def test_duplicate_conflicting_advisory_ids_are_refused():
    first = advisory("GHSA-1", ranges=(VersionRange("0", fixed="4.2.2"),))
    second = advisory("GHSA-1", name="requests", versions=frozenset({"2.31.0"}))
    with pytest.raises(EngineError, match="duplicate"):
        impact([release("product-a", "1.0.0", purl())], [first, second], [])


def test_revalidation_recomputes_only_the_changed_cone_and_equals_full_recompute():
    releases = [
        release("product-a", "1.0.0", purl(version="4.2.1")),
        release("product-b", "1.0.0", purl(version="4.2.1")),
        release("product-c", "1.0.0", purl(version="4.2.3")),
        release("product-d", "1.0.0", purl(name="requests", version="2.31.0")),
    ]
    target = advisory("GHSA-1", ranges=(VersionRange("0", fixed="4.2.2"),))
    unrelated = advisory("GHSA-2", name="requests", versions=frozenset({"2.31.0"}))
    previous = impact(releases, [target, unrelated], [])
    assert previous.counts()[AFFECTED] == 3

    withdrawn = advisory("GHSA-1", ranges=(VersionRange("0", fixed="4.2.2"),), withdrawn=True)
    result = revalidate(previous, releases, [withdrawn, unrelated], [])
    assert result.changed_advisories == ("GHSA-1",)
    assert result.revalidated_releases == ("product-a@1.0.0", "product-b@1.0.0")
    assert "product-d@1.0.0" in result.reused_releases
    assert result.report == impact(releases, [withdrawn, unrelated], [])
    assert result.report.counts() == {AFFECTED: 1, UNAFFECTED: 2, UNKNOWN: 0}


def test_revalidation_after_vex_change_equals_full_recompute():
    releases = [release("product-a", "1.0.0", purl(version="4.2.1"))]
    adv = advisory(ranges=(VersionRange("0", fixed="4.2.2"),))
    previous = impact(releases, [adv], [])
    statement = vex("product-a", "GHSA-1", "not_affected", "component_not_present")
    result = revalidate(previous, releases, [adv], [statement])
    assert result.changed_advisories == ("GHSA-1",)
    assert result.revalidated_releases == ("product-a@1.0.0",)
    assert result.report == impact(releases, [adv], [statement])
    assert result.report.findings[0].status == UNAFFECTED
