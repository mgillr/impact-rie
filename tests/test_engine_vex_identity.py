# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from impact_rie.engine import AFFECTED, UNAFFECTED, impact
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    VexStatement,
)

DJANGO_FIXED = Purl.parse("pkg:pypi/django@4.2.5")
DJANGO_OLD = Purl.parse("pkg:pypi/django@4.2.1")
RELEASE = ProductRelease("product-a", "1.0.0", frozenset({DJANGO_FIXED}))
OLD_RELEASE = ProductRelease("product-b", "1.0.0", frozenset({DJANGO_OLD}))
ADVISORY = Advisory(
    "GHSA-1",
    ("CVE-2026-1",),
    (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),),
)


def vex(status, justification="", timestamp="2026-01-01T00:00:00Z"):
    return VexStatement("s1", "product-a", "GHSA-1", status, justification, timestamp)


def test_vex_identity_creates_a_finding_for_a_backported_version():
    report = impact([RELEASE], [ADVISORY], [vex("affected")])
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.status == AFFECTED
    assert finding.reason == "vex_affected"
    assert finding.components == (DJANGO_FIXED.canonical(),)
    assert finding.vex_ids == ("s1",)


def test_vex_not_affected_is_honoured_outside_the_range():
    report = impact(
        [RELEASE], [ADVISORY], [vex("not_affected", "vulnerable_code_not_present")]
    )
    assert report.findings[0].status == UNAFFECTED
    assert "vulnerable_code_not_present" in report.findings[0].reason


def test_without_vex_an_out_of_range_release_stays_silent():
    assert impact([RELEASE], [ADVISORY], []).findings == ()


def test_withdrawn_advisory_does_not_gain_findings_from_vex_identity_alone():
    withdrawn = Advisory(
        "GHSA-1",
        ("CVE-2026-1",),
        (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),),
        withdrawn=True,
    )
    assert impact([RELEASE], [withdrawn], [vex("affected")]).findings == ()


def test_in_range_behaviour_is_unchanged():
    assert impact([OLD_RELEASE], [ADVISORY], []).findings[0].status == AFFECTED
    report = impact(
        [OLD_RELEASE], [ADVISORY], [VexStatement("s2", "product-b", "GHSA-1", "not_affected", "component_not_present")]
    )
    assert report.findings[0].status == UNAFFECTED
