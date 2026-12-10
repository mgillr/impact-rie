# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import random

import pytest

from impact_rie.engine import impact
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    VexStatement,
)
from impact_rie.remediation import (
    RemediationError,
    plan_remediation,
)

DJANGO_OLD = Purl.parse("pkg:pypi/django@4.2.1")
DJANGO_FIXED = Purl.parse("pkg:pypi/django@4.2.2")
DJANGO_PRE = Purl.parse("pkg:pypi/django@4.3rc1")
OTHER = Purl.parse("pkg:pypi/requests@2.31.0")


def advisory(aid="GHSA-1", fixed="4.2.2"):
    ranges = (VersionRange("0", fixed=fixed),) if fixed else (VersionRange("0"),)
    return Advisory(aid, ("CVE-2026-1",), (AffectedPackage("PyPI", "django", ranges=ranges),))


def release(*components, name="product-a", version="1.0.0"):
    return ProductRelease(name, version, frozenset(components))


def plan(releases, advisories, vex=()):
    return plan_remediation(impact(releases, advisories, vex), advisories, releases)


def test_affected_release_gets_a_fixed_version_upgrade():
    result = plan([release(DJANGO_OLD)], [advisory()])
    assert len(result.actions) == 1
    action = result.actions[0]
    assert action.release_key == "product-a@1.0.0"
    assert action.advisory_id == "GHSA-1"
    assert action.component == DJANGO_OLD.canonical()
    assert action.current_version == "4.2.1"
    assert action.proposed_version == "4.2.2"
    assert action.reason == "upgrade_to_fixed"
    assert action.confidence == "certain"


def test_no_fix_or_incomparable_evidence_requires_manual_review():
    manual = plan([release(DJANGO_OLD)], [advisory(fixed=None)])
    assert manual.actions[0].proposed_version == ""
    assert manual.actions[0].reason == "no_fixed_version"
    assert manual.actions[0].confidence == "manual"

    pre = plan([release(DJANGO_PRE)], [advisory()])
    assert pre.actions[0].confidence == "manual"
    assert pre.actions[0].reason in {"incomparable_version", "no_fixed_version"}

    # An advisory that explicitly lists a version above its own fixed range:
    # the engine matches it, so the planner must refuse an automatic downgrade.
    inconsistent = Advisory(
        "GHSA-1",
        ("CVE-2026-1",),
        (AffectedPackage("PyPI", "django", frozenset({"4.2.5"}), (VersionRange("0", fixed="4.2.2"),)),),
    )
    asserted = plan([release(DJANGO_FIXED.__class__.parse("pkg:pypi/django@4.2.5"))], [inconsistent])
    assert asserted.actions[0].confidence == "manual"
    assert asserted.actions[0].reason == "affected_despite_fixed_version"


def test_unaffected_or_absent_findings_produce_no_actions():
    result = plan([release(OTHER)], [advisory()])
    assert result.actions == ()
    assert result.to_workflow_payload()["client_payload"]["actions"] == []
    assert result.to_workflow_payload()["client_payload"]["auto_merge"] is False


def test_plan_and_workflow_payload_are_deterministic():
    releases = [
        release(DJANGO_OLD, name="product-a"),
        release(DJANGO_OLD, name="product-b", version="2.0.0"),
    ]
    advisories = [advisory("GHSA-1"), advisory("GHSA-2", fixed="4.2.5")]
    first = plan(releases, advisories)
    for seed in range(5):
        shuffled_releases = list(releases)
        shuffled_advisories = list(advisories)
        random.Random(seed).shuffle(shuffled_releases)
        random.Random(seed).shuffle(shuffled_advisories)
        assert plan(shuffled_releases, shuffled_advisories) == first
    workflow = first.to_workflow_payload()
    assert workflow["event_type"] == "impact-remediation"
    assert workflow["client_payload"]["auto_merge"] is False
    assert workflow["client_payload"]["plan_digest"] == first.digest()
    assert len(workflow["client_payload"]["actions"]) == 4


def test_pr_body_states_evidence_and_never_claims_auto_merge():
    result = plan([release(DJANGO_OLD)], [advisory()])
    body = result.to_pr_body()
    assert "GHSA-1" in body
    assert "4.2.1" in body and "4.2.2" in body
    assert "auto-merge" in body.lower()
    assert result.digest() in body


def test_plan_round_trips_and_rejects_malformed_input():
    result = plan([release(DJANGO_OLD)], [advisory()])
    assert type(result).from_dict(result.to_dict()) == result
    with pytest.raises(RemediationError):
        type(result).from_dict({"schema": "wrong"})
