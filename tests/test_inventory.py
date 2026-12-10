# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import random

import pytest

from impact_rie.engine import AFFECTED, impact
from impact_rie.inventory import (
    DeploymentInventory,
    Installation,
    InventoryError,
    Site,
    site_impact,
)
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    VexStatement,
)

DJANGO = Purl.parse("pkg:pypi/django@4.2.1")
REQUESTS = Purl.parse("pkg:pypi/requests@2.31.0")
RELEASES = [
    ProductRelease("product-a", "1.0.0", frozenset({DJANGO})),
    ProductRelease("product-b", "2.0.0", frozenset({REQUESTS})),
]
ADVISORIES = [
    Advisory("GHSA-1", (), (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),)),
    Advisory("OSV-2", (), (AffectedPackage("PyPI", "requests", versions=frozenset({"2.31.0"})),)),
]


def inventory():
    return DeploymentInventory(
        (Site("hospital-a", "EU"), Site("hospital-b", "EU"), Site("hospital-c", "US")),
        (
            Installation("i-1", "hospital-a", "product-a@1.0.0"),
            Installation("i-2", "hospital-b", "product-a@1.0.0"),
            Installation("i-3", "hospital-b", "product-b@2.0.0"),
        ),
    )


def test_inventory_aggregates_one_release_across_sites():
    inv = inventory()
    assert inv.sites_for_release("product-a@1.0.0") == ("hospital-a", "hospital-b")
    assert inv.releases_for_site("hospital-b") == ("product-a@1.0.0", "product-b@2.0.0")
    assert inv.releases_for_site("hospital-c") == ()

    report = site_impact(inv, RELEASES, ADVISORIES)
    assert report.report == impact(RELEASES, ADVISORIES)
    a = report.view("hospital-a")
    b = report.view("hospital-b")
    assert a.status("product-a@1.0.0", "GHSA-1") == AFFECTED
    assert a.status("product-a@1.0.0", "GHSA-1") == b.status("product-a@1.0.0", "GHSA-1")
    assert b.counts()["affected"] == 2
    assert report.view("hospital-c").findings == ()


def test_invalid_inventory_is_rejected():
    with pytest.raises(InventoryError):
        DeploymentInventory((Site("s"),), (Installation("i", "missing", "product-a@1.0.0"),))
    with pytest.raises(InventoryError):
        DeploymentInventory(
            (Site("s"),),
            (Installation("i", "s", "product-a@1.0.0"), Installation("i", "s", "product-a@1.0.0")),
        )
    with pytest.raises(InventoryError):
        DeploymentInventory((Site("s"), Site("s")), ())
    with pytest.raises(InventoryError):
        site_impact(inventory(), RELEASES[:1], ADVISORIES)
    with pytest.raises(InventoryError):
        Site("")


def test_views_are_deterministic_under_permutation():
    first = site_impact(inventory(), RELEASES, ADVISORIES)
    shuffled = inventory()
    for seed in range(5):
        sites = list(shuffled.sites)
        installs = list(shuffled.installations)
        random.Random(seed).shuffle(sites)
        random.Random(seed).shuffle(installs)
        assert site_impact(DeploymentInventory(tuple(sites), tuple(installs)), RELEASES, ADVISORIES) == first


def test_site_receipt_changes_with_new_evidence_and_is_stable_otherwise():
    base = site_impact(inventory(), RELEASES, ADVISORIES)
    assert site_impact(inventory(), RELEASES, ADVISORIES).view("hospital-b").receipt_digest == base.view(
        "hospital-b"
    ).receipt_digest

    statement = VexStatement("s1", "product-a", "GHSA-1", "not_affected", "component_not_present")
    updated = site_impact(inventory(), RELEASES, ADVISORIES, [statement])
    assert updated.view("hospital-a").receipt_digest != base.view("hospital-a").receipt_digest
    assert updated.view("hospital-b").status("product-a@1.0.0", "GHSA-1") == "unaffected"
    assert updated.view("hospital-a").counts()["unaffected"] == 1


def test_report_round_trips_through_its_mapping():
    report = site_impact(inventory(), RELEASES, ADVISORIES)
    assert type(report).from_dict(report.to_dict()) == report
